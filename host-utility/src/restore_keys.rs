//! Restore keys from an existing SD card to a new one
//!
//! Security constraint: Key data is held in memory only, never written to disk
//! on the host. The `SourceBackup` struct derives `ZeroizeOnDrop` for defense-in-depth
//! erasure of already-encrypted data.

use anyhow::{Context, Result, bail};
use colored::Colorize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::{Zeroize, ZeroizeOnDrop};

use russignol_signer_lib::{PublicKeyHash, scheme};
use russignol_storage::{self, F2FS_FORMAT_FEATURES, MIN_ALIGNMENT, SECTOR_SIZE};

use crate::card_fs;
use crate::device_access::{self, FlashPrivilege};
use crate::image;
use crate::progress;
use crate::utils::{self, get_partition_path};

/// Re-export for callers and tests.
pub type RestorePartitionLayout = russignol_storage::PartitionLayout;

/// Key data read from a source card, held in memory only.
///
/// Derives `ZeroizeOnDrop` so fields are overwritten when the struct is dropped.
/// Chain info and watermarks are NOT read from the source card — they come from
/// the Tezos node to ensure correctness even when restoring from old cards.
/// The source chain ID/name are read only to detect network mismatches.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SourceBackup {
    /// All `secret_keys.enc*` files copied verbatim by filename, with no
    /// interpretation of the suffix. The host utility treats each entry as
    /// an opaque PIN-encrypted payload so backup/restore is agnostic to
    /// however many on-disk versions exist.
    pub pin_blobs: Vec<(String, Vec<u8>)>,
    pub public_keys: Vec<u8>,
    pub public_key_hashs: Vec<u8>,
    /// Card ID from flash manifest (None for pre-manifest cards)
    pub source_card_id: Option<String>,
    /// Chain ID from source card's `chain_info.json` (None for pre-chain-info cards)
    pub source_chain_id: Option<String>,
    /// Human-readable chain name from source card (None for pre-chain-info cards)
    pub source_chain_name: Option<String>,
}

/// Calculate restore partition layout from sfdisk JSON output.
///
/// This is the testable core: takes parsed JSON plus the disk size (from sysfs)
/// and returns the layout without running any external commands.
/// `disk_size_sectors` comes from `/sys/block/<name>/size` since MBR partition
/// tables (used on Raspberry Pi SD cards) don't include `lastlba` in sfdisk JSON.
pub fn calculate_layout_from_json(
    json: &serde_json::Value,
    disk_size_sectors: u64,
) -> Result<RestorePartitionLayout> {
    let table = json
        .get("partitiontable")
        .context("Missing 'partitiontable' in sfdisk JSON")?;

    let partitions = table
        .get("partitions")
        .and_then(|v| v.as_array())
        .context("Missing 'partitions' array")?;

    // Find partition 2 (rootfs)
    if partitions.len() < 2 {
        bail!("Expected at least 2 partitions, found {}", partitions.len());
    }

    let p2 = &partitions[1];
    let p2_start = p2
        .get("start")
        .and_then(serde_json::Value::as_u64)
        .context("Missing partition 2 start")?;
    let p2_size = p2
        .get("size")
        .and_then(serde_json::Value::as_u64)
        .context("Missing partition 2 size")?;

    let p2_end_bytes = (p2_start + p2_size) * SECTOR_SIZE;
    let disk_size_bytes = disk_size_sectors * SECTOR_SIZE;

    russignol_storage::calculate_partition_layout(p2_end_bytes, MIN_ALIGNMENT, disk_size_bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Read disk size in 512-byte sectors from sysfs
fn read_disk_size_sectors(device: &Path) -> Result<u64> {
    let device_name = device
        .file_name()
        .and_then(|n| n.to_str())
        .context("Invalid device path")?;

    let size_path = format!("/sys/block/{device_name}/size");
    let size_str = fs::read_to_string(&size_path)
        .with_context(|| format!("Failed to read disk size from {size_path}"))?;

    size_str
        .trim()
        .parse::<u64>()
        .context("Failed to parse disk size")
}

/// Calculate restore partition layout by running sfdisk on the device
///
/// Reading the partition table needs the same device access as writing it,
/// so the write-probe's privilege applies here too.
pub fn calculate_restore_partition_layout(
    device: &Path,
    privilege: FlashPrivilege,
) -> Result<RestorePartitionLayout> {
    let sfdisk = utils::resolve_tool("sfdisk").context("sfdisk not found")?;
    let output = raw_device_command(&sfdisk, privilege)
        .args(["--json"])
        .arg(device)
        .output()
        .context("Failed to run sfdisk")?;

    if !output.status.success() {
        bail!("sfdisk failed: {}", String::from_utf8_lossy(&output.stderr));
    }

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("Failed to parse sfdisk JSON")?;

    let disk_size_sectors = read_disk_size_sectors(device)?;
    calculate_layout_from_json(&json, disk_size_sectors)
}

/// Check that restore-keys-specific tools are available
#[cfg(target_os = "linux")]
pub fn check_restore_tools() -> Result<()> {
    let mut missing = Vec::new();

    for tool in ["sfdisk", "mkfs.f2fs"] {
        if utils::resolve_tool(tool).is_none() {
            missing.push(tool);
        }
    }

    if !missing.is_empty() {
        let tools_str = missing.join(", ");
        bail!(
            "Required tools not found: {tools_str}.\n  \
             Install with:\n    \
             sudo apt install f2fs-tools util-linux  (Debian/Ubuntu)\n    \
             sudo dnf install f2fs-tools util-linux  (Fedora)"
        );
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn check_restore_tools() -> Result<()> {
    bail!("Key restoration is only supported on Linux");
}

/// Resolve the `--restore-keys` argument to an actual device path.
///
/// When the user passes `--restore-keys` without a value, clap fills in
/// `"auto"` via `default_missing_value`. This function detects that sentinel
/// and auto-selects the source device from removable SD card devices
/// (USB card readers and built-in MMC readers).
pub fn resolve_restore_source(arg: &Path) -> Result<PathBuf> {
    if arg.as_os_str() != "auto" {
        // Explicit device path — validate it exists
        if !arg.exists() {
            bail!("Source device not found: {}", arg.display());
        }
        return Ok(arg.to_path_buf());
    }

    Ok(image::wait_for_removable_device(image::CardRole::Source)?.path)
}

/// Defends `dir.join(name)` against a hostile source card whose directory
/// entries embed `/`, `\`, NUL, or ASCII control bytes. Requires the
/// `secret_keys.enc` prefix.
fn is_safe_pin_blob_filename(name: &str) -> bool {
    if !name.starts_with("secret_keys.enc") {
        return false;
    }
    !name
        .bytes()
        .any(|b| b == b'/' || b == b'\\' || b == 0 || b.is_ascii_control())
}

/// Read every `secret_keys.enc*` file from a mounted keys partition.
///
/// The entries are sorted by filename and each is an opaque payload, the
/// suffix uninterpreted. A partition holding none is a card that has not
/// completed setup, which is what the error names.
fn read_pin_blobs(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let entries =
        fs::read_dir(dir).with_context(|| format!("Failed to read directory {}", dir.display()))?;
    for entry in entries {
        let entry = entry.context("Failed to read directory entry")?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_safe_pin_blob_filename(name_str) {
            continue;
        }
        let bytes = fs::read(entry.path())
            .with_context(|| format!("Failed to read {}", entry.path().display()))?;
        blobs.push((name_str.to_string(), bytes));
    }
    if blobs.is_empty() {
        bail!("No keys found on source card -- has this device completed setup?");
    }
    blobs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(blobs)
}

/// The chain id and name a source card's `chain_info.json` carries, for the
/// network-mismatch check.
///
/// A card from before the file existed has none, and the check is skipped for
/// it. A file that is there and will not read is not that card, so it stops
/// the restore rather than being read as no chain.
fn source_chain_info(keys_mount: &Path) -> Result<(Option<String>, Option<String>)> {
    let contents = match fs::read_to_string(keys_mount.join("chain_info.json")) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, None)),
        Err(e) => return Err(e).context("Failed to read chain_info.json on the source card"),
    };
    let parsed: serde_json::Value = serde_json::from_str(&contents)
        .context("chain_info.json on the source card is not valid JSON")?;
    let field = |name: &str| parsed.get(name).and_then(|v| v.as_str()).map(String::from);
    Ok((field("id"), field("name")))
}

/// Write every PIN-blob entry to the target keys partition.
///
/// Each `(filename, bytes)` pair is written to `dir.join(filename)` verbatim.
fn write_pin_blobs(dir: &Path, pin_blobs: &[(String, Vec<u8>)]) -> Result<()> {
    for (name, bytes) in pin_blobs {
        fs::write(dir.join(name), bytes).with_context(|| format!("Failed to write {name}"))?;
    }
    Ok(())
}

/// Read key data from a source card into memory
///
/// Reads every `secret_keys.enc*` PIN-blob file verbatim along with
/// `public_keys` and `public_key_hashs`. Chain info and watermarks are
/// derived from the Tezos node, not the source card.
pub fn read_source_card(source_device: &Path) -> Result<SourceBackup> {
    let p3_path = get_partition_path(source_device, 3);

    if !p3_path.exists() {
        bail!(
            "Source card does not appear to be a configured russignol device\n  \
             (partition {} not found)",
            p3_path.display()
        );
    }

    // Mount keys partition (p3) read-only
    let p3_mount = utils::mount_partition(&p3_path, "f2fs", true)
        .context("Failed to mount source keys partition")?;

    let p3_result = (|| {
        let pin_blobs = read_pin_blobs(&p3_mount)?;
        let public_keys =
            fs::read(p3_mount.join("public_keys")).context("Missing public_keys on source card")?;
        let public_key_hashs = fs::read(p3_mount.join("public_key_hashs"))
            .context("Missing public_key_hashs on source card")?;

        let (source_chain_id, source_chain_name) = source_chain_info(&p3_mount)?;

        Ok((
            pin_blobs,
            public_keys,
            public_key_hashs,
            source_chain_id,
            source_chain_name,
        ))
    })();

    // Always unmount p3, even on read error
    let (pin_blobs, public_keys, public_key_hashs, source_chain_id, source_chain_name) =
        match p3_result {
            Ok(data) => {
                utils::unmount_partition(&p3_mount, &p3_path)?;
                data
            }
            Err(e) => {
                utils::warn_if_err(
                    utils::unmount_partition(&p3_mount, &p3_path),
                    "Failed to unmount source keys partition after a read error",
                );
                return Err(e);
            }
        };

    // Read card_id from flash manifest (None for pre-manifest cards)
    let source_card_id = image::read_card_id(source_device);

    Ok(SourceBackup {
        pin_blobs,
        public_keys,
        public_key_hashs,
        source_card_id,
        source_chain_id,
        source_chain_name,
    })
}

/// Wraps a [`CardSource::read`] error the single-reader loop must treat as
/// fatal — abort the flash — rather than prompting for a card swap.
///
/// A swap only helps when the wrong *card* is inserted; it can't fix a wrong
/// PIN (re-prompted in place) or an environment failure like a missing eCryptfs
/// kernel module. Sources return this to bypass the swap loop.
#[derive(Debug)]
pub(crate) struct AbortRead(pub anyhow::Error);

impl std::fmt::Display for AbortRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for AbortRead {}

/// A source of key material for a keyed flash.
///
/// Abstracts the one part of the flash pipeline that differs between restoring
/// from a russignol card and migrating from a Nomadic Labs card: how the source
/// is read and how a physical card is identified for the single-reader swap
/// guard. Everything downstream (flash, partition, write, manifest) is shared.
pub(crate) trait CardSource {
    /// Read the source card into a backup, doing any prompting/decryption
    /// internally.
    fn read(&self, device: &Path) -> Result<SourceBackup>;

    /// Stable identifier for the physical card currently in `device`, used by
    /// the single-reader swap guard to detect that the source was never
    /// removed. `None` when the card cannot be identified.
    fn identity(&self, device: &Path) -> Option<String>;

    /// User-facing verb for this operation: `"restore"` or `"migrate"`.
    fn noun(&self) -> &'static str;
}

/// Restore from an existing russignol card: read its keys partition and
/// identify it by the flash-manifest card ID.
pub(crate) struct RestoreSource;

impl CardSource for RestoreSource {
    fn read(&self, device: &Path) -> Result<SourceBackup> {
        ensure_source_partitions_visible(device)?;
        let spinner = progress::create_spinner("Reading source card...");
        let result = read_source_card(device);
        spinner.finish_and_clear();
        result
    }

    fn identity(&self, device: &Path) -> Option<String> {
        // A card written outside this tool (e.g. dd) has no flash manifest;
        // fall back to the partition-table UUID so the swap guard can still
        // tell whether the same physical card was reinserted.
        image::read_card_id(device).or_else(|| utils::source_disk_ptuuid(device))
    }

    fn noun(&self) -> &'static str {
        "restore"
    }
}

/// The image and node-derived context shared by both reader modes of a keyed
/// flash. Bundled so the single- and dual-reader entry points stay readable.
#[derive(Clone, Copy)]
pub(crate) struct FlashJob<'a> {
    /// Base image to flash onto the target.
    pub image: &'a Path,
    /// Uncompressed size hint for the flash progress bar (downloads only).
    pub uncompressed_size: Option<u64>,
    /// Skip confirmation prompts.
    pub yes: bool,
    /// Provenance written to the flash manifest.
    pub metadata: &'a image::FlashMetadata,
    /// Chain info and watermark seed, sourced from the node.
    pub chain_info: &'a crate::watermark::ChainInfo,
}

/// Build a raw-device command, prefixed with sudo when the write-access
/// probe escalated. Sudo credentials must already be cached so no password
/// prompt competes with piped stdin.
fn raw_device_command(program: &Path, privilege: FlashPrivilege) -> Command {
    match privilege {
        FlashPrivilege::Direct => Command::new(program),
        FlashPrivilege::Sudo => {
            let mut cmd = Command::new("sudo");
            cmd.arg(program);
            cmd
        }
    }
}

/// Create and format p3/p4 partitions on the target device
pub fn create_and_format_partitions(device: &Path, privilege: FlashPrivilege) -> Result<()> {
    let sfdisk = utils::resolve_tool("sfdisk").context("sfdisk not found")?;
    let mkfs_f2fs = utils::resolve_tool("mkfs.f2fs").context("mkfs.f2fs not found")?;

    // Re-authenticate: the preceding image write can outlast sudo's
    // credential-cache timeout.
    if privilege == FlashPrivilege::Sudo {
        utils::ensure_sudo()?;
    }

    let layout = calculate_restore_partition_layout(device, privilege)?;

    let script = russignol_storage::generate_sfdisk_script(&layout);

    utils::info("Creating key/data partitions...");
    log::info!("sfdisk append script:\n{script}");

    let mut child = raw_device_command(&sfdisk, privilege)
        .args(["--append", "--no-reread"])
        .arg(device)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to spawn sfdisk")?;

    child
        .stdin
        .as_mut()
        .context("Failed to open sfdisk stdin")?
        .write_all(script.as_bytes())
        .context("Failed to write sfdisk script")?;

    let output = child.wait_with_output().context("sfdisk failed")?;

    if !output.status.success() {
        bail!(
            "sfdisk --append failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Re-read partition table
    image::reread_partition_table(device);

    // Poll for partition device nodes (15-second timeout)
    let p3_path = get_partition_path(device, 3);
    let p4_path = get_partition_path(device, 4);

    utils::info("Waiting for partition devices...");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if p3_path.exists() && p4_path.exists() {
            break;
        }
        if std::time::Instant::now() > deadline {
            bail!(
                "Partition devices did not appear within 15 seconds: {} {}",
                p3_path.display(),
                p4_path.display()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }

    // Format partitions
    utils::info("Formatting keys partition (F2FS)...");
    let output = raw_device_command(&mkfs_f2fs, privilege)
        .args(["-l", "russignol-keys", "-O", F2FS_FORMAT_FEATURES, "-f"])
        .arg(&p3_path)
        .output()
        .context("Failed to run mkfs.f2fs for keys partition")?;

    if !output.status.success() {
        bail!(
            "mkfs.f2fs failed for keys partition: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    utils::info("Formatting data partition (F2FS)...");
    let output = raw_device_command(&mkfs_f2fs, privilege)
        .args(["-l", "russignol-data", "-O", F2FS_FORMAT_FEATURES, "-f"])
        .arg(&p4_path)
        .output()
        .context("Failed to run mkfs.f2fs for data partition")?;

    if !output.status.success() {
        bail!(
            "mkfs.f2fs failed for data partition: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    Ok(())
}

/// Make a freshly formatted F2FS root writable by the invoking user again.
///
/// When mkfs.f2fs ran under sudo the fs root inode is root-owned, so the
/// unprivileged key/watermark writes below would fail; chowning the mount
/// root restores the same ownership the direct (non-sudo) path produces.
fn reclaim_mount_ownership(mount: &Path, privilege: FlashPrivilege) -> Result<()> {
    if privilege == FlashPrivilege::Sudo {
        let ids = format!(
            "{}:{}",
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw()
        );
        let output = utils::sudo_command("chown", &[ids.as_str(), &mount.to_string_lossy()])?;
        if !output.status.success() {
            bail!(
                "chown of {} failed: {}",
                mount.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }
    Ok(())
}

/// Write backup data to target device partitions
///
/// Chain info is derived from the node, not the source card. The watermark floor
/// is not written here: a boot config is staged at the node level and the device
/// authenticates the floor itself on its next boot.
pub fn write_backup_to_target(
    device: &Path,
    backup: &SourceBackup,
    chain_info: &crate::watermark::ChainInfo,
    privilege: FlashPrivilege,
) -> Result<()> {
    let p3_path = get_partition_path(device, 3);

    // Mount keys partition (p3) read-write
    utils::info("Writing keys to target...");
    let p3_mount = utils::mount_partition(&p3_path, "f2fs", false)
        .context("Failed to mount target keys partition")?;
    reclaim_mount_ownership(&p3_mount, privilege)?;

    let p3_result = write_keys_partition(&p3_mount, backup, chain_info);

    // Always sync and unmount p3, even on write error
    utils::run_best_effort("sync", &[], "Syncing keys partition");
    if let Err(e) = p3_result {
        utils::warn_if_err(
            utils::unmount_partition(&p3_mount, &p3_path),
            "Failed to unmount keys partition after a write error",
        );
        return Err(e);
    }
    utils::unmount_partition(&p3_mount, &p3_path)?;

    // The host cannot produce an authenticated watermark, so instead of seeding
    // marks on the data partition it stages a boot config at the node level. The
    // device establishes the authenticated floor (never-lower) on its first
    // unlock, using the `.setup_complete` normal-boot recovery path.
    utils::info("Staging watermark config for the device...");
    crate::watermark::write_watermark_config(device, chain_info)
        .context("Failed to stage watermark-config.json on the boot partition")?;

    Ok(())
}

/// Write a source card's keys into a mounted keys partition, with the chain
/// info and the marker that has the device skip first-boot setup.
///
/// This is the layout `verify_keys_partition` checks, and its tests write
/// their partition through here so the two cannot drift apart.
fn write_keys_partition(
    keys_mount: &Path,
    backup: &SourceBackup,
    chain_info: &crate::watermark::ChainInfo,
) -> Result<()> {
    write_pin_blobs(keys_mount, &backup.pin_blobs).context("Failed to write PIN blobs")?;
    fs::write(keys_mount.join("public_keys"), &backup.public_keys)
        .context("Failed to write public_keys")?;
    fs::write(
        keys_mount.join("public_key_hashs"),
        &backup.public_key_hashs,
    )
    .context("Failed to write public_key_hashs")?;
    card_fs::write_chain_info(keys_mount, chain_info).context("Failed to write chain_info.json")?;
    fs::write(keys_mount.join(".setup_complete"), "1")
        .context("Failed to write .setup_complete marker")?;
    Ok(())
}

/// Assert the target keys partition (p3) has the files a bootable card needs.
fn verify_keys_partition(keys_mount: &Path) -> Result<()> {
    let require_nonempty = |name: &str| -> Result<()> {
        let meta = fs::metadata(keys_mount.join(name))
            .with_context(|| format!("missing {name} on target keys partition"))?;
        if meta.len() == 0 {
            bail!("{name} on target keys partition is empty");
        }
        Ok(())
    };
    require_nonempty("public_keys")?;
    require_nonempty("public_key_hashs")?;

    let mut has_key_blob = false;
    for entry in fs::read_dir(keys_mount).context("failed to read target keys partition")? {
        let entry = entry.context("failed to read an entry of the target keys partition")?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("secret_keys.enc"))
        {
            continue;
        }
        let len = entry
            .metadata()
            .with_context(|| format!("failed to stat {}", entry.path().display()))?
            .len();
        if len > 0 {
            has_key_blob = true;
            break;
        }
    }
    if !has_key_blob {
        bail!("no non-empty secret_keys.enc* blob on target keys partition");
    }

    if !keys_mount.join(".setup_complete").exists() {
        bail!(".setup_complete marker missing on target keys partition");
    }

    let chain_info = fs::read_to_string(keys_mount.join("chain_info.json"))
        .context("missing chain_info.json on target keys partition")?;
    let parsed: serde_json::Value =
        serde_json::from_str(&chain_info).context("chain_info.json on target is not valid JSON")?;
    let id = parsed
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let name = parsed
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if id.is_empty() || name.is_empty() {
        bail!("chain_info.json on target is missing id/name");
    }
    Ok(())
}

/// Re-mount the freshly written partitions read-only and confirm the flash
/// produced a bootable card. Cheap insurance against a silently truncated or
/// mis-formatted write before the user walks the card to the device.
fn verify_target(device: &Path) -> Result<()> {
    utils::info("Verifying flashed card...");

    let p3_path = get_partition_path(device, 3);
    let p3_mount = utils::mount_partition(&p3_path, "f2fs", true)
        .context("failed to mount target keys partition for verification")?;
    let keys_result = verify_keys_partition(&p3_mount);
    utils::unmount_partition(&p3_mount, &p3_path)?;
    keys_result?;

    // The floor is not on the card yet; confirm the staged boot config the
    // device applies on its first boot is present and well-formed.
    crate::watermark::read_back_and_verify(device)
        .context("staged watermark-config.json failed verification")?;

    utils::success("Flashed card verified");
    Ok(())
}

/// A named key entry from the wallet's `public_key_hashs` file
#[derive(Debug)]
pub(crate) struct NamedKey {
    alias: String,
    address: PublicKeyHash,
}

/// The entries of `public_key_hashs` naming a key of a scheme the device signs
/// under.
///
/// A malformed `public_key_hashs` is an error, not an empty list: a restore
/// that read it as empty would copy a wallet the device cannot read onto the
/// target and report success. An address of another scheme is an entry the
/// operator put there and is passed over; one that will not decode names a key
/// the device cannot address either.
fn extract_named_keys(public_key_hashs: &[u8]) -> Result<Vec<NamedKey>> {
    let entries: Vec<serde_json::Value> = serde_json::from_slice(public_key_hashs)
        .context("Failed to parse public_key_hashs as a JSON array")?;

    let mut keys = Vec::new();
    for entry in &entries {
        let (Some(name), Some(value)) = (
            entry.get("name").and_then(|v| v.as_str()),
            entry.get("value").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        match PublicKeyHash::from_b58check(value) {
            Ok(address) => keys.push(NamedKey {
                alias: name.to_string(),
                address,
            }),
            Err(scheme::Error::UnknownPrefix(_)) => {}
            Err(e) => {
                bail!("public_key_hashs entry '{name}' holds an address that will not decode: {e}")
            }
        }
    }
    Ok(keys)
}

/// The keys a restore carries onto the target, or why it carries none.
///
/// The encrypted store is copied as one blob, so a source holding an XMSS key
/// is refused whole: its epoch counter lives on the source card alone, the
/// target would sign from the range's first epoch again, and two signatures
/// at one epoch disclose the key.
fn keys_to_restore(backup: &SourceBackup) -> Result<Vec<NamedKey>> {
    let keys = extract_named_keys(&backup.public_key_hashs)?;
    if let Some(key) = keys
        .iter()
        .find(|k| k.address.scheme() == russignol_signer_lib::Scheme::Xmss)
    {
        bail!(
            "the source card holds {} ({}), an XMSS key whose epoch counter lives on that card \
             alone; a restored copy would sign from its first epoch again and disclose the key. \
             Set the new card up fresh and provision its own {} instead.",
            key.alias,
            key.address.to_b58check(),
            key.alias
        );
    }
    Ok(keys)
}

/// Map a key alias to a user-friendly label.
///
/// Covers russignol's own baker aliases and every device key-store spelling,
/// the pre-suffix ones included, so the confirmation box labels a key restored
/// from any card by its role.
fn friendly_key_label(alias: &str) -> &str {
    use crate::key_role::BakerKeyNames;
    use russignol_signer_lib::{DeviceKey, KeyRole};

    if let Some(key) = DeviceKey::from_device_alias(alias) {
        return key.role().display_name();
    }
    for role in KeyRole::ALL {
        if alias == role.baker_alias() {
            return role.display_name();
        }
        if alias == role.baker_pending_alias() {
            return role.pending_display_name();
        }
    }
    "Key"
}

/// Print the success message shared by restore and migrate flashes.
///
/// `noun` ("restore"/"migrate") becomes the past-tense verb ("restored"/
/// "migrated") in the confirmation line.
pub fn print_restore_success(noun: &str) {
    utils::success("Flash complete!");
    println!();
    println!("  Keys {noun}d to the new card.");
    println!("  You can now insert the SD card into your Raspberry Pi Zero 2W.");
}

/// Pure comparison: do the source and target card IDs indicate the same card?
///
/// Returns `true` only when both IDs are `Some` and equal.
fn card_ids_match(source: Option<&str>, target: Option<&str>) -> bool {
    matches!((source, target), (Some(s), Some(t)) if s == t)
}

/// Which `secret_keys.enc*` formats the source carries, read from the
/// filenames alone rather than inferred from firmware age.
fn key_format_summary(pin_blobs: &[(String, Vec<u8>)]) -> &'static str {
    let has_v1 = pin_blobs.iter().any(|(n, _)| n == "secret_keys.enc");
    let has_v2 = pin_blobs.iter().any(|(n, _)| n == "secret_keys.enc.v2");
    match (has_v1, has_v2) {
        (true, true) => "v1 + v2 (migration pending)",
        (false, true) => "v2",
        (true, false) => "v1 (legacy)",
        (false, false) => "unrecognized",
    }
}

/// Print a short provenance summary before proceeding: which key-blob format
/// the source carries, and a warning when it has no flash manifest — meaning
/// it was not produced by this tool (e.g. written with `dd`), which also
/// degrades the same-card swap guard.
fn describe_source(backup: &SourceBackup) {
    utils::info(&format!(
        "Source key format: {}",
        key_format_summary(&backup.pin_blobs)
    ));
    if backup.source_card_id.is_none() {
        utils::warning(
            "Source card has no flash manifest: it was not flashed by this tool \
             (e.g. written with dd). Keys will still be restored.",
        );
    }
}

/// Warn the user if the source card's network differs from or cannot be
/// verified against the node's network.
///
/// Returns `Ok(true)` if networks match or the user confirms anyway.
/// Returns `Ok(false)` if the user declines to proceed.
/// Defaults to NO for safety — user must explicitly opt in.
pub fn warn_network_mismatch(
    backup: &SourceBackup,
    chain_info: &crate::watermark::ChainInfo,
    yes: bool,
) -> Result<bool> {
    describe_source(backup);
    match backup.source_chain_id.as_deref() {
        Some(source_id) if source_id == chain_info.id => return Ok(true),
        Some(source_id) => {
            let source_name = backup.source_chain_name.as_deref().unwrap_or("(unknown)");
            println!();
            utils::warning(&format!(
                "Network mismatch!\n  \
                 Source card: {} ({})\n  \
                 Node:        {} ({})\n  \
                 \n  \
                 The source card was configured for a different network than the\n  \
                 connected node. The restored device will use the node's network.\n  \
                 If this is wrong, re-run with --endpoint pointing to the correct node.",
                source_name, source_id, chain_info.name, chain_info.id,
            ));
        }
        None => {
            println!();
            utils::warning(&format!(
                "Could not determine the source card's network.\n  \
                 Node: {} ({})\n  \
                 \n  \
                 The source card has no chain info, so its network cannot be\n  \
                 checked. The restored device will use the node's network. Make\n  \
                 sure your --endpoint points to the correct network.",
                chain_info.name, chain_info.id,
            ));
        }
    }
    println!();

    if yes {
        utils::info("Auto-confirmed (--yes)");
        return Ok(true);
    }

    let proceed = inquire::Confirm::new("Proceed with restore?")
        .with_default(false)
        .with_render_config(utils::create_orange_theme())
        .prompt()?;

    Ok(proceed)
}

/// Show a destructive operation warning with key/chain details and require
/// the user to type the device name to confirm.
///
/// Returns `true` if the user confirms, `false` if cancelled.
/// Automatically confirms when `yes` is `true`.
pub fn confirm_restore_operation(
    target: &image::BlockDevice,
    keys: &[NamedKey],
    chain_info: &crate::watermark::ChainInfo,
    yes: bool,
) -> Result<bool> {
    let warning_msg = "ALL DATA ON THIS DEVICE WILL BE PERMANENTLY ERASED!";

    // Build info lines for the box
    let mut lines = vec![
        format!("Target: {}", target.path.display()),
        format!("Model:  {}", target.model),
        format!("Size:   {}", target.size),
    ];

    for key in keys {
        let label = friendly_key_label(&key.alias);
        lines.push(format!("{label}: {}", key.address.to_b58check()));
    }

    lines.push(format!("Chain: {} ({})", chain_info.name, chain_info.id));
    lines.push(format!(
        "Head Level: {}",
        utils::format_with_separators(chain_info.level)
    ));

    println!();
    println!(
        "  {}",
        "╔══════════════════════════════════════════════════════════╗".red()
    );
    println!(
        "  {}  {:^54}  {}",
        "║".red(),
        "⚠  WARNING: DESTRUCTIVE OPERATION".red().bold(),
        "║".red()
    );
    println!(
        "  {}",
        "╠══════════════════════════════════════════════════════════╣".red()
    );
    for line in &lines {
        println!("  {}  {:<54}  {}", "║".red(), line, "║".red());
    }
    println!(
        "  {}",
        "╠══════════════════════════════════════════════════════════╣".red()
    );
    println!("  {}  {:^54}  {}", "║".red(), warning_msg.red(), "║".red());
    println!(
        "  {}",
        "╚══════════════════════════════════════════════════════════╝".red()
    );

    if yes {
        utils::warning("Auto-confirming due to --yes flag");
        return Ok(true);
    }

    let prompt = format!("Type '{}' to confirm (or 'q' to cancel):", target.name);
    loop {
        let response = inquire::Text::new(&prompt)
            .with_render_config(utils::create_orange_theme())
            .prompt()
            .context("Failed to get confirmation")?;

        let response_lower = response.trim().to_lowercase();

        if response_lower == target.name.to_lowercase() {
            return Ok(true);
        }

        if response_lower == "q" || response_lower == "quit" || response_lower == "cancel" {
            return Ok(false);
        }

        println!(
            "  {} Expected '{}', got '{}'. Try again.",
            "✗".red(),
            target.name,
            response.trim()
        );
    }
}

/// Determine if single-reader mode is needed.
///
/// Returns true if the source and target are (or would be) the same device,
/// meaning the user needs to swap cards in the same reader.
pub fn is_single_reader_mode(
    restore_from: &Path,
    device: Option<&Path>,
    detected_devices: &[image::BlockDevice],
) -> bool {
    if let Some(dev) = device {
        // Explicit --device matches --restore-keys
        dev == restore_from
    } else {
        // No --device: single reader if there's no second device available.
        // This covers: no devices detected (card not inserted yet), or only
        // the restore_from device detected.
        let other_devices = detected_devices
            .iter()
            .filter(|d| d.path != restore_from)
            .count();
        other_devices == 0
    }
}

/// Read the media sector count from sysfs. Returns 0 if no media is present.
fn device_media_sectors(device: &Path) -> u64 {
    let device_name = device.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let size_path = format!("/sys/block/{device_name}/size");
    std::fs::read_to_string(size_path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Format a sector count as a human-readable size string.
fn format_sectors(sectors: u64) -> String {
    const SECTOR: u64 = 512;
    const GB: u64 = 1_000_000_000;
    const MB: u64 = 1_000_000;
    let bytes = sectors * SECTOR;
    if bytes >= GB {
        format!("{}.{}G", bytes / GB, (bytes % GB) * 10 / GB)
    } else {
        format!("{}M", bytes / MB)
    }
}

/// Describe the card currently in the reader for status display.
///
/// Returns a string like "29.7G, 4 partitions, russignol" or "29.7G, empty".
fn describe_card(device: &Path) -> String {
    let sectors = device_media_sectors(device);
    if sectors == 0 {
        return "no media".into();
    }
    let size = format_sectors(sectors);

    // Count visible partition nodes
    let mut partitions = 0u8;
    for i in 1..=8 {
        if get_partition_path(device, i).exists() {
            partitions += 1;
        }
    }

    // A russignol card has 4 partitions with p3 (f2fs data) and p4 (f2fs watermarks)
    let p3 = get_partition_path(device, 3);
    let p4 = get_partition_path(device, 4);
    let card_type = if partitions == 4 && p3.exists() && p4.exists() {
        "russignol"
    } else if partitions == 0 {
        "empty"
    } else {
        "unknown layout"
    };

    format!(
        "{size}, {partitions} partition{}, {card_type}",
        if partitions == 1 { "" } else { "s" }
    )
}

/// Wait for a card swap in a card reader, expecting the **target** card.
///
/// Equivalent to `wait_for_card_swap_labeled(device, "target")`.
pub(crate) fn wait_for_card_swap(device: &Path) {
    wait_for_card_swap_labeled(device, "target");
}

/// Wait for a card swap in a card reader.
///
/// A USB card reader keeps its `/dev/sdX` block device even when no card is
/// inserted — only the media size drops to zero. A built-in MMC reader
/// instead deletes the `/dev/mmcblkN` node on removal and recreates it on
/// insertion, so the loop conditions check node existence alongside media
/// size. This function:
/// 1. Waits for the old card to be **removed** (media sectors → 0 or node gone)
/// 2. Waits for the new card to be **inserted** (node present, media sectors > 0)
/// 3. Runs `udevadm settle` to let the kernel finish initializing the device
///
/// Both phases poll indefinitely (Ctrl-C to abort). `label` is shown in
/// spinners (e.g. "source" or "target").
fn wait_for_card_swap_labeled(device: &Path, label: &str) {
    // Phase 1: wait for card removal (media disappears)
    if device_media_sectors(device) > 0 {
        let desc = describe_card(device);
        let spinner = progress::create_spinner(&format!("Card present ({desc}) — remove it"));
        while device_media_sectors(device) > 0 && device.exists() {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        spinner.finish_and_clear();
        utils::success("Card removed");
    }

    wait_for_card_present(device, label);
}

/// Wait for a card to be present in a known reader node and udev to settle.
///
/// Polls sysfs media presence indefinitely (Ctrl-C to abort) — a USB reader
/// keeps its `/dev/sdX` node with zero media when empty, so node existence
/// alone is not enough. `label` is shown in the spinner (e.g. "source").
pub(crate) fn wait_for_card_present(device: &Path, label: &str) {
    let spinner = progress::create_spinner(&format!("No card — insert {label} card"));
    while !(device.exists() && device_media_sectors(device) > 0) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    spinner.finish_and_clear();

    let spinner = progress::create_spinner("Card detected — waiting for kernel to initialize");
    utils::run_best_effort(
        "udevadm",
        &["settle", "--timeout=5"],
        "Failed to wait for udev to settle after card insertion",
    );
    spinner.finish_and_clear();

    let desc = describe_card(device);
    utils::success(&format!("{} card ready ({desc})", uppercase_first(label)));
}

/// Capitalize the first character of a string.
pub(crate) fn uppercase_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// Ensure partition device nodes are visible for the source card.
///
/// After card insertion, the kernel may not have created device nodes for
/// all partitions yet. This triggers a partition table re-read and polls
/// briefly for p3 and p4 to appear.
pub fn ensure_source_partitions_visible(device: &Path) -> Result<()> {
    let p3_path = get_partition_path(device, 3);
    let p4_path = get_partition_path(device, 4);

    if p3_path.exists() && p4_path.exists() {
        return Ok(());
    }

    // Re-read partition table to make kernel aware of all partitions
    image::reread_partition_table(device);

    // Poll for partition nodes (5-second timeout)
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if p3_path.exists() && p4_path.exists() {
            return Ok(());
        }
        if std::time::Instant::now() > deadline {
            // Partitions genuinely don't exist on this card
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// Run the keyed-flash workflow for single-reader mode (card swap)
pub fn run_single_reader_restore(
    source: &dyn CardSource,
    restore_from: &Path,
    job: FlashJob<'_>,
) -> Result<()> {
    // Step 1: Read source card, auto-detecting it if the reader is empty.
    if device_media_sectors(restore_from) == 0 {
        wait_for_card_present(restore_from, "source");
    }

    // Probe before the source read and card swap: recovery may re-exec the
    // process (sg), restarting the flow, and the reader's device node has
    // the same permissions whichever card is inserted.
    let privilege = device_access::probe_write_access(restore_from, None, job.yes)?;

    let backup = loop {
        match source.read(restore_from) {
            Ok(backup) => break backup,
            // A fatal error (e.g. missing eCryptfs module) won't be fixed by
            // another card — abort with the underlying cause.
            Err(e) => match e.downcast::<AbortRead>() {
                Ok(abort) => return Err(abort.0),
                Err(e) => {
                    utils::warning(&format!(
                        "Could not read source card: {e:#}\n  \
                         Please insert the correct SOURCE card."
                    ));
                    wait_for_card_swap_labeled(restore_from, "source");
                }
            },
        }
    };

    // Check for network mismatch before asking user to swap cards
    if !warn_network_mismatch(&backup, job.chain_info, job.yes)? {
        utils::info(&format!("{} cancelled", uppercase_first(source.noun())));
        println!();
        return Ok(());
    }

    // Capture the source card's identity while it's still inserted, so the swap
    // guard below can detect that it was never removed.
    let source_id = source.identity(restore_from);
    if source_id.is_none() {
        utils::warning(
            "Cannot identify the source card (no flash manifest or partition UUID).\n  \
             Same-card swap detection is disabled — be sure to insert a DIFFERENT\n  \
             TARGET card before continuing, or the source will be overwritten.",
        );
    }

    // Step 2: Swap to target card — auto-detect via media presence
    utils::info("Remove SOURCE card from the reader, then insert TARGET card");
    wait_for_card_swap(restore_from);

    // Verify the user actually swapped cards, looping until they do
    while card_ids_match(
        source_id.as_deref(),
        source.identity(restore_from).as_deref(),
    ) {
        utils::warning(
            "This is the same card that was just read (source card).\n  \
             Please swap it for the TARGET card.",
        );
        wait_for_card_swap(restore_from);
    }

    // Look up device info for the warning box
    let target = image::lookup_block_device(restore_from)
        .unwrap_or_else(|_| image::BlockDevice::from_path(restore_from));

    let named_keys = keys_to_restore(&backup)?;

    // Confirm before flashing
    if !confirm_restore_operation(&target, &named_keys, job.chain_info, job.yes)? {
        utils::info(&format!("{} cancelled", uppercase_first(source.noun())));
        println!();
        return Ok(());
    }

    // Step 3: Flash, partition, and write keys
    let rootfs_sha256 =
        image::flash_image_to_device(job.image, restore_from, job.uncompressed_size, privilege)?;
    image::reread_partition_table(restore_from);

    create_and_format_partitions(restore_from, privilege)?;
    write_backup_to_target(restore_from, &backup, job.chain_info, privilege)?;

    image::write_flash_manifest(restore_from, job.metadata, rootfs_sha256)
        .context("Failed to write flash manifest")?;

    verify_target(restore_from)?;

    print_restore_success(source.noun());
    Ok(())
}

/// Run the keyed-flash workflow for dual-reader mode (both cards accessible).
///
/// The source has already been read; `noun` ("restore"/"migrate") only shapes
/// user-facing wording.
pub fn run_dual_reader_restore(
    target: &image::BlockDevice,
    backup: &SourceBackup,
    noun: &str,
    job: FlashJob<'_>,
    privilege: FlashPrivilege,
) -> Result<()> {
    let named_keys = keys_to_restore(backup)?;

    // Confirm before flashing
    if !confirm_restore_operation(target, &named_keys, job.chain_info, job.yes)? {
        utils::info(&format!("{} cancelled", uppercase_first(noun)));
        println!();
        return Ok(());
    }

    // Step 1: Flash target card
    let rootfs_sha256 =
        image::flash_image_to_device(job.image, &target.path, job.uncompressed_size, privilege)?;
    image::reread_partition_table(&target.path);

    // Step 2: Create partitions and write backup
    create_and_format_partitions(&target.path, privilege)?;
    write_backup_to_target(&target.path, backup, job.chain_info, privilege)?;

    image::write_flash_manifest(&target.path, job.metadata, rootfs_sha256)
        .context("Failed to write flash manifest")?;

    verify_target(&target.path)?;

    print_restore_success(noun);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use russignol_signer_lib::{Scheme, base58check};

    /// Returns `true` when the source card has a chain ID that differs from the node's.
    ///
    /// Returns `false` when source has no chain ID (pre-chain-info card, skip check)
    /// or when the IDs match.
    fn chain_ids_mismatch(source_chain_id: Option<&str>, node_chain_id: &str) -> bool {
        matches!(source_chain_id, Some(id) if id != node_chain_id)
    }

    #[test]
    fn test_source_backup_zeroize() {
        let mut backup = SourceBackup {
            pin_blobs: vec![
                ("secret_keys.enc".into(), vec![1, 2, 3, 4]),
                ("secret_keys.enc.v2".into(), vec![10, 11, 12]),
            ],
            public_keys: vec![5, 6, 7],
            public_key_hashs: vec![8, 9],
            source_card_id: Some("a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8".into()),
            source_chain_id: Some("NetXdQprcVkpaWU".into()),
            source_chain_name: Some("TEZOS_MAINNET".into()),
        };

        backup.zeroize();

        assert_eq!(backup.pin_blobs, [] as [(String, Vec<u8>); 0]);
        assert_eq!(backup.public_keys, [] as [u8; 0]);
        assert_eq!(backup.public_key_hashs, [] as [u8; 0]);
        assert_eq!(backup.source_card_id, None);
        assert_eq!(backup.source_chain_id, None);
        assert_eq!(backup.source_chain_name, None);
    }

    #[test]
    fn key_format_summary_classifies_by_filename() {
        assert_eq!(
            key_format_summary(&[("secret_keys.enc.v2".into(), vec![1])]),
            "v2"
        );
        assert_eq!(
            key_format_summary(&[("secret_keys.enc".into(), vec![1])]),
            "v1 (legacy)"
        );
        assert_eq!(
            key_format_summary(&[
                ("secret_keys.enc".into(), vec![1]),
                ("secret_keys.enc.v2".into(), vec![1]),
            ]),
            "v1 + v2 (migration pending)"
        );
        assert_eq!(key_format_summary(&[]), "unrecognized");
    }

    /// A keys partition as the restore writes one, through the writer that
    /// writes it: a hand-rolled layout is a second copy of the format, and a
    /// verifier tested against it stays green while the card it checks moves.
    fn write_complete_keys_dir(p: &Path) {
        write_complete_keys_dir_for(p, "NetXdQprcVkpaWU", "TEZOS_MAINNET");
    }

    fn write_complete_keys_dir_for(p: &Path, chain_id: &str, chain_name: &str) {
        let mut backup = backup_naming(&[]);
        backup.pin_blobs = vec![("secret_keys.enc.v2".to_string(), b"blob".to_vec())];
        backup.public_keys = b"pk".to_vec();
        let chain = crate::watermark::ChainInfo {
            id: chain_id.to_string(),
            level: 1,
            name: chain_name.to_string(),
            blocks_per_cycle: 10800,
        };
        write_keys_partition(p, &backup, &chain).unwrap();
    }

    /// A source card from before `chain_info.json` existed reads as no chain,
    /// which skips the mismatch check; one whose file will not read is a
    /// card the restore stops on, rather than one it reads as no chain.
    #[test]
    fn source_chain_info_tells_a_missing_file_from_one_that_will_not_read() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(source_chain_info(dir.path()).unwrap(), (None, None));

        fs::write(dir.path().join("chain_info.json"), b"{not json").unwrap();
        assert!(source_chain_info(dir.path()).is_err());

        fs::write(
            dir.path().join("chain_info.json"),
            br#"{"id":"NetXmainnet","name":"Mainnet","blocks_per_cycle":10800}"#,
        )
        .unwrap();
        assert_eq!(
            source_chain_info(dir.path()).unwrap(),
            (Some("NetXmainnet".to_string()), Some("Mainnet".to_string()))
        );
    }

    #[test]
    fn verify_keys_partition_accepts_complete_dir() {
        let dir = tempfile::tempdir().unwrap();
        write_complete_keys_dir(dir.path());
        assert!(verify_keys_partition(dir.path()).is_ok());
    }

    #[test]
    fn verify_keys_partition_rejects_missing_blob() {
        let dir = tempfile::tempdir().unwrap();
        write_complete_keys_dir(dir.path());
        fs::remove_file(dir.path().join("secret_keys.enc.v2")).unwrap();
        assert!(verify_keys_partition(dir.path()).is_err());
    }

    #[test]
    fn verify_keys_partition_rejects_empty_public_keys() {
        let dir = tempfile::tempdir().unwrap();
        write_complete_keys_dir(dir.path());
        fs::write(dir.path().join("public_keys"), b"").unwrap();
        assert!(verify_keys_partition(dir.path()).is_err());
    }

    #[test]
    fn verify_keys_partition_rejects_bad_chain_info() {
        let dir = tempfile::tempdir().unwrap();
        write_complete_keys_dir_for(dir.path(), "", "");
        assert!(verify_keys_partition(dir.path()).is_err());
    }

    #[test]
    fn test_card_ids_match_both_same() {
        assert!(card_ids_match(Some("aabbccdd"), Some("aabbccdd")));
    }

    #[test]
    fn test_card_ids_match_both_different() {
        assert!(!card_ids_match(Some("aabbccdd"), Some("11223344")));
    }

    #[test]
    fn test_card_ids_match_source_none() {
        assert!(!card_ids_match(None, Some("aabbccdd")));
    }

    #[test]
    fn test_card_ids_match_target_none() {
        assert!(!card_ids_match(Some("aabbccdd"), None));
    }

    #[test]
    fn safe_pin_blob_filename_accepts_canonical_names() {
        assert!(is_safe_pin_blob_filename("secret_keys.enc"));
        assert!(is_safe_pin_blob_filename("secret_keys.enc.v2"));
        assert!(is_safe_pin_blob_filename("secret_keys.enc.tmp"));
    }

    #[test]
    fn safe_pin_blob_filename_rejects_path_traversal() {
        assert!(!is_safe_pin_blob_filename("../etc/shadow"));
        assert!(!is_safe_pin_blob_filename(".."));
        assert!(!is_safe_pin_blob_filename("."));
        assert!(!is_safe_pin_blob_filename(
            "secret_keys.enc/../../etc/passwd"
        ));
        assert!(!is_safe_pin_blob_filename("secret_keys.enc\\bad"));
    }

    #[test]
    fn safe_pin_blob_filename_rejects_control_bytes() {
        assert!(!is_safe_pin_blob_filename("secret_keys.enc\x01"));
        assert!(!is_safe_pin_blob_filename("secret_keys.enc\n"));
        assert!(!is_safe_pin_blob_filename("secret_keys.enc\0"));
    }

    #[test]
    fn safe_pin_blob_filename_rejects_wrong_prefix() {
        assert!(!is_safe_pin_blob_filename(""));
        assert!(!is_safe_pin_blob_filename("public_keys"));
        assert!(!is_safe_pin_blob_filename("secret_keys.en"));
    }

    #[test]
    fn test_card_ids_match_both_none() {
        assert!(!card_ids_match(None, None));
    }

    #[test]
    fn test_chain_ids_mismatch_different() {
        assert!(chain_ids_mismatch(
            Some("NetXdQprcVkpaWU"),
            "NetXnHfVqm9iesp"
        ));
    }

    #[test]
    fn test_chain_ids_mismatch_same() {
        assert!(!chain_ids_mismatch(
            Some("NetXdQprcVkpaWU"),
            "NetXdQprcVkpaWU"
        ));
    }

    #[test]
    fn test_chain_ids_mismatch_source_none() {
        assert!(!chain_ids_mismatch(None, "NetXdQprcVkpaWU"));
    }

    #[test]
    fn test_partition_layout_from_sfdisk_json() {
        // Simulate a 32GB SD card with boot (p1) and rootfs (p2)
        let disk_size_sectors: u64 = 62_521_344; // ~32GB
        let json = serde_json::json!({
            "partitiontable": {
                "partitions": [
                    { "start": 8192_u64, "size": 524_288_u64, "type": "c" },     // p1: boot (256MB)
                    { "start": 532_480_u64, "size": 4_194_304_u64, "type": "83" }  // p2: rootfs (2GB)
                ]
            }
        });

        let layout = calculate_layout_from_json(&json, disk_size_sectors).unwrap();

        // p2 ends at sector 532480 + 4194304 = 4726784
        // p2 end bytes = 4726784 * 512 = 2420113408
        // align_up(2420113408, 16MB) = align_up(2420113408, 16777216)
        //   = ceil(2420113408 / 16777216) * 16777216 = 145 * 16777216 = 2432696320
        // keys_start_sector = 2432696320 / 512 = 4751360
        let expected_keys_start =
            russignol_storage::align_up((532_480 + 4_194_304) * SECTOR_SIZE, MIN_ALIGNMENT)
                / SECTOR_SIZE;
        assert_eq!(layout.keys_start_sector, expected_keys_start);

        // keys_size = 64 MiB / 512 = 131072 sectors
        assert_eq!(
            layout.keys_size_sectors,
            russignol_storage::KEYS_PARTITION_SIZE / SECTOR_SIZE
        );

        // data_start = keys_start + keys_size
        assert_eq!(
            layout.data_start_sector,
            layout.keys_start_sector + layout.keys_size_sectors
        );
        // data_size = 256 MiB / 512 = 524288 sectors
        assert_eq!(
            layout.data_size_sectors,
            russignol_storage::DATA_PARTITION_SIZE / SECTOR_SIZE
        );
    }

    #[test]
    fn test_partition_layout_insufficient_space() {
        // Tiny disk: 100MB
        let disk_size_sectors = 100 * 1024 * 1024 / SECTOR_SIZE; // 204800
        let json = serde_json::json!({
            "partitiontable": {
                "partitions": [
                    { "start": 8192_u64, "size": 16_384_u64, "type": "c" },
                    { "start": 24_576_u64, "size": 131_072_u64, "type": "83" }
                ]
            }
        });

        let result = calculate_layout_from_json(&json, disk_size_sectors);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Insufficient disk space")
        );
    }

    fn wallet(entries: &[(&str, &str)]) -> Vec<u8> {
        let entries: Vec<serde_json::Value> = entries
            .iter()
            .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
            .collect();
        serde_json::to_vec(&entries).unwrap()
    }

    fn address(scheme: Scheme, byte: u8) -> PublicKeyHash {
        PublicKeyHash::from_bytes(scheme, &[byte; 20]).expect("twenty bytes are an address")
    }

    /// A key of either scheme the device signs under is read; an address of
    /// another scheme is an operator's own entry and is passed over.
    #[test]
    fn extract_named_keys_reads_each_device_scheme_and_passes_others_over() {
        let tz4 = address(Scheme::Bls, 1);
        let tz6 = address(Scheme::Xmss, 2);
        let tz1 = base58check::encode(&[6, 161, 159], &[3; 20]);
        let json = wallet(&[
            ("consensus_tz4", &tz4.to_b58check()),
            ("consensus_tz6", &tz6.to_b58check()),
            ("payer", &tz1),
        ]);

        let keys = extract_named_keys(&json).unwrap();

        assert_eq!(
            keys.iter()
                .map(|k| (k.alias.as_str(), k.address))
                .collect::<Vec<_>>(),
            [("consensus_tz4", tz4), ("consensus_tz6", tz6)]
        );
    }

    /// An address that will not decode is a wallet the device cannot read, so
    /// it stops the restore rather than being passed over like another scheme's.
    #[test]
    fn extract_named_keys_rejects_an_address_that_will_not_decode() {
        let mut corrupt = address(Scheme::Bls, 1).to_b58check();
        let last = corrupt.pop().unwrap();
        corrupt.push(if last == '1' { '2' } else { '1' });

        let err = extract_named_keys(&wallet(&[("consensus_tz4", &corrupt)])).unwrap_err();

        assert!(err.to_string().contains("consensus_tz4"), "{err:#}");
    }

    fn backup_naming(entries: &[(&str, &str)]) -> SourceBackup {
        SourceBackup {
            pin_blobs: Vec::new(),
            public_keys: Vec::new(),
            public_key_hashs: wallet(entries),
            source_card_id: None,
            source_chain_id: None,
            source_chain_name: None,
        }
    }

    /// A source holding an XMSS key is refused whole, named by the alias the
    /// operator would provision afresh; one holding BLS keys alone is carried.
    #[test]
    fn a_source_holding_an_xmss_key_is_refused() {
        let consensus = address(Scheme::Bls, 1).to_b58check();
        let companion = address(Scheme::Bls, 2).to_b58check();
        let tz6 = address(Scheme::Xmss, 3).to_b58check();

        let err = keys_to_restore(&backup_naming(&[
            ("consensus_tz4", &consensus),
            ("companion_tz4", &companion),
            ("consensus_tz6", &tz6),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("consensus_tz6"), "{err:#}");

        let carried = keys_to_restore(&backup_naming(&[
            ("consensus_tz4", &consensus),
            ("companion_tz4", &companion),
        ]))
        .unwrap();
        assert_eq!(carried.len(), 2);
    }

    #[test]
    fn extract_named_keys_rejects_malformed_input() {
        // A non-empty but unparseable blob must error, not silently yield zero
        // keys (which would skip watermark seeding and pass a vacuous verify).
        assert!(extract_named_keys(b"invalid json").is_err());
    }

    #[test]
    fn extract_named_keys_allows_valid_but_keyless() {
        // A valid, genuinely keyless array is not an error.
        assert!(extract_named_keys(b"[]").unwrap().is_empty());
    }

    #[test]
    fn test_single_reader_detection_same_device() {
        let restore_from = Path::new("/dev/sdb");
        let device = Some(Path::new("/dev/sdb"));
        assert!(is_single_reader_mode(restore_from, device, &[]));
    }

    #[test]
    fn test_single_reader_detection_different_device() {
        let restore_from = Path::new("/dev/sdb");
        let device = Some(Path::new("/dev/sdc"));
        assert!(!is_single_reader_mode(restore_from, device, &[]));
    }

    #[test]
    fn test_single_reader_detection_auto_only_one() {
        let restore_from = Path::new("/dev/sdb");
        let devices = vec![image::BlockDevice {
            name: "sdb".to_string(),
            path: PathBuf::from("/dev/sdb"),
            transport: "usb".to_string(),
            size: "32G".to_string(),
            model: "Card Reader".to_string(),
        }];
        assert!(is_single_reader_mode(restore_from, None, &devices));
    }

    #[test]
    fn test_single_reader_detection_no_devices_detected() {
        // No media inserted yet -- still single reader
        let restore_from = Path::new("/dev/sdb");
        assert!(is_single_reader_mode(restore_from, None, &[]));
    }

    #[test]
    fn test_single_reader_detection_auto_multiple() {
        let restore_from = Path::new("/dev/sdb");
        let devices = vec![
            image::BlockDevice {
                name: "sdb".to_string(),
                path: PathBuf::from("/dev/sdb"),
                transport: "usb".to_string(),
                size: "32G".to_string(),
                model: "Reader 1".to_string(),
            },
            image::BlockDevice {
                name: "sdc".to_string(),
                path: PathBuf::from("/dev/sdc"),
                transport: "usb".to_string(),
                size: "32G".to_string(),
                model: "Reader 2".to_string(),
            },
        ];
        assert!(!is_single_reader_mode(restore_from, None, &devices));
    }

    #[test]
    fn read_pin_blobs_v1_only() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("secret_keys.enc"), b"v1-payload").unwrap();
        // Sibling files must be ignored
        fs::write(dir.path().join("public_keys"), b"pk").unwrap();

        let blobs = read_pin_blobs(dir.path()).unwrap();

        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].0, "secret_keys.enc");
        assert_eq!(blobs[0].1, b"v1-payload");
    }

    #[test]
    fn read_pin_blobs_v2_only() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("secret_keys.enc.v2"), b"v2-payload").unwrap();

        let blobs = read_pin_blobs(dir.path()).unwrap();

        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].0, "secret_keys.enc.v2");
        assert_eq!(blobs[0].1, b"v2-payload");
    }

    #[test]
    fn read_pin_blobs_both_present_sorted() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("secret_keys.enc.v2"), b"v2-payload").unwrap();
        fs::write(dir.path().join("secret_keys.enc"), b"v1-payload").unwrap();

        let blobs = read_pin_blobs(dir.path()).unwrap();

        assert_eq!(blobs.len(), 2);
        assert_eq!(blobs[0].0, "secret_keys.enc");
        assert_eq!(blobs[0].1, b"v1-payload");
        assert_eq!(blobs[1].0, "secret_keys.enc.v2");
        assert_eq!(blobs[1].1, b"v2-payload");
    }

    #[test]
    fn read_pin_blobs_no_blob_returns_setup_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("public_keys"), b"pk").unwrap();

        let err = read_pin_blobs(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("has this device completed setup?"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn write_pin_blobs_round_trip_two_entries() {
        let dir = tempfile::tempdir().unwrap();
        let pin_blobs = vec![
            ("secret_keys.enc".to_string(), b"v1-payload".to_vec()),
            ("secret_keys.enc.v2".to_string(), b"v2-payload".to_vec()),
        ];

        write_pin_blobs(dir.path(), &pin_blobs).unwrap();

        assert_eq!(
            fs::read(dir.path().join("secret_keys.enc")).unwrap(),
            b"v1-payload"
        );
        assert_eq!(
            fs::read(dir.path().join("secret_keys.enc.v2")).unwrap(),
            b"v2-payload"
        );
    }
}
