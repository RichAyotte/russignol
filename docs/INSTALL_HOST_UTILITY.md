# Automated Installation Guide

Install Russignol using the `russignol` host utility for automated setup.

## Prerequisites

### Hardware

See [Hardware](HARDWARE.md) for part numbers, lookalikes to avoid, and where to order.

### Software

- [Octez](https://tezos.gitlab.io/introduction/howtoget.html) with a running, synced node
- `octez-client` with an existing baker key
- Linux host with glibc 2.28 or newer (Debian 10+, Ubuntu 18.04+, RHEL 8+; Debian/Ubuntu recommended)

> **Note:** If `octez-client` is missing, `russignol setup` offers to install the official Octez static binaries (sha256-verified, installed to `~/.local/bin`, no root required).

Install required packages:

```bash
sudo apt install curl xz-utils iproute2 usbutils parted
```

## Step 1: Download

Download the latest release for your architecture:

**x86_64:**

```bash
curl -Lo russignol https://github.com/RichAyotte/russignol/releases/latest/download/russignol-amd64 && chmod +x russignol
```

**ARM64:**

```bash
curl -Lo russignol https://github.com/RichAyotte/russignol/releases/latest/download/russignol-aarch64 && chmod +x russignol
```

## Step 2: Install

Install the utility to `~/.local/bin/russignol`:

```bash
./russignol install
```

Ensure `~/.local/bin` is in your PATH.

## Step 3: Shell Completions

Generate shell completions (supports `bash`, `zsh`, `fish`):

```bash
russignol completions <SHELL>
```

To update the utility later, run `russignol upgrade` (use `--check` to only check for a new version, `--beta` to include pre-releases).

## Step 4: Flash SD Card

Insert an SD card and flash the Russignol image:

```bash
russignol image flash
```

With no image file given, this downloads the latest release and flashes it in one step, auto-detecting your SD card.

This is the supported way to flash a card: it verifies the download checksum, guards against writing the wrong device, and — when restoring keys — verifies the result before reporting success. Flashing another way (see [manual installation](INSTALL_MANUAL.md)) skips those checks.

> **Note:** If your user lacks write access to the SD card device, the utility offers guided recovery: activating existing group membership, adding you to the device's owning group, or running the raw write steps with sudo.

The utility will:
1. Download the latest SD card image
2. Detect available SD cards
3. Prompt for confirmation
4. Flash and verify the image

### Reusing Keys from an Existing Card

Two options carry keys onto the new card during flashing (both also work when flashing a local image, e.g. `russignol image flash <path> --restore-keys`). Both run on Linux only, and both need:

- A reachable Tezos node, from your configuration or `--endpoint`. The new card's chain info and watermark settings come from the node, not from the old card.
- The partitioning and F2FS tools:

  ```bash
  sudo apt install f2fs-tools util-linux
  ```

Both accept an optional source device (e.g. `--restore-keys /dev/sdd`) and auto-detect it when omitted. With two card readers, the utility reads the source card and writes the target card in one pass. With one reader, it reads the source card first, then asks you to remove it and insert the target card, and refuses to continue while the source card is still in the reader. The source card is only read, never written.

A source card not flashed by the host utility (for example one written with `dd`) has no flash manifest; the restore reports it as such, still carries its keys over, and uses the partition-table UUID for the same-card swap guard. After writing, the new card's keys partition and its staged watermark settings are re-read and verified before success is reported.

#### Restoring a Russignol Card

Carry the keys over from an existing Russignol card:

```bash
russignol image flash --restore-keys
```

The new card keeps the old card's PIN.

#### Migrating from a Nomadic Labs Signer

Migrate the two BLS keys from a Nomadic Labs [`tezos-rpi-bls-signer`](https://gitlab.com/nomadic-labs/tezos-rpi-bls-signer) card:

```bash
russignol image flash --migrate-keys
```

The keys are carried over unchanged, so your tz4 addresses stay the same and nothing needs re-registering on chain. Migration also needs:

- The eCryptfs tools, since the old card keeps its keys in an eCryptfs-encrypted directory:

  ```bash
  sudo apt install ecryptfs-utils
  ```

- `sudo`, asked for once at the start, to mount and decrypt the old card's key directory.

The utility asks for two PINs:

1. **Source card PIN**: the PIN of the old card. A wrong PIN is detected when the decrypted keys are read, and the utility asks again.
2. **New russignol PIN**: 5-10 digits, entered twice. The keys are re-encrypted under it, and it is the PIN you enter on the Russignol touchscreen from then on.

Russignol holds one consensus key and one companion key. The utility decides which old key fills each role, in this order:

1. **Flags**: `--consensus-key` and `--companion-key`, each naming an old key by its alias on the old card or by its tz4 address. Give one and the other role takes the remaining key.
2. **On-chain lookup**: with neither flag, the utility asks you to pick your baker from your `octez-client` wallet, then reads that baker's active consensus key from the node. The old key matching it becomes the consensus key.
3. **Card order**: if you skip the lookup, or it fails, the first key on the old card becomes the consensus key and the second the companion key. This needs exactly two keys on the old card.

Get the roles right here: if they end up the opposite way to your on-chain registration, `russignol setup` (Step 6) submits operations setting each key for the role the card gives it, which swaps your registered consensus and companion keys.

> **Warning:** Power off the old signer before your baker starts signing with Russignol, and never run both. The two devices hold the same keys but keep separate watermarks, so running both risks double signing.

## Step 5: Boot and Initialize Device

1. Insert the flashed SD card into your Raspberry Pi Zero 2W
2. Connect the Pi to your baker host with a USB data cable, in the micro-USB socket further from the corner, not the PWR IN socket at the corner
3. Power on (USB provides power)
4. Follow the on-screen setup wizard:
   - **Create PIN**: Enter a 5-10 digit PIN (entered on the touchscreen)
   - **Generate Keys**: The device generates two BLS12-381 signing keys (consensus and companion)
   - **Confirm**: The device displays your new tz4 addresses

A card flashed with `--restore-keys` or `--migrate-keys` already holds its keys, so it skips this wizard. Unlock it with your PIN instead: the old card's PIN after a restore, or the new russignol PIN you chose during a migration.

> **Note:** The PIN is entered directly on the e-ink touchscreen and never crosses the USB connection.

## Step 6: Run Automated Setup

Once the device is initialized and unlocked, run the setup utility:

```bash
russignol setup
```

The utility automatically:
1. **Detects the USB-connected signer** — validates device connectivity
2. **Configures udev rules** — persistent device naming
3. **Configures network** — host address `169.254.1.2/30` on the `russignol` interface (the signer is `169.254.1.1`)
4. **Auto-detects octez-client** — finds your baker configuration
5. **Verifies signer connectivity** — confirms the signer responds and reports both keys
6. **Imports keys** — adds signer keys as remote signers
7. **Assigns keys on-chain** — sets consensus and companion keys

Run it after a restore or migration too: it points `octez-client` at the keys on the Russignol device. A key already active or pending on chain for its role is left as it is, so a migration whose roles match your registration submits no key operations.

If no Tezos node is reachable at the configured RPC endpoint, the utility interactively offers public RPC endpoints (Mainnet and long-running test networks) to select from.

### Setup Options

**Dry run** (simulation only):

```bash
russignol setup --dry-run
```

**Verbose output:**

```bash
russignol setup --verbose
```

**Non-interactive** (accept all prompts):

```bash
russignol setup --yes --baker-key <alias-or-address>
```

`--yes` requires `--baker-key` with your baker's alias or address, since there is no prompt to select one.

**Remote node** (use a different RPC endpoint):

```bash
russignol setup --endpoint http://192.168.1.100:8732
```

The `--endpoint` flag overrides the configured RPC endpoint for a single command. This is useful when your node runs on a different machine or port.

**Remote signer** (connect to a signer at a different address):

```bash
russignol setup --signer-endpoint tcp://192.168.1.50:7732 --skip-hardware-check
```

The `--signer-endpoint` flag connects to a signer at a custom network address instead of the default USB-connected device at `tcp://169.254.1.1:7732`. When specified, the utility skips local USB/network configuration. Add `--skip-hardware-check` when the signer is not attached to this host — USB hardware detection still runs by default and fails without a local device. This is useful when:
- The signer runs on a different machine on your network
- You have multiple signers and want to specify which one to use
- Testing with a remote signer setup

## Step 7: Verify Baker Connection

Confirm your baker can reach the signer.

Check the device is accessible:

```bash
ping -c 3 169.254.1.1
```

Verify keys are imported:

```bash
octez-client list known addresses | grep russignol
```

## Step 8: Start Baking

Start your baker with the hardware signer:

```bash
octez-baker run with local node ~/.tezos-node \
    russignol-consensus russignol-companion \
    --liquidity-baking-toggle-vote pass \
    --dal-node http://127.0.0.1:10732
```

See [Running Octez](https://octez.tezos.com/docs/introduction/howtorun.html) for all options.

## Configuration

The setup utility saves configuration to `~/.config/russignol/config.json`.

View current configuration:

```bash
russignol config show
```

Update settings:

```bash
russignol config set octez-client-dir ~/.octez-client-shadownet
russignol config set rpc-endpoint http://127.0.0.1:8733
```

See [CONFIGURATION.md](../host-utility/CONFIGURATION.md) for detailed configuration options.

## Troubleshooting

### Device Not Detected

Check USB connection:

```bash
lsusb -d 1d6b:0104
```

To confirm it is the Russignol device (and not another gadget with the same ID), check the device strings:

```bash
lsusb -v -d 1d6b:0104 2>/dev/null | grep -i russignol
```

Check kernel messages:

```bash
sudo dmesg -T | tail -20
```

### Network Unreachable

Verify link-local address:

```bash
ip addr show | grep 169.254
```

Re-run setup to reconfigure network:

```bash
russignol setup
```

### Keys Not Found

See [CONFIGURATION.md](../host-utility/CONFIGURATION.md#troubleshooting) for octez-client configuration issues.

## Next Steps

- [Device Operation](DEVICE_OPERATION.md) — Using the device after installation
- [Key Rotation](../host-utility/KEY_ROTATION.md) — Rotate to a new device
- [Manual Installation](INSTALL_MANUAL.md) — Advanced setup without the utility
