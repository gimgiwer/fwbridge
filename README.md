# fwbridge

[![CI](https://github.com/gimgiwer/fwbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/gimgiwer/fwbridge/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.93%2B-orange.svg)](Cargo.toml)
[![Unsafe code forbidden](https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg)](Cargo.toml)

[English](README.md) | [Русский](README-ru.md)

---

## English

Linux bridge for OEM Windows BIOS/UEFI update executables. `fwbridge` unpacks vendor containers, inspects firmware payloads, checks host compatibility, and builds `fwupd` `.cab` archives or standalone UEFI capsules.

It is written in Rust with `#![forbid(unsafe_code)]`. It does not need `innoextract`, `7z`, or `gcab` at runtime.

### Contents

- [What it does](#what-it-does)
- [What it does not do](#what-it-does-not-do)
- [Supported formats](#supported-formats)
- [Commands](#commands)
- [Arch Linux packages](#arch-linux-packages)
- [Quick start](#quick-start)
- [Safety model](#safety-model)
- [Build from source](#build-from-source)

### What it does

Many laptop vendors publish BIOS updates as Windows `.exe` installers instead of LVFS firmware. Those installers often contain signed UEFI payloads (`.fd`, `.cap`, or `isflash.bin`) that the firmware can install through **UEFI Capsule-on-Disk**.

`fwbridge` performs four stages:

1. **Unpack** nested OEM containers with limits for path traversal, entry count, recursion depth, and decompression bombs.
2. **Inspect** firmware images, sidecar metadata (`platform.ini`, `.inf`), embedded PE Authenticode certificates, and `BIOSCR2` X.509 certificates.
3. **Check** the selected payload against the running Linux host in read-only mode. Checks include DMI, ESRT, Capsule-on-Disk, Secure Boot, `CustomSecurity`, kernel lockdown, AC power, battery level, and ESP space.
4. **Package** the payload as a `fwupd` `.cab` with AppStream metadata and a SHA-256 content checksum, or emit a standalone `.cap` file.

### What it does not do

- It never writes `/boot`, `/sys/firmware/efi/efivars`, or `/etc/fwupd`.
- It never flashes firmware. `fwupd` and the platform firmware perform the final installation after an explicit user action and reboot.
- It never disables Secure Boot, kernel lockdown, TPM protections, or firmware rollback checks.
- It does not provide a complete Windows Authenticode verdict. It verifies embedded X.509 signatures and reports the chain, trust status, validity period, and failure reason. PE Authenticode content digests and timestamp countersignatures remain outside the current scope.

### Supported formats

| Category | Supported formats | Notes |
| :--- | :--- | :--- |
| Containers | 7-Zip / 7z-SFX, Inno Setup, NSIS, ZIP / ZIP-SFX, CAB / CAB-SFX, Dell `PFS.HDR.` | Inno (`inno`) and NSIS (`nsis`) are optional Cargo features enabled by default. Dell PFS supports R1/R2 headers with zlib payloads. |
| Firmware payloads | InsydeH2O (`$BVDT$`, `$ESRT`, `$_IFLASH_*`), UEFI `EFI_CAPSULE_HEADER` / FMP v1–v3 (`MSS1`), AMI Aptio V (`$FID`) | All matching offsets are scanned. Header sizes and spans use checked arithmetic. |
| Metadata and certificates | `platform.ini`, Windows `.inf`, PE Authenticode and `BIOSCR2` X.509 certificates | UTF-8 / UTF-16LE BOMs and inline `;` comments are supported. Certificate chains use the local CA bundle when available. |
| Outputs | `fwupd` `.cab`, standalone `.cap`, extracted directory tree | `.cab` contains `firmware.bin` and `firmware.metainfo.xml` with a SHA-256 content checksum. Compression can be `none` or `mszip`. |

### Commands

| Command | Purpose | Key options |
| :--- | :--- | :--- |
| `fwbridge probe` | Read local DMI, ESRT, Capsule-on-Disk, Secure Boot, lockdown, AC/battery, and ESP state. | `--json` |
| `fwbridge inspect <input>` | Unpack and inspect an `.exe`, `.fd`, or `.cap` without changing the host. | `--json`, `--no-host` |
| `fwbridge convert <input> -o <output>` | Verify and package a payload as a `fwupd` `.cab`, with an optional standalone capsule. | `--candidate`, `--guid`, `--fw-version`, `--version-format number\|quad\|triplet\|pair\|hex`, `--vendor`, `--capsule-header none\|bytes28\|bytes4096`, `--capsule-flags`, `--compress none\|mszip`, `--emit-capsule`, `--no-host`, `--force` |
| `fwbridge extract <input> -o <dir>` | Write unpacked payloads, metadata, and EFI tools to a new directory. | `-o, --output` |

### Arch Linux packages

Choose one variant. Each package installs the `fwbridge` command and conflicts with the other variants.

| Package | Source | Install |
| :--- | :--- | :--- |
| [`fwbridge`](https://aur.archlinux.org/packages/fwbridge) | Builds the tagged release from source. | `paru -S fwbridge` |
| [`fwbridge-bin`](https://aur.archlinux.org/packages/fwbridge-bin) | Installs the prebuilt x86_64 GNU/Linux release binary. | `paru -S fwbridge-bin` |
| [`fwbridge-git`](https://aur.archlinux.org/packages/fwbridge-git) | Builds the current `main` branch from Git. | `paru -S fwbridge-git` |

### Quick start

#### 1. Check host readiness

```bash
fwbridge probe
```

Use `--json` when another tool needs machine-readable output.

#### 2. Inspect an OEM installer

```bash
fwbridge inspect ~/Downloads/firmware.exe
fwbridge inspect ~/Downloads/firmware.exe --json
```

`inspect` is read-only. It can inspect the original installer or an extracted firmware image.

#### 3. Build a `fwupd` archive

```bash
fwbridge convert ~/Downloads/firmware.exe -o firmware.cab
```

The default `--capsule-header none` leaves `firmware.bin` unwrapped. The `uefi_capsule` plugin in `fwupd` then adds a 4096-byte `EFI_CAPSULE_HEADER` using the live ESRT capsule flags. Use `--capsule-header bytes28` or `--capsule-header bytes4096` when the vendor format requires a prebuilt header. Add `--emit-capsule firmware.cap` to write a standalone capsule.

#### 4. Review the archive before staging

```bash
fwupdmgr get-details firmware.cab
# or without the fwupd daemon:
fwupdtool get-details firmware.cab
```

`fwupd` may reject unsigned local archives while `OnlyTrusted=true`. A local JCat signature trusted by `/etc/pki/fwupd/` is the preferred long-term setup. Temporarily changing `OnlyTrusted` is an explicit administrative choice and is outside `fwbridge`.

#### 5. Stage through fwupd

```bash
fwupdmgr local-install firmware.cab
```

`local-install` is the fwupd command for a local CAB. `fwbridge` stops before this step. `fwupd` validates the archive, schedules the update, and the platform firmware performs the update after reboot.

### Safety model

- When a package contains several images, `inspect` and `convert` look for a unique ESRT match. If the choice is ambiguous, `inspect` leaves `compatibility` unset and `convert` requires `--candidate` with a unique path or suffix.
- Certificate diagnostics check signatures along a path to a local trust anchor. They do not verify the Authenticode file digest or timestamp.
- Conversion refuses an ESRT GUID mismatch, an unavailable ESRT device list, or a version below the device minimum. `--force` can override compatibility errors except anti-rollback. Use `--no-host` for deliberate offline packaging. `--guid` is applied before compatibility evaluation.
- The tool checks AC power and battery level even when `platform.ini` is missing. Lenovo `83M0` requires AC power and at least 30% battery for the platform update path.
- `ForceFlash ALL=1` and `UpdateFactoryCopy=1` can reset custom Secure Boot keys and EFI `BootOrder` entries on affected Lenovo firmware. Prepare a fallback `/EFI/BOOT/BOOTX64.EFI` and review the warning before rebooting.
- TPM2 PCR 0/7 changes can affect automatic LUKS or BitLocker unlocking.
- Extraction rejects path traversal and symlink traversal, enforces byte/file/entry/depth limits, writes to a private staging directory, and atomically publishes a new output directory. Existing output directories are rejected.

### Build from source

The project uses stable Rust (edition 2024) and supports Rust `1.93` or newer.

```bash
rustup update stable
cargo build --locked --release
# binary: target/release/fwbridge
```

The release profile uses thin LTO, one codegen unit, symbol stripping, and abort-on-panic. Optional unpackers can be selected with `--no-default-features`, `--features inno`, or `--features nsis`. The default feature set enables both optional unpackers.

GitHub Actions runs formatting, Clippy, tests, doctests, the feature matrix, `cargo-deny`, `cargo-audit`, and coverage checks on stable Rust. Tags matching `v*` build `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-musl` release binaries.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution licensing terms before opening a pull request.

### License

Licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`). Alternative or commercial licensing terms are available upon request for portions owned by the project author. Please contact [gimgiwer](https://github.com/gimgiwer).
