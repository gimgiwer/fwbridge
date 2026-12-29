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

Many laptop vendors publish BIOS updates as Windows `.exe` installers instead of LVFS firmware. These installers may contain `.fd`, `.cap`, or `isflash.bin` images. Support for **UEFI Capsule-on-Disk** and the required image format depend on the target device.

`fwbridge` performs four stages:

1. **Unpack** nested OEM containers with limits for path traversal, entry count, recursion depth, and decompression bombs.
2. **Inspect** firmware images, sidecar metadata (`platform.ini`, `.inf`), embedded PE Authenticode certificates, and `BIOSCR2` X.509 certificates.
3. **Check** the selected payload against the running Linux host in read-only mode. Checks include DMI, ESRT, Capsule-on-Disk, Secure Boot, `CustomSecurity`, kernel lockdown, AC power, battery level, and ESP space.
4. **Package** the payload as a `fwupd` `.cab` with AppStream metadata and a SHA-256 content checksum, or emit a standalone `.cap` file.

### What it does not do

- It never writes `/boot`, `/sys/firmware/efi/efivars`, or `/etc/fwupd`.
- It never flashes firmware. `fwupd` and the platform firmware perform the final installation after an explicit user action and reboot.
- It never disables Secure Boot, kernel lockdown, TPM protections, or firmware rollback checks.
- It does not establish who produced the image. Embedded X.509 chains are checked separately against local roots. The tool does not verify the CMS signature, signer authorization, or timestamp.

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

The default `--capsule-header none` preserves the input bytes in `firmware.bin`. Choose `bytes28` or `bytes4096` to add a header. For a separate file, `--emit-capsule firmware.cap` defaults to preserving an existing capsule or adding a 4096-byte header to a raw image.

You can package a custom or modified image without a vendor signature. For an offline build, set the device GUID and image version in your environment and run

```bash
fwbridge convert custom.fd --no-host --guid "$ESRT_GUID" --fw-version "$FW_VERSION" -o custom.cab
```

`--fw-version` sets the release version in the CAB metadata. `--no-host` skips all host checks, including the minimum version check. During installation, `fwupd` and the device can still reject the update.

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
- `inspect --json` reports the PE digest comparison against the first PKCS#7 entry in `package.outer_pe_authenticode_digest` and `package.candidates[].authenticode_digest`. Values are `match`, `mismatch`, `unsigned` (no certificate table), `unavailable` (comparison failed), or `null` (non-PE). These results never block packaging. A match does not prove authenticity.
- FMP conversion requires exactly one well-formed payload image. A raw image inherits the GUID and version from an INF only when the package has one candidate and one applicable INF, both in the same directory with matching filename stems.
- With host checks enabled, `convert` rejects a GUID mismatch, an empty ESRT device list, or a version below the device minimum. It applies `--guid` before checking compatibility. `--force` can override compatibility errors except the minimum version check.
- The tool checks AC power and battery level even when `platform.ini` is missing. Lenovo `83M0` requires AC power and at least 30% battery for the platform update path.
- `ForceFlash ALL=1` and `UpdateFactoryCopy=1` can reset custom Secure Boot keys and EFI `BootOrder` entries on affected Lenovo firmware. Prepare a fallback `/EFI/BOOT/BOOTX64.EFI` and review the warning before rebooting.
- TPM2 PCR 0/7 changes can affect automatic LUKS or BitLocker unlocking.
- `extract` requires Linux with `/proc/self/fd` available. It limits bytes, entries, files, and nesting depth, writes into a private directory (`0700`), then publishes the directory atomically at a new path. Group- or world-writable parent directories must have the sticky bit set.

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
