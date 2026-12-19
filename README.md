# fwbridge

[![CI](https://github.com/gimgiwer/fwbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/gimgiwer/fwbridge/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.93%2B-orange.svg)](Cargo.toml)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Unsafe](https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg)](Cargo.toml)

[English](#english) | [Русский](#русский)

<a name="license"></a>
**License.** Licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`). Alternative or commercial licensing terms are available upon request for portions owned by the project author. Please contact [gimgiwer](https://github.com/gimgiwer).

**Лицензия.** Распространяется под лицензией [GNU General Public License v3.0 или более поздней версии](LICENSE) (`GPL-3.0-or-later`). Для частей, принадлежащих автору проекта, по запросу доступны альтернативные или коммерческие условия лицензирования — свяжитесь с [gimgiwer](https://github.com/gimgiwer).

---

<a name="english"></a>
## English

OEM Windows BIOS/UEFI update executable (`.exe`) to `fwupd` `.cab` and UEFI Capsule-on-Disk bridge for Linux, written in Rust with `#![forbid(unsafe_code)]` and no external `innoextract`, `7z`, or `gcab` tools.

### Contents

- [How it works](#how-it-works)
- [Supported formats](#supported-formats)
- [Commands and options](#commands-and-options)
- [Arch Linux packages](#arch-linux-packages)
- [Quick start](#quick-start)
- [Safety model and caveats](#safety-model-and-caveats)
- [Building from source](#building-from-source)

### How it works

Many laptop vendors (Lenovo Legion/IdeaPad, Asus, Acer, MSI, HP, Dell) publish consumer BIOS updates only as Windows `.exe` installers instead of uploading them to LVFS. Those installers already contain signed UEFI capsules (`.fd`, `.cap`, `isflash.bin`) that the motherboard firmware can flash via **UEFI Capsule-on-Disk** — without Windows, without custom kernel drivers, and without disabling `kernel_lockdown`.

`fwbridge` runs four stages:

1. **Unpack** OEM wrapper containers recursively with strict path-traversal, entry-count, depth, and zip-bomb limits.
2. **Inspect** firmware images, sidecar metadata (`platform.ini`, `.inf`), and embedded PE Authenticode / `BIOSCR2` certificates, including local X.509 chain verification.
3. **Verify** the selected payload read-only against the live Linux host: DMI strings, `fwupdmgr get-devices --json`, `OsIndicationsSupported`, Secure Boot and `CustomSecurity`, kernel lockdown, AC/battery state, and ESP free space.
4. **Package** a valid `fwupd` `.cab` archive (`firmware.bin` plus AppStream `firmware.metainfo.xml` with SHA-256 content checksum) or a standalone `.cap` file.

### Supported formats

| Category | Supported formats | Notes |
| :--- | :--- | :--- |
| Containers | 7-Zip / 7z-SFX, Inno Setup, NSIS, ZIP / ZIP-SFX, CAB / CAB-SFX, Dell `PFS.HDR.` | Inno (`inno`) and NSIS (`nsis`) are optional Cargo features enabled by default; Dell PFS supports R1/R2 headers with zlib payloads. |
| Firmware payloads | InsydeH2O (`$BVDT$`, `$ESRT`, `$_IFLASH_*`), UEFI `EFI_CAPSULE_HEADER` / FMP v1–v3 (`MSS1`), AMI Aptio V (`$FID`) | Scans all matching offsets and validates header sizes with checked arithmetic. |
| Sidecars and metadata | `platform.ini`, Windows `.inf` (including `HKR,,FirmwareId` and `HKR,,FirmwareVersion`), PE Authenticode and `BIOSCR2` X.509 certificates | Handles UTF-8 / UTF-16LE BOM and inline `;` comments. Certificate chains are checked against the local CA bundle when available. |
| Outputs | `fwupd` `.cab` (`firmware.bin` + `firmware.metainfo.xml`), standalone `.cap`, extracted directory tree | `.cab` includes `<checksum filename="firmware.bin" target="content" type="sha256">` and supports `none` or `mszip` compression. |

### Commands and options

| Command | Purpose | Key flags |
| :--- | :--- | :--- |
| `fwbridge probe` | Read local DMI, ESRT devices, Capsule-on-Disk, Secure Boot, lockdown, AC/battery, and ESP state. | `--json` |
| `fwbridge inspect <input>` | Unpack and inspect an `.exe`, `.fd`, or `.cap` package (read-only). | `--json`, `--no-host` |
| `fwbridge convert <input> -o <output>` | Verify and package a payload into a `fwupd` `.cab` archive (and optional `.cap`). | `--candidate`, `--guid`, `--fw-version`, `--version-format`, `--vendor`, `--capsule-header none\|bytes28\|bytes4096`, `--capsule-flags`, `--compress none\|mszip`, `--emit-capsule`, `--no-host`, `--force` |
| `fwbridge extract <input> -o <dir>` | Write unpacked payloads, `platform.ini`, `.inf`, and `.efi` tools to a directory. | `-o, --output` |

### Arch Linux packages

Choose one package variant. They all install the `fwbridge` command and conflict with the other variants.

| Package | Source | Install |
| :--- | :--- | :--- |
| [`fwbridge`](https://aur.archlinux.org/packages/fwbridge) | Builds the tagged release from source. | `paru -S fwbridge` |
| [`fwbridge-bin`](https://aur.archlinux.org/packages/fwbridge-bin) | Installs the prebuilt x86_64 GNU release binary. | `paru -S fwbridge-bin` |
| [`fwbridge-git`](https://aur.archlinux.org/packages/fwbridge-git) | Builds the current `main` branch from Git. | `paru -S fwbridge-git` |

### Quick start

#### 1. Check host Capsule-on-Disk readiness

```bash
fwbridge probe
```

#### 2. Inspect an OEM `.exe` (read-only)

```bash
fwbridge inspect ~/Downloads/rgcn37ww.exe
fwbridge inspect ~/Downloads/rgcn37ww.exe --json
```

#### 3. Convert to a `fwupd` `.cab` archive

```bash
fwbridge convert ~/Downloads/rgcn37ww.exe -o rgcn37ww.cab
```

By default, `fwbridge convert` leaves `firmware.bin` unwrapped (`--capsule-header none`) so `fwupd`'s `uefi_capsule` plugin prepends a 4096-byte `EFI_CAPSULE_HEADER` using your hardware's live ESRT `capsule_flags`. Override this with `--capsule-header bytes28|bytes4096` or write a standalone capsule with `--emit-capsule out.cap`.

#### 4. Verify with `fwupdmgr` before staging

```bash
fwupdmgr get-details rgcn37ww.cab
# or offline without the fwupd daemon:
fwupdtool get-details rgcn37ww.cab
```

Verified output from `fwupd 2.1.10` on a Lenovo Legion R7000 AHP10 (`83M0`):

```text
LENOVO 83M0
│
└─System Firmware:
      Device ID:          1fe435153b220289b1972071582b69a8e401a6cb
      Summary:            UEFI System Resource Table device (Updated via capsule-on-disk)
      Current version:    1931694134
      Minimum Version:    1380122624
      Vendor:             LENOVO (DMI:LENOVO)
      Update State:       Success
      GUID:               be248459-caf2-4b09-af02-69b6a49974c1
      Device Flags:       • Internal device
                          • Updatable
                          • System requires external power source
                          • Needs a reboot after installation
                          • Cryptographic hash verification is available
                          • Device is usable for the duration of the update
```

For unquirked `uefi_capsule` devices reporting `VersionFormat = number`, `fwbridge` writes `<release version="{raw}.0">` in `firmware.metainfo.xml` so `fwupd 2.1.x` avoids the `lazy-verfmt` `->convert_version not implemented` error. Because `fwupd` compares `"{raw}.0"` as newer than integer `"{raw}"`, `fwbridge` emits a `SAME_VERSION` caution warning when the package version matches the host.

#### 5. Stage the update via `fwupdmgr`

`fwupd` rejects unsigned local `.cab` files while `OnlyTrusted=true`. Either toggle it temporarily (same pattern as `fwupd`'s upstream `install_dell_bios_exe.py`) or sign the `.cab` with a local JCat key trusted in `/etc/pki/fwupd/`:

```bash
sudo fwupdmgr modify-config OnlyTrusted false
sudo fwupdmgr install rgcn37ww.cab
sudo fwupdmgr modify-config OnlyTrusted true
```

### Safety model and caveats

- `fwbridge` never modifies `/boot`, `/sys/firmware/efi/efivars`, or `/etc/fwupd` and never flashes firmware itself.
- Refuses to build a `.cab` on ESRT GUID mismatch or below-minimum (`anti-rollback`) version. `--force` can override a GUID mismatch, but never bypasses `BelowMinimum`. `--guid` is applied before `evaluate_compatibility`.
- Flags `ForceFlash ALL=1` and `UpdateFactoryCopy=1` (verified against Insyde `IhisiServicesSmm` `PreservedTable2` on Lenovo `83M0`): flashing can wipe custom Secure Boot keys (`sbctl`) and EFI `BootOrder` entries while `KeepSecureBootMode` leaves Secure Boot enabled. Disable Secure Boot or prepare a `/EFI/BOOT/BOOTX64.EFI` fallback before rebooting into the flash.
- Checks AC power and battery level even when `platform.ini` is absent. On Lenovo `83M0`, battery should be at least 30% and AC power connected; without AC, EC check `0xa3 & 0x80` silently skips `SetImage`.
- Reminds about TPM2 PCR 0/7 changes affecting LUKS or BitLocker unsealing.
- `inspect` verifies embedded X.509 signatures and reports the chain, current validity, local trust store, and failure reason. It does not verify the PE Authenticode content digest or Authenticode timestamp countersignature, so this result is a certificate-chain diagnostic rather than a complete Windows signature verdict.
- Extraction enforces bounded byte/file/entry/depth limits against zip-bombs, rejects symlink traversal, writes into a private staging directory, and atomically publishes a new output directory. Existing output directories are rejected.

### Building from source

Requires Rust `1.93` or newer (edition 2024). The application has no external runtime dependencies. Certificate signature verification uses `ring`, which may compile a small native crypto backend for the selected target.

```bash
cargo build --release
# binary: target/release/fwbridge
```

The release profile enables `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, and `panic = "abort"`. Optional unpackers on `fwbridge-core` can be toggled with `--no-default-features`, `--features inno`, or `--features nsis` (`default = ["inno", "nsis"]`).

GitHub Actions (`.github/workflows/ci.yml`) runs `cargo fmt --check`, `clippy -D warnings`, `cargo nextest` and doctests on Rust `1.93.0` and `stable`, a feature matrix, `cargo-deny`, `cargo-audit`, and `cargo-llvm-cov`. Tagging `v*` triggers `.github/workflows/release.yml`, which builds `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-musl` binaries alongside `SHA256SUMS`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution licensing terms before opening a pull request.

---

<a name="русский"></a>
## Русский

Утилита для переноса обновлений BIOS/UEFI из Windows-установщиков OEM (`.exe`) в пакеты `fwupd` `.cab` и UEFI Capsule-on-Disk под Linux. Написана на Rust с `#![forbid(unsafe_code)]` и без внешних утилит `innoextract`, `7z` или `gcab`.

### Содержание

- [Как это работает](#как-это-работает)
- [Поддерживаемые форматы](#поддерживаемые-форматы)
- [Команды и флаги](#команды-и-флаги)
- [Пакеты Arch Linux](#пакеты-arch-linux)
- [Быстрый старт](#быстрый-старт)
- [Модель безопасности и ограничения](#модель-безопасности-и-ограничения)
- [Сборка из исходников](#сборка-из-исходников)

### Как это работает

Многие производители ноутбуков (Lenovo Legion/IdeaPad, Asus, Acer, MSI, HP, Dell) выкладывают обновления BIOS только в виде Windows-установщиков `.exe`, не публикуя их в LVFS. Внутри таких `.exe` уже лежат подписанные капсулы UEFI (`.fd`, `.cap`, `isflash.bin`), которые прошивка материнской платы умеет устанавливать сама через **UEFI Capsule-on-Disk** — без Windows, без сторонних драйверов ядра и без отключения `kernel_lockdown`.

`fwbridge` проходит четыре шага:

1. **Распаковка** вложенных OEM-контейнеров с жёсткими лимитами на обход путей, число записей, глубину рекурсии и защиту от zip-бомб.
2. **Анализ** образов прошивки, сопроводительных файлов (`platform.ini`, `.inf`) и встроенных сертификатов PE Authenticode / `BIOSCR2`, включая локальную проверку цепочки X.509.
3. **Проверка** выбранного образа в режиме только для чтения на текущем хосте Linux: DMI, `fwupdmgr get-devices --json`, `OsIndicationsSupported`, Secure Boot и `CustomSecurity`, `kernel_lockdown`, питание от сети, заряд батареи и свободное место на ESP.
4. **Упаковка** валидного архива `fwupd` `.cab` (`firmware.bin` плюс AppStream `firmware.metainfo.xml` с SHA-256 контрольной суммой содержимого) либо отдельного `.cap`.

### Поддерживаемые форматы

| Категория | Поддерживаемые форматы | Примечания |
| :--- | :--- | :--- |
| Контейнеры | 7-Zip / 7z-SFX, Inno Setup, NSIS, ZIP / ZIP-SFX, CAB / CAB-SFX, Dell `PFS.HDR.` | Inno (`inno`) и NSIS (`nsis`) вынесены в Cargo-фичи и включены по умолчанию; Dell PFS поддерживает заголовки R1/R2 со сжатием zlib. |
| Образы прошивки | InsydeH2O (`$BVDT$`, `$ESRT`, `$_IFLASH_*`), UEFI `EFI_CAPSULE_HEADER` / FMP v1–v3 (`MSS1`), AMI Aptio V (`$FID`) | Перебирает все найденные сигнатуры и проверяет смещения и размеры заголовков без переполнений. |
| Метаданные и подписи | `platform.ini`, Windows `.inf` (включая `HKR,,FirmwareId` и `HKR,,FirmwareVersion`), сертификаты PE Authenticode и `BIOSCR2` X.509 | Поддерживаются BOM UTF-8 / UTF-16LE и строчные комментарии `;`. Цепочки сертификатов проверяются по локальному CA bundle, если он доступен. |
| Выходные файлы | `fwupd` `.cab` (`firmware.bin` + `firmware.metainfo.xml`), отдельный `.cap`, дерево распакованных файлов | В `.cab` пишется `<checksum filename="firmware.bin" target="content" type="sha256">`; сжатие `none` или `mszip`. |

### Команды и флаги

| Команда | Назначение | Основные флаги |
| :--- | :--- | :--- |
| `fwbridge probe` | Чтение локальных данных DMI, устройств ESRT, Capsule-on-Disk, Secure Boot, lockdown, питания и ESP. | `--json` |
| `fwbridge inspect <input>` | Распаковка и анализ `.exe`, `.fd` или `.cap` в режиме только для чтения. | `--json`, `--no-host` |
| `fwbridge convert <input> -o <output>` | Проверка и упаковка образа в архив `fwupd` `.cab` (и при необходимости `.cap`). | `--candidate`, `--guid`, `--fw-version`, `--version-format`, `--vendor`, `--capsule-header none\|bytes28\|bytes4096`, `--capsule-flags`, `--compress none\|mszip`, `--emit-capsule`, `--no-host`, `--force` |
| `fwbridge extract <input> -o <dir>` | Извлечение распакованных образов, `platform.ini`, `.inf` и `.efi`-утилит в каталог. | `-o, --output` |

### Пакеты Arch Linux

Выберите один вариант пакета. Все варианты устанавливают команду `fwbridge` и конфликтуют друг с другом.

| Пакет | Источник | Установка |
| :--- | :--- | :--- |
| [`fwbridge`](https://aur.archlinux.org/packages/fwbridge) | Собирает помеченный релиз из исходников. | `paru -S fwbridge` |
| [`fwbridge-bin`](https://aur.archlinux.org/packages/fwbridge-bin) | Устанавливает готовый бинарник релиза для x86_64 GNU/Linux. | `paru -S fwbridge-bin` |
| [`fwbridge-git`](https://aur.archlinux.org/packages/fwbridge-git) | Собирает текущую ветку `main` из Git. | `paru -S fwbridge-git` |

### Быстрый старт

#### 1. Проверка готовности хоста к Capsule-on-Disk

```bash
fwbridge probe
```

#### 2. Просмотр содержимого OEM `.exe` (только чтение)

```bash
fwbridge inspect ~/Downloads/rgcn37ww.exe
fwbridge inspect ~/Downloads/rgcn37ww.exe --json
```

#### 3. Конвертация в архив `fwupd` `.cab`

```bash
fwbridge convert ~/Downloads/rgcn37ww.exe -o rgcn37ww.cab
```

По умолчанию `fwbridge convert` оставляет `firmware.bin` без заголовка (`--capsule-header none`), чтобы плагин `uefi_capsule` в `fwupd` сам добавил 4096-байтный `EFI_CAPSULE_HEADER` с живыми флагами `capsule_flags` из ESRT. При необходимости это переопределяется флагом `--capsule-header bytes28|bytes4096`, а отдельный `.cap` сохраняется через `--emit-capsule out.cap`.

#### 4. Проверка через `fwupdmgr` перед установкой

```bash
fwupdmgr get-details rgcn37ww.cab
# или автономно без демона fwupd:
fwupdtool get-details rgcn37ww.cab
```

Проверенный вывод `fwupd 2.1.10` на Lenovo Legion R7000 AHP10 (`83M0`):

```text
LENOVO 83M0
│
└─System Firmware:
      Device ID:          1fe435153b220289b1972071582b69a8e401a6cb
      Summary:            UEFI System Resource Table device (Updated via capsule-on-disk)
      Current version:    1931694134
      Minimum Version:    1380122624
      Vendor:             LENOVO (DMI:LENOVO)
      Update State:       Success
      GUID:               be248459-caf2-4b09-af02-69b6a49974c1
      Device Flags:       • Internal device
                          • Updatable
                          • System requires external power source
                          • Needs a reboot after installation
                          • Cryptographic hash verification is available
                          • Device is usable for the duration of the update
```

Для устройств `uefi_capsule` без отдельного quirk, которые сообщают `VersionFormat = number`, `fwbridge` записывает `<release version="{raw}.0">` в `firmware.metainfo.xml`, чтобы `fwupd 2.1.x` не падал с ошибкой `lazy-verfmt` `->convert_version not implemented`. Поскольку `fwupd` считает `"{raw}.0"` новее целого `"{raw}"`, при совпадении версий `fwbridge` выводит предупреждение `SAME_VERSION`.

#### 5. Постановка обновления в очередь через `fwupdmgr`

При `OnlyTrusted=true` демон `fwupd` отклоняет неподписанные локальные `.cab`. Можно либо временно переключить опцию (как в `install_dell_bios_exe.py` из апстрима `fwupd`), либо подписать `.cab` локальным ключом JCat, доверенным в `/etc/pki/fwupd/`:

```bash
sudo fwupdmgr modify-config OnlyTrusted false
sudo fwupdmgr install rgcn37ww.cab
sudo fwupdmgr modify-config OnlyTrusted true
```

### Модель безопасности и ограничения

- `fwbridge` никогда не меняет `/boot`, `/sys/firmware/efi/efivars` и `/etc/fwupd` и не прошивает устройство напрямую.
- Отказывается собирать `.cab` при несовпадении ESRT GUID или версии ниже минимальной (`anti-rollback`). Флаг `--force` может обойти несовпадение GUID, но никогда не отключает проверку `BelowMinimum`. Флаг `--guid` применяется до `evaluate_compatibility`.
- Отмечает `ForceFlash ALL=1` и `UpdateFactoryCopy=1` (подтверждено разбором `IhisiServicesSmm` / `PreservedTable2` на Lenovo `83M0`): прошивка способна стереть пользовательские ключи Secure Boot (`sbctl`) и записи EFI `BootOrder`, при этом `KeepSecureBootMode` оставит Secure Boot включённым. Перед перезагрузкой нужно отключить Secure Boot либо подготовить fallback `/EFI/BOOT/BOOTX64.EFI`.
- Проверяет питание от сети и уровень заряда батареи даже при отсутствии `platform.ini`. На Lenovo `83M0` заряд должен быть не ниже 30% с подключённым блоком питания; без AC проверка EC `0xa3 & 0x80` молча пропустит `SetImage`.
- Напоминает об изменении TPM2 PCR 0/7, влияющем на автоматическую расшифровку LUKS и BitLocker.
- `inspect` проверяет криптографические подписи X.509 и показывает цепочку, текущий срок действия, локальное хранилище доверия и причину ошибки. Дайджест содержимого PE Authenticode и countersignature временной метки пока не проверяются, поэтому это диагностика цепочки сертификатов, а не полный вердикт подписи Windows.
- Распаковщик ограничивает объём данных, число файлов/записей и глубину вложенности, блокирует обход путей через симлинки и создаёт файлы через `create_new(true)` без молчаливой перезаписи.

### Сборка из исходников

Нужен Rust `1.93` или новее (edition 2024). Нативных C-зависимостей нет, поэтому статическая сборка под `musl` работает без дополнительных системных библиотек.

```bash
cargo build --release
# бинарник: target/release/fwbridge
```

В релизном профиле включены `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"` и `panic = "abort"`. Необязательные распаковщики в `fwbridge-core` переключаются флагами `--no-default-features`, `--features inno` и `--features nsis` (`default = ["inno", "nsis"]`).

GitHub Actions (`.github/workflows/ci.yml`) гоняет `cargo fmt --check`, `clippy -D warnings`, `cargo nextest` и доктесты на Rust `1.93.0` и `stable`, матрицу фич, `cargo-deny`, `cargo-audit` и `cargo-llvm-cov`. Теги вида `v*` запускают `.github/workflows/release.yml`, который собирает бинарники для `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl` и `aarch64-unknown-linux-musl` вместе с `SHA256SUMS`.

Условия лицензирования вкладов описаны в [CONTRIBUTING.md](CONTRIBUTING.md).
