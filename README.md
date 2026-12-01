# SmartCard Driver (`smartcard_driver`)

A native **Rust** smart card driver, full **OASIS Cryptoki v2.40 PKCS#11** module (`libate_pkcs11.so`), PC/SC APDU engine, and CLI management suite (`smartcard-tool` + `ate-sign`) for **Modello ATe** and **CNS (Carta Nazionale dei Servizi)** smart cards on Linux.

It provides full hardware and system-wide PKCS#11 support (`p11-kit`, Chrome/Chromium NSS, `pam_pkcs11`, `pkcs11-tool`, `smartcard_manager`, and `smartcard_login_enrollment`) for card identification, CNS demographic/service data exposure, X.509 certificate & key enumeration, dual-PIN/PUK management, and RSA-2048 hardware authentication & qualified digital signatures—including **3DES-CBC + Retail MAC Secure Messaging** for **Modello ATe (Oberthur / IDEMIA COSMO v7 & v9)** smart cards.

---

## Features

- **Zero Compile-Time PC/SC Link Dependency**: Dynamically loads `libpcsclite.so.1` at runtime via `dlopen`/`dlsym` (`SCARD_SCOPE_SYSTEM` with automatic fallback to `SCARD_SCOPE_USER`), wraps card connections in exclusive PC/SC transactions (`SCardBeginTransaction` / `SCardEndTransaction`), and supports event-driven hotplug/card monitoring via `SCardGetStatusChange` & `SCardCancel`.
- **Full OASIS Cryptoki v2.40 PKCS#11 Module (`cdylib`)**: Exports the complete 68-function `CK_FUNCTION_LIST` table:
  - Slot, event & token discovery (`C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_WaitForSlotEvent` with `CKF_DONT_BLOCK` / blocking PC/SC events, `C_GetMechanismList`, `C_GetMechanismInfo`)
  - Session lifecycle & PIN/PUK authentication (`C_OpenSession`, `C_CloseSession`, `C_CloseAllSessions`, `C_GetSessionInfo`, `C_Login` for `CKU_USER` / `CKU_SO` / `CKU_CONTEXT_SPECIFIC`, `C_Logout`, `C_SetPIN`, `C_InitPIN`)
  - Pure-Rust DER ASN.1 X.509 parser (`ParsedCertificate`) exposing `Firma Qualificata` & `CNS0` certificates, public/private RSA keys, and CNS `CKO_DATA` objects (`PDATA`, `ATR_HEX`, `EF_DATI_PERSONALI`, `EF_DATI_AGGIUNTIVI`, `EF_DATI_VARIABILI`) via `C_FindObjects*` and `C_GetAttributeValue`
  - Hardware signing (`C_SignInit`, `C_Sign`, `C_SignUpdate`, `C_SignFinal`, `C_DecryptInit`, `C_Decrypt`) supporting `CKM_RSA_PKCS`, `CKM_RSA_X_509`, `CKM_SHA{1,256,384,512}_RSA_PKCS`, and `CKM_*RSA_PKCS_PSS`
  - Interactive signature PIN prompting (`pin_prompt`: `ATE_SIGN_PIN` / `SMARTCARD_SIGN_PIN` / `ATE_CARD_PIN` env vars, Zenity, `pinentry`, or `/dev/tty`)
- **Multi-Card Auto-Detection by ATR**: Automatically identifies supported cards and dispatches to the matching chip driver (`src/card/mod.rs`).
- **CNS & Service Data Parsing**: Reads and formats `EF.DatiPersonali` (`PDATA`), `EF.DatiAggiuntivi` (`PDATA_EXTRA`), and `EF.DatiVariabili` (`PDATA_VAR`), decoding rank, service category, unit/branch (`AM`, `EI`, `MM`, `PC`, `MG`, `ID`), and card validity dates.
- **Complete PIN & PUK Lifecycle**: Verify, change, and PUK-unblock operations for both the **Card PIN (CNS / Authentication)** and the **Digital Signature PIN (`PIN_FF`)**.
- **Hardware RSA Signing (Authentication & Qualified Signature)**:
  - Pure-Rust **SHA-1 / SHA-256 / SHA-384 / SHA-512**, **PKCS#1 v1.5 `DigestInfo`**, and **EMSA-PSS** encoding.
  - Sequential dual-PIN hierarchical unlock and **3DES-CBC + ISO/IEC 9797-1 Algorithm 3 (ANSI X9.19) Retail MAC** Secure Messaging (`0C 20 00 9D` and `0C 2A 9E 9A`) for Modello ATe qualified signatures, plus `MSE SET (P2=0xB8)` + `PSO: DEC` chaining (`10/00 2A 80 86`) for `CNS0` authentication.
- **Multi-Level Logging & Redacted APDU Inspector**: Built-in colorized tracing (`-v`, `-vv`, `-vvv`) with automatic `[REDACTED]` masking of PIN/PUK APDU payloads.

---

## Supported Smart Cards

| Model | Chip / Profile | Auto-Detected ATR Support | Serial & CNS Data | PIN/PUK Mgmt | Signing Support |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Modello ATe** | Oberthur / IDEMIA CNS COSMO ID/ONE v7 & v9 | Yes | Yes | Yes | CNS0 Auth (`PSO: DEC`) + Qualified Signature (3DES SM) |
| **CMD-2** | ST-Incard T&S 2048 CNS | Yes | Yes | Yes | Standard `MSE SET` + `PSO: CDS` |
| **CMCC** | Incard Carabinieri Multiservizi | Yes | Yes | Yes | Standard `MSE SET` + `PSO: CDS` |
| **CMD-1** | Siemens CardOS 4.x | Yes | Yes | Yes | *Not implemented* (returns SM required error) |

---

## Requirements & Building

### Runtime Requirements (Linux)
- `pcscd` daemon running (`sudo systemctl enable --now pcscd.socket`)
- `libpcsclite1` (`libpcsclite.so.1`) and CCID reader drivers (e.g. `libccid`)
- `p11-kit` and `opensc` (`pkcs11-tool`, used by `ate-sign`)
- `zenity` (optional, for graphical PIN prompts in `ate-sign --gui` and PKCS#11 sessions)

### Build Requirements
- **Rust toolchain** (Edition **2024**, `rustc` + `cargo`)
- Crate dependencies (managed by Cargo): `des 0.9.0`, `env_logger 0.11.11`, `log 0.4.34`
- `dpkg-deb` (for building the `.deb` package)

```bash
git clone https://github.com/corradoproietti/smartcard_driver.git
cd smartcard_driver
cargo build --release
```

Build outputs:
- CLI binary: `target/release/smartcard-tool`
- Shared & Rust PKCS#11 library: `target/release/libsmartcard_driver.so` (packaged as `libate_pkcs11.so`)

### Build Debian Package (`.deb`)

```bash
./scripts/build-deb.sh
sudo dpkg -i ate-pkcs11_0.2.0_amd64.deb
```

The generated `ate-pkcs11` package (also declaring `Provides: smartcard-driver`) installs:
- `/usr/local/lib/pkcs11/libate_pkcs11.so`
- `/etc/pkcs11/modules/ate.module`
- `/etc/ld.so.conf.d/ate_pkcs11.conf`
- `/usr/local/bin/smartcard-tool`
- `/usr/local/bin/ate-sign`

---

## CLI Usage (`smartcard-tool` & `ate-sign`)

### `smartcard-tool` (Direct PC/SC CLI)

```bash
cargo run --release --bin smartcard-tool -- [LOGGING_OPTIONS] <COMMAND> [ARGS...]
# or directly:
smartcard-tool [LOGGING_OPTIONS] <COMMAND> [ARGS...]
```

#### Logging & Diagnostic Flags

| Flag | Environment Variable | Effect |
| :--- | :--- | :--- |
| `-q`, `--quiet` | `SMARTCARD_LOG=error` | Errors only |
| *(default)* | — | Warnings and errors |
| `-v`, `--verbose` | `SMARTCARD_LOG=info` | High-level operational flow |
| `-vv`, `--debug`, `-d` | `SMARTCARD_LOG=debug` | Key IDs, commands, and card responses |
| `-vvv`, `--trace` | `SMARTCARD_LOG=trace` or `SMARTCARD_TRACE=1` | Full APDU hex TX/RX trace with timing (`VERIFY`/`CHANGE`/`UNBLOCK` PIN/PUK bytes are redacted) |

`RUST_LOG` and `SMARTCARD_DEBUG=1` are also supported.

#### Subcommands

| Command | Description |
| :--- | :--- |
| `readers` | Lists connected PC/SC smart card readers |
| `info` | Detects the inserted card and prints serial, ATR, personal data, military/extra data, and service variables |
| `verify-pin <PIN_CARTA>` | Verifies the Card PIN (CNS / Authentication) |
| `verify-sign-pin [PIN_C] [PIN_F]` | Runs sequential hierarchical verification: `[1/2]` Card PIN -> `[2/2]` Signature PIN (prompts interactively if omitted) |
| `change-pin <OLD> <NEW>` | Changes the Card PIN |
| `change-sign-pin <OLD> <NEW>` | Changes the Digital Signature PIN |
| `unblock-pin <PUK> <NEW_PIN>` | Unblocks the Card PIN using the Card PUK |
| `sign-file-auth <FILE> [PIN_CARTA]` | Signs `<FILE>` with the CNS Authentication key and writes `<FILE>.sig` (256-byte RSA SHA-256 signature) |
| `sign-file <FILE> [PIN_C] [PIN_F]` | Signs `<FILE>` with the Qualified Digital Signature key using Card PIN + Signature PIN (`sign-file-firma` alias) |
| `diagnose-sign <FILE> [PIN_C] [PIN_F]` | Runs a full trace diagnostic (`TRACE` + APDU dump) of the Qualified Signature flow and saves `<FILE>.sig` |
| `help` | Displays CLI usage |

### `ate-sign` (PKCS#11 Signing Helper)

```bash
ate-sign document.pdf
ate-sign --gui document.pdf
ate-sign document.txt signature.sig
```

### Examples

```bash
# List readers and read full card information
smartcard-tool readers
smartcard-tool info

# Verify Card PIN (CNS)
smartcard-tool verify-pin <CARD_PIN>

# Sign a file with Qualified Digital Signature (interactive PIN prompts)
smartcard-tool sign-file document.pdf

# Sign a file with full APDU trace diagnostics
smartcard-tool -vvv diagnose-sign document.txt

# Inspect PKCS#11 slots/tokens/objects via OpenSC pkcs11-tool
pkcs11-tool --module /usr/local/lib/pkcs11/libate_pkcs11.so -L -O
```

---

## Modello ATe Secure Messaging Protocol Flow

On Oberthur / IDEMIA COSMO v7/v9 (`Modello ATe`) cards, Qualified Digital Signature (`0x9D`) enforces a strict hierarchical sequence handled transparently by `AteOberthurDriver` (`src/card/ate_obth.rs`):

1. Select Master File (`3F 00`) and verify the global **Card PIN** (`00 20 00 90`).
2. Select key environment `DF 14 00 90 02`, run `MSE RESTORE` (`00 22 F3 03`), and select signing key `0x02` (`00 22 F1 B6` with `83 01 02`).
3. Request an 8-byte challenge (`00 84 00 00 08`).
4. Wrap and verify the **Signature PIN** under Secure Messaging (`0C 20 00 9D`) using 2-key 3DES-CBC (`Tag 0x87`) and Retail MAC (`Tag 0x8E`).
5. Send `GIVE RANDOM` (`80 86 00 00 08`), execute `PSO: CDS` (`0C 2A 9E 9A`) under Secure Messaging (handling chained `0x6310` / `0x61xx` responses), and decrypt the returned 256-byte RSA-2048 signature.

---

## Running Tests

```bash
cargo test
```

- Unit tests cover APDU serialization, status word parsing (`0x63Cx`, `0x6982`, `0x6983`, `0x6A82`), ATR card detection, synthetic CNS `PDATA`/`PDATA_EXTRA` decoding and round-trip serialization, SHA-1/SHA-256/SHA-384/SHA-512, EMSA-PSS, 3DES-CBC, Retail MAC vectors, ASN.1 DER X.509 certificate parsing, and Cryptoki v2.40 `CK_FUNCTION_LIST` / `ObjectStore` behavior.
- `test_live_card_probe` performs only non-destructive `SELECT`, `READ BINARY`, `MSE`, and zero-length `VERIFY (Lc=0)` status queries if a reader/card is present.
- `test_signature_pin_unlock_probe` **skips automatically** unless the `SMARTCARD_TEST_CARD_PIN` environment variable is explicitly set, preventing accidental PIN retry consumption during normal `cargo test` runs:
  ```bash
  SMARTCARD_TEST_CARD_PIN=<CARD_PIN> cargo test test_signature_pin_unlock_probe -- --nocapture
  ```

---

## Project Structure

```text
smartcard_driver/
├── Cargo.toml
├── Cargo.lock
├── LICENSE
├── README.md
├── resources/
│   ├── ate.module              # p11-kit module registration (/etc/pkcs11/modules/ate.module)
│   └── ate_pkcs11.conf         # ld.so.conf.d entry for /usr/local/lib/pkcs11
├── scripts/
│   ├── ate-sign                # pkcs11-tool signing helper CLI
│   └── build-deb.sh            # Builds release binaries and ate-pkcs11_*.deb
├── src/
│   ├── lib.rs                  # Library root & public re-exports
│   ├── main.rs                 # `smartcard-tool` CLI binary
│   ├── logging.rs              # Multi-level `env_logger` formatter
│   ├── manager.rs              # High-level `SmartCardManager` orchestration
│   ├── apdu/mod.rs             # ISO 7816-4 APDU builder & StatusWord parser
│   ├── pcsc/mod.rs             # Dynamic `libpcsclite.so.1` FFI loader, transactions & APDU tracer
│   ├── card/
│   │   ├── mod.rs              # ATR detection & `CardDriver` trait
│   │   ├── ate_obth.rs         # Modello ATe (Oberthur/IDEMIA COSMO v7/v9) driver
│   │   ├── incard.rs           # Incard CMD-2 & CMCC driver
│   │   └── cardos.rs           # Siemens CardOS CMD-1 driver
│   ├── cns/mod.rs              # CNS `PDATA`, `PDATA_EXTRA`, `PDATA_VAR` parsers & binary codecs
│   ├── crypto/
│   │   ├── mod.rs              # SHA-1/256/384/512, DigestInfo, EMSA-PSS, 3DES-CBC, Retail MAC
│   │   └── asn1.rs             # Minimal DER ASN.1 X.509 certificate parser (`ParsedCertificate`)
│   └── pkcs11/
│       ├── mod.rs              # Full Cryptoki v2.40 C-ABI exports (68-function `FUNCTION_LIST`)
│       ├── types.rs            # OASIS Cryptoki v2.40 constants, structs & `CK_FUNCTION_LIST`
│       ├── session.rs          # Session lifecycle, login/PIN state & RSA signing engine
│       ├── objects.rs          # PKCS#11 virtual `ObjectStore` (certs, keys, CNS `CKO_DATA`)
│       └── pin_prompt.rs       # Interactive PIN acquisition (env, Zenity, pinentry, TTY)
└── tests/
    └── driver_tests.rs         # Unit and optional live PC/SC integration tests
```

---

## Security & Protocol Notes

- **PIN Redaction**: `VERIFY PIN` (`0x20`), `CHANGE PIN` (`0x24`), and `UNBLOCK PIN` (`0x2C`) APDU payloads are masked as `[REDACTED]` in trace/log output whenever `data` is non-empty.
- **PIN Zeroization**: Cached PIN/PUK strings inside PKCS#11 `Session` / `SessionManager` are wiped with volatile writes (`zeroize_string`) on logout, session close, drop, or token removal.
- **Secure Messaging Transport Keys**: `src/card/ate_obth.rs` contains the static 3DES transport keys (`ATE_SM_ENC_KEY`, `ATE_SM_MAC_KEY`) required by the Modello ATe smart card middleware protocol to protect Secure Messaging APDUs against plain-text transit on PC/SC.

---

## License

Licensed under the [MIT License](LICENSE).
