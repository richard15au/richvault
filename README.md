# RichVault

**Zero-Knowledge, Local-First Secret Manager, Password Vault & 2FA Authenticator for Windows — built in Rust.**

[![Release](https://img.shields.io/github/v/release/richard15au/richvault?style=flat-square&color=2563EB&label=Download%20Windows%20Release)](https://github.com/richard15au/richvault/releases)
[![Rust](https://img.shields.io/badge/Rust-6--Crate%20Workspace-EA580C?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Crypto](https://img.shields.io/badge/Crypto-Dual%20Argon2id%20%2B%20XChaCha20--Poly1305-16A34A?style=flat-square)](#security--cryptography)
[![Storage](https://img.shields.io/badge/Store-redb%20ACID%20%2B%20Portable%20.rvbak-0EA5E9?style=flat-square)](#architecture)
[![UI](https://img.shields.io/badge/UI-eframe%20%2F%20egui%20Native-6366F1?style=flat-square)](#app-screenshots)
[![License: MIT](https://img.shields.io/badge/License-MIT-64748B?style=flat-square)](LICENSE)

> **Download latest Windows installer (`RichVault-Windows.zip` — `richvault.exe` + `rv.exe` CLI):** [GitHub Releases](https://github.com/richard15au/richvault/releases)

RichVault replaces self-hosted password servers and scattered plaintext `.env` files with a single native desktop binary and zero-`.env` CLI runner. Everything stays encrypted on your machine with **zero cloud accounts, zero telemetry, and zero internet attack surface**.

---

## Architecture

![RichVault System & Security Architecture](docs/architecture.jpg)

### End-to-End Security & AI Flow
1. **Authentication (`vault-guard` + `vault-crypto`):** Unlock with **Dual Master Passwords** (two independent 64 MiB Argon2id derivations combined via BLAKE3), **PIN-bound Windows Hello** (Face + Argon2id PIN + Windows DPAPI entropy), **PIN-only**, or an offline **256-bit Emergency Recovery Key (`RVK-...`)**.
2. **Encrypted Storage (`vault-store`):** Every Env Secret, immutable version revision, Account Login, and 2FA/TOTP secret is encrypted individually with **XChaCha20-Poly1305** (192-bit random nonce + record-bound AAD) inside an ACID **`redb`** database. Forensic byte scans verify **zero plaintext leakage on disk**.
3. **Active OS Hardening:** Keys are held in `VirtualLock` + `CryptProtectMemory` RAM and `zeroize`'d on lock/exit. Active defenses include persistent **Anti-Bruteforce** lockout, **Anti-Debug** auto-lock, **Anti-DLL-Hijacking** (`System32`-only), **Anti-Crash-Dump**, **Screen Shield** (`WDA_EXCLUDEFROMCAPTURE`), `Win+L` auto-lock, and **30s private clipboard** (excluded from Windows `Win+V` & Cloud Sync).
4. **Metadata-Only Local AI (`vault-llm`):** Smart Paste extracts structured secrets from `.env`, nested JSON, and messy Slack/email text locally. The AI Vault Assistant runs strictly on **metadata-only projections** (key names, projects, environments, tags, timestamps) — plaintext secret values never enter prompts or tool outputs.
5. **Zero-Knowledge Sync & Zero-`.env` CLI (`vault-cli`):** Portable `.rvbak` snapshots sync safely to **Google Drive** and restore on any new PC with your master passwords. `rv.exe` injects secrets directly into dev processes in memory without writing `.env` files to disk.

---

## App Screenshots

### Lock Screen — Dual Master Passwords & PIN-Bound Windows Hello
![Lock Screen](docs/screenshots/01-lock-screen.png)

### Vercel-Style Env Secrets Table (Light Mode)
![Env Secrets Light Mode](docs/screenshots/02-env-secrets-light.jpg)

### Dark Mode + Metadata-Only AI Vault Assistant (Parity Gaps & Hygiene Audit)
![Dark Mode and AI Assistant](docs/screenshots/03-dark-mode-ai-assistant.jpg)

### Smart Paste — Hybrid `.env` / JSON / Messy Text Review Grid
![Smart Paste Review Grid](docs/screenshots/04-smart-paste.jpg)

### Accounts / Logins with Password Generator & Live 2FA/TOTP
![Add Account Login](docs/screenshots/05-add-account-login.jpg)

### Live 2FA Authenticator (`Win+Shift+S` QR Screenshot & Google Auth Export)
![2FA Authenticator](docs/screenshots/06-2fa-authenticator.jpg)

### Instant Command Palette (`Ctrl+K`)
![Command Palette](docs/screenshots/07-command-palette.jpg)

### Security & Settings (Custom Hotkey, Auto-Lock Timers, Separated Hello / PIN Controls)
![Security & Settings](docs/screenshots/08-security-settings.jpg)

### Rolling Encrypted Backups & Google Drive Sync (`.rvbak`)
![Backups & Google Drive Sync](docs/screenshots/09-backups-google-drive.png)

---

## Tech Stack & Workspace Crates

| Crate / Layer | Technology | Responsibility |
| :--- | :--- | :--- |
| **`vault-crypto`** | `argon2`, `blake3`, `chacha20poly1305`, `zeroize`, Win32 `VirtualLock` / `CryptProtectMemory` / DPAPI | Dual-key Argon2id KDF, XChaCha20-Poly1305 AEAD, RFC 6238 TOTP & Google Auth migration parser, Recovery Keys, locked RAM |
| **`vault-guard`** | WinRT `UserConsentVerifier` (`IUserConsentVerifierInterop`), `WTSRegisterSessionNotification` | Windows Hello Face + PIN, `Win+L` auto-lock, configurable Face Check & Idle timers, persistent Anti-Bruteforce |
| **`vault-store`** | `redb` (ACID embedded KV), `serde_json` | Encrypted Env Secrets, Accounts/Logins, soft-delete Trash, immutable Version History + Rollback, portable `.rvbak`, Chrome/Bitwarden/1Password CSV import |
| **`vault-llm`** | Deterministic Hybrid Parser, `LazyLlmEngine`, feature-gated `mistral.rs` (1B GGUF) | `.env` / nested JSON / messy prose extraction, metadata-only parity & hygiene audit tools, lazy load/unload |
| **`vault-ui`** | `eframe` / `egui`, `rqrr`, `arboard`, `image`, Win32 Shell Tray & Hotkeys | Native Windows desktop app (`richvault.exe`), Light/Dark theme, `Ctrl+K` palette, local QR screenshot decoder, Screen Shield, System Tray |
| **`vault-cli`** | `rpassword`, `vault-store`, `vault-guard` | Zero-`.env` CLI runner (`rv.exe`) injecting secrets into child process memory |

---

## Quick Start

### Option 1: Install on Windows (Recommended)
1. Download **`RichVault-Windows.zip`** from [GitHub Releases](https://github.com/richard15au/richvault/releases) and extract it.
2. Run the included PowerShell installer (`install-richvault.ps1`) — it installs `richvault.exe` and `rv.exe`, adds `rv` to your PATH, and creates Desktop & Start Menu shortcuts.

### Option 2: Build from Source
Requires [Rust](https://rustup.rs/) (stable):

```bash
git clone https://github.com/richard15au/richvault.git
cd richvault
cargo test --workspace
cargo run --release -p vault-ui
```

### Zero-`.env` CLI Usage
```powershell
rv run --project my-app --env Development -- npm run dev
```

---

## License

MIT — see [LICENSE](LICENSE).
