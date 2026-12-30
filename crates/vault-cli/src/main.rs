//! RichVault Zero-`.env` CLI runner (`rv`).
//!
//! Injects encrypted secrets directly into a child process's memory without ever
//! writing a plaintext `.env` file to disk.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use vault_guard::{default_hello_provider, HelloAvailability, HelloVerification};
use vault_store::{Environment, VaultStore};
use zeroize::Zeroize;

fn default_vault_path() -> PathBuf {
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("RichVault").join("vault.redb");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("richvault")
            .join("vault.redb");
    }
    PathBuf::from("richvault.redb")
}

fn hello_key_path(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("hello.dpapi")
}

fn print_usage() {
    eprintln!(
        "RichVault Zero-.env CLI (rv)\n\
         \n\
         USAGE:\n\
         \x20 rv run [--project <name>] [--env <Development|Preview|Production>] [--vault <path>] -- <cmd> [args...]\n\
         \x20 rv list [--project <name>] [--env <env>] [--vault <path>]\n\
         \x20 rv status [--vault <path>]\n\
         \n\
         EXAMPLES:\n\
         \x20 rv run --project acme-billing --env Development -- npm run dev\n\
         \x20 rv run --project web --env Production -- python app.py\n\
         \x20 rv list --project acme-billing"
    );
}

fn parse_env_arg(s: &str) -> Environment {
    match s.trim().to_ascii_lowercase().as_str() {
        "prod" | "production" => Environment::Production,
        "preview" | "staging" => Environment::Preview,
        "dev" | "development" => Environment::Development,
        other => Environment::Custom(other.to_string()),
    }
}

fn unlock_store(vault_path: &Path) -> Result<VaultStore, String> {
    if !VaultStore::exists(vault_path) {
        return Err(format!(
            "Vault not found at {}. Launch richvault.exe first to create it.",
            vault_path.display()
        ));
    }

    // 1. Try Windows Hello + DPAPI if enrolled.
    let hkey = hello_key_path(vault_path);
    if hkey.exists() {
        let hello = default_hello_provider();
        if hello.check_availability() == HelloAvailability::Available {
            eprintln!("[rv] Requesting Windows Hello verification...");
            if let Ok(HelloVerification::Verified) =
                hello.request_verification("Authorize RichVault CLI (rv) to inject secrets")
            {
                let res = if VaultStore::hello_key_requires_pin(&hkey) {
                    if let Ok(mut pin) = rpassword::prompt_password("RichVault Hello PIN: ") {
                        let r = VaultStore::open_with_hello_pin(vault_path, &hkey, pin.as_bytes());
                        pin.zeroize();
                        r
                    } else {
                        Err(vault_store::StoreError::NotInitialized)
                    }
                } else {
                    VaultStore::open_with_hello_key(vault_path, &hkey)
                };
                if let Ok(store) = res {
                    return Ok(store);
                }
            }
        }
    }

    // 2. Fallback to secure hidden terminal passphrase prompt (1 or 2 passwords).
    let dual = VaultStore::is_dual_passphrase(vault_path).map_err(|e| e.to_string())?;
    let mut p1 = rpassword::prompt_password("Master Password #1: ")
        .map_err(|e| format!("failed to read password: {e}"))?;
    let result = if dual {
        let mut p2 = rpassword::prompt_password("Master Password #2: ")
            .map_err(|e| format!("failed to read password #2: {e}"))?;
        let r = VaultStore::open_dual(vault_path, p1.as_bytes(), p2.as_bytes());
        p2.zeroize();
        r
    } else {
        VaultStore::open(vault_path, p1.as_bytes())
    };
    p1.zeroize();
    result.map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let subcmd = args[0].as_str();
    let mut vault_path = default_vault_path();
    let mut project: Option<String> = None;
    let mut env_filter: Option<Environment> = None;
    let mut cmd_start: Option<usize> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            "--vault" | "-v" => {
                if let Some(p) = args.get(i + 1) {
                    vault_path = PathBuf::from(p);
                    i += 2;
                    continue;
                }
            }
            "--project" | "-p" => {
                if let Some(p) = args.get(i + 1) {
                    project = Some(p.clone());
                    i += 2;
                    continue;
                }
            }
            "--env" | "-e" => {
                if let Some(e) = args.get(i + 1) {
                    env_filter = Some(parse_env_arg(e));
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    match subcmd {
        "status" => {
            let exists = VaultStore::exists(&vault_path);
            println!("Vault path: {}", vault_path.display());
            println!("Initialized: {}", if exists { "yes" } else { "no" });
            if exists {
                let dual = VaultStore::is_dual_passphrase(&vault_path).unwrap_or(false);
                println!("Dual Master Passwords: {}", if dual { "enabled" } else { "single" });
                println!(
                    "Windows Hello Enrolled: {}",
                    if hello_key_path(&vault_path).exists() {
                        "yes"
                    } else {
                        "no"
                    }
                );
            }
            ExitCode::SUCCESS
        }
        "list" => {
            let store = match unlock_store(&vault_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("[rv] Error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let metas = store.list_metadata().unwrap_or_default();
            let mut count = 0usize;
            for m in metas.into_iter().filter(|m| !m.is_deleted) {
                if project.as_deref().is_some_and(|p| m.project != p) {
                    continue;
                }
                if env_filter.as_ref().is_some_and(|e| &m.environment != e) {
                    continue;
                }
                println!(
                    "{:<28} {:<14} {:<12} {}",
                    m.key,
                    m.project,
                    m.environment.as_str(),
                    m.masked_hint
                );
                count += 1;
            }
            eprintln!("[rv] Listed {count} secret(s) (metadata-only, values redacted).");
            ExitCode::SUCCESS
        }
        "run" => {
            let Some(start) = cmd_start else {
                eprintln!("[rv] Missing command after `--`. Example: rv run --project app -- npm run dev");
                return ExitCode::FAILURE;
            };
            if start >= args.len() {
                eprintln!("[rv] Missing command after `--`.");
                return ExitCode::FAILURE;
            }
            let store = match unlock_store(&vault_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("[rv] Error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let active = match store.list_active() {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("[rv] Failed to read secrets: {err}");
                    return ExitCode::FAILURE;
                }
            };

            let mut cmd = Command::new(&args[start]);
            if start + 1 < args.len() {
                cmd.args(&args[start + 1..]);
            }

            let mut injected = 0usize;
            for entry in active {
                if project.as_deref().is_some_and(|p| entry.project != p) {
                    continue;
                }
                if env_filter
                    .as_ref()
                    .is_some_and(|e| &entry.environment != e)
                {
                    continue;
                }
                cmd.env(&entry.key, &entry.value);
                injected += 1;
            }
            // Drop store (zeroizing keys in RAM) before running child process.
            drop(store);

            eprintln!(
                "[rv] Injected {injected} secret(s) into memory (zero .env files written) -> {}",
                args[start]
            );
            match cmd.status() {
                Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
                Err(err) => {
                    eprintln!("[rv] Failed to launch `{}`: {err}", args[start]);
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}
