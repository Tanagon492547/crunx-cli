use std::fs;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;
use reqwest::Client;

use crate::config::machine::MachineConfig;
use crate::config::{
    default_machine_config_path, default_session_token_path, load_machine_config,
    load_project_config, read_secret_token_file, save_machine_config, write_secret_token_file,
};
use crate::identity::resolve_actor;
use crate::server::dto::{LoginRequest, LoginResponse};

pub async fn execute_login(
    server_url: String,
    passphrase: Option<String>,
    quiet: bool,
    actor_override: Option<String>,
    root: Option<PathBuf>,
) -> Result<()> {
    let base = server_url.trim().trim_end_matches('/').to_string();
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        bail!("Invalid server URL '{base}'. Expected http:// or https:// (e.g. http://192.168.1.10:4815).");
    }

    let secret = match passphrase {
        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
        _ => {
            let trimmed = if io::IsTerminal::is_terminal(&io::stdin()) {
                rpassword::prompt_password(
                    "Enter Host passphrase (hidden, from Host's ~/.crux/server.token): ",
                )
                .context("Failed to read passphrase")?
                .trim()
                .to_string()
            } else {
                let mut line = String::new();
                io::stdin()
                    .lock()
                    .read_line(&mut line)
                    .context("Failed to read passphrase from stdin")?;
                line.trim().to_string()
            };
            if trimmed.is_empty() {
                bail!("Passphrase cannot be empty.");
            }
            trimmed
        }
    };

    let project_root = root
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let proj_cfg = load_project_config(&project_root).unwrap_or_default();
    let actor = resolve_actor(actor_override.as_deref(), &project_root, &proj_cfg);
    let device_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-device".to_string());

    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("Failed to initialize HTTP client")?;

    let resp = client
        .post(format!("{base}/api/auth/login"))
        .json(&LoginRequest {
            actor: actor.name.clone(),
            device_name,
            passphrase: secret,
        })
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX Host at {base}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("Login failed (HTTP {status}): {body}");
    }

    let login: LoginResponse = resp
        .json()
        .await
        .context("Failed to parse login response from Host")?;

    let session_path = default_session_token_path()?;
    write_secret_token_file(&session_path, &login.session_token)?;

    let cfg_path = default_machine_config_path()?;
    let mut cfg = load_machine_config(&cfg_path).unwrap_or_else(|_| MachineConfig::default());
    cfg.server_url = Some(base.clone());
    save_machine_config(&cfg_path, &cfg, true)?;

    if !quiet {
        println!("{}", "CRUX Login Successful".bold().green());
        println!("  Server   : {base} (v{})", login.server_version);
        println!("  Actor    : {}", actor.name);
        println!(
            "  Session  : {} (expires: {}, TTL {} day(s))",
            session_path.display(),
            login.expires_at,
            login.ttl_days
        );
        println!("  Config   : {}", cfg_path.display());
        println!("  Next     : {}", "crux queue  |  crux scan --diff".cyan());
    }

    Ok(())
}

pub async fn execute_logout(quiet: bool) -> Result<()> {
    let cfg_path = default_machine_config_path()?;
    let mut cfg = load_machine_config(&cfg_path).unwrap_or_else(|_| MachineConfig::default());
    let session_path = default_session_token_path()?;

    if let (Some(ref server_url), Some(session_token)) = (
        cfg.server_url.clone(),
        read_secret_token_file(&session_path),
    ) {
        let base = server_url.trim_end_matches('/');
        if let Ok(client) = Client::builder().timeout(Duration::from_secs(5)).build() {
            let _ = client
                .post(format!("{base}/api/auth/logout"))
                .bearer_auth(session_token)
                .send()
                .await;
        }
    }

    if session_path.exists() {
        let _ = fs::remove_file(&session_path);
    }
    if cfg.server_url.is_some() {
        cfg.server_url = None;
        save_machine_config(&cfg_path, &cfg, true)?;
    }

    if !quiet {
        println!(
            "{} Cleared local session and reset remote server_url.",
            "CRUX Logout Complete:".bold().cyan()
        );
    }
    Ok(())
}
