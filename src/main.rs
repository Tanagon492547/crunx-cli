use clap::Parser;
use tracing_subscriber::EnvFilter;

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));

    // All logs MUST go to stderr so `crux mcp` keeps stdout strictly clean for JSON-RPC.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .without_time()
        .try_init();
}

fn recovery_hint(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("not logged in") || lower.contains("expired") || lower.contains("401") {
        "Run `crux login http://<HOST_IP>:4815` to sign in, or `crux help` for all commands."
    } else if lower.contains("server auth token missing") {
        "Run `crux init` to auto-generate ~/.crux/server.token, or `crux help` for all commands."
    } else if lower.contains("target path not found") || lower.contains("os error 3") {
        "Check that the target file exists in your current project directory, or run `crux scan --diff`. See `crux help`."
    } else if lower.contains("failed to connect") || lower.contains("failed to reach") {
        "Make sure Ollama (`ollama serve`) or the CRUX Host (`crux serve`) is running, then check `crux doctor`."
    } else if lower.contains("ue-06") {
        "Reports must stay outside the Git repo (default ~/.crux/reports). Run `crux doctor` or `crux help`."
    } else {
        "Run `crux doctor` to check setup, or `crux help` to see all commands."
    }
}

#[tokio::main]
async fn main() {
    init_logging();
    let parsed = crux::cli::Cli::parse();
    let is_mcp = matches!(parsed.command, crux::cli::Commands::Mcp);

    if let Err(err) = crux::cli::run(parsed).await {
        let msg = format!("{err:#}");
        eprintln!("Error: {msg}");
        if !is_mcp {
            eprintln!("Hint: {}", recovery_hint(&msg));
        }
        std::process::exit(1);
    }
}
