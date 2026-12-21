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

#[tokio::main]
async fn main() {
    init_logging();
    let parsed = crux::cli::Cli::parse();
    let is_mcp = matches!(parsed.command, crux::cli::Commands::Mcp);

    if let Err(err) = crux::cli::run(parsed).await {
        let msg = format!("{err:#}");
        eprintln!("Error: {msg}");
        if !is_mcp {
            eprintln!("Hint: {}", crux::cli::hints::recovery_hint(&msg));
        }
        std::process::exit(1);
    }
}
