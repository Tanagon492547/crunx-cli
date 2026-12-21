use anyhow::Result;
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
async fn main() -> Result<()> {
    init_logging();
    let parsed = crux::cli::Cli::parse();
    crux::cli::run(parsed).await
}
