//! Mail & Edge X-Ray binary entry point.

use clap::Parser;
use mail_edge_xray::cli::{Cli, run_cli};
use mail_edge_xray::config::AppConfig;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let config = match AppConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = run_cli(cli, config).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
