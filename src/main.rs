//! Mail & Edge X-Ray binary entry point.

use mail_edge_xray::config::AppConfig;

fn main() {
    match AppConfig::from_env() {
        Ok(cfg) => {
            println!("mail-edge-xray initialized (bind={})", cfg.bind_addr);
        }
        Err(err) => {
            eprintln!("configuration error: {err}");
            std::process::exit(1);
        }
    }
}
