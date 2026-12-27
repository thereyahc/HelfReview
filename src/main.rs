use anyhow::Result;
use clap::{Parser, Subcommand};
use helfreview::{config::Config, db::Db, store::Vault, web, worker};

#[derive(Parser)]
#[command(version, about = "AI security review for pull requests")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the dashboard and the review workers
    Serve {
        #[arg(long, default_value = "127.0.0.1:8000")]
        listen: String,
    },
    /// Create a user; the password is read from HELFREVIEW_PASSWORD
    CreateUser {
        username: String,
        #[arg(long, default_value = "member")]
        role: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let cfg = Config::from_env();
    let path = cfg.or("DB_PATH", "helfreview.db").to_string();
    let db = Db::open(&path)?;
    match cli.command {
        Command::Serve { listen } => {
            let vault = Vault::open(&format!("{path}.key"))?;
            web::bootstrap(&cfg, &db)?;
            let app = web::App::new(cfg.clone(), db, vault);
            worker::start(app.clone());
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            tracing::info!("listening on http://{listen}");
            axum::serve(listener, web::router(app))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
        }
        Command::CreateUser { username, role } => {
            db.create_user(&username, cfg.get("HELFREVIEW_PASSWORD"), &role)?;
            println!("created {username} ({role})");
        }
    }
    Ok(())
}
