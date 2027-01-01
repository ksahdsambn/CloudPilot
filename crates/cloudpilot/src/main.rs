//! CloudPilot CLI and server entrypoint (`serve`, `admin bootstrap`, `backup`, `restore`, `secrets init`, `migrate`).

use clap::Parser;
use cloudpilot::cli::{dispatch, Cli};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let cli = Cli::parse();
    dispatch(cli).await
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use cloudpilot::cli::{AdminCommands, Cli, Commands, SecretsCommands};

    #[test]
    fn cli_parses_all_required_subcommands() {
        let serve_cli = Cli::try_parse_from(["cloudpilot", "serve", "--listen", "127.0.0.1:9090"])
            .expect("serve parses");
        assert_eq!(
            serve_cli.command,
            Commands::Serve {
                listen: Some("127.0.0.1:9090".parse().unwrap()),
                db_wait_secs: 30,
            }
        );

        let bootstrap_cli = Cli::try_parse_from(["cloudpilot", "admin", "bootstrap"])
            .expect("admin bootstrap parses");
        assert_eq!(
            bootstrap_cli.command,
            Commands::Admin {
                action: AdminCommands::Bootstrap,
            }
        );

        let backup_cli = Cli::try_parse_from(["cloudpilot", "backup", "--target", "/backups"])
            .expect("backup parses");
        assert_eq!(
            backup_cli.command,
            Commands::Backup {
                target: Some("/backups".to_string()),
            }
        );

        let restore_cli =
            Cli::try_parse_from(["cloudpilot", "restore", "--archive", "/backups/a.enc"])
                .expect("restore parses");
        assert_eq!(
            restore_cli.command,
            Commands::Restore {
                archive: "/backups/a.enc".to_string(),
            }
        );

        let secrets_cli =
            Cli::try_parse_from(["cloudpilot", "secrets", "init", "--dir", "/tmp/sec"])
                .expect("secrets init parses");
        assert_eq!(
            secrets_cli.command,
            Commands::Secrets {
                action: SecretsCommands::Init {
                    dir: "/tmp/sec".to_string(),
                },
            }
        );

        let migrate_cli = Cli::try_parse_from(["cloudpilot", "migrate"]).expect("migrate parses");
        assert_eq!(migrate_cli.command, Commands::Migrate);
    }
}
