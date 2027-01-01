//! `cp-verify`: CloudPilot acceptance verification runner (`local`, `live`, `operations`, `performance`, `cleanup`, `release`).

use clap::Parser;
use cp_acceptance_runner::{execute_cli, Cli};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    tokio::task::yield_now().await;
    let cli = Cli::parse();
    execute_cli(cli)
}
