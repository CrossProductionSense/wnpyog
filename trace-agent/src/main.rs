// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use std::process::ExitCode;

use clap::Parser;

pub mod analysis;
mod assets;
mod cli;
mod commands;
mod embedded;
pub mod qbdi_rs;
pub mod tracebin;

use cli::{Cli, Command};
use commands::{run_analyze, run_format, run_qbdi, run_trace};

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Qbdi { command } => run_qbdi(command),
        Command::Trace { command } => run_trace(command),
        Command::Format { command } => run_format(command),
        Command::Analyze { command } => run_analyze(command),
    }
}
