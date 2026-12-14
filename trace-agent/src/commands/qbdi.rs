// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use std::env;
use std::process::ExitCode;

use crate::cli::QbdiCommand;
use crate::qbdi_rs::Vm;

pub(crate) fn run_qbdi(command: QbdiCommand) -> ExitCode {
    match command {
        QbdiCommand::Status => {
            print_qbdi_status();
            ExitCode::SUCCESS
        }
        QbdiCommand::VmSmoke => match Vm::new() {
            Ok(_vm) => {
                println!("QBDI VM smoke test succeeded");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("QBDI VM smoke test failed: {error}");
                ExitCode::FAILURE
            }
        },
    }
}

fn print_qbdi_status() {
    println!("trace-agent {}", env!("CARGO_PKG_VERSION"));
    print_path_setting(
        "include",
        "QBDI_INCLUDE_DIR",
        env!("QBDI_DEFAULT_INCLUDE_DIR"),
    );
    print_path_setting("lib", "QBDI_LIB_DIR", env!("QBDI_DEFAULT_LIB_DIR"));
}

fn print_path_setting(label: &str, env_name: &str, default: &str) {
    match env::var(env_name) {
        Ok(value) if !value.is_empty() => {
            println!("QBDI {label} dir: {value} (from {env_name})");
        }
        _ => {
            println!("QBDI {label} dir: {default} (default)");
        }
    }
}
