use std::process::ExitCode;

use crate::cli::FormatCommand;
use crate::tracebin;

pub(crate) fn run_format(command: FormatCommand) -> ExitCode {
    match command {
        FormatCommand::Convert { input, out, limit } => {
            let options = tracebin::ConvertOptions { limit };
            match tracebin::convert_file(&input, &out, options) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("failed to convert {}: {error}", input.display());
                    ExitCode::FAILURE
                }
            }
        }
    }
}
