//! Thin CLI entry point for `winhand` routing subcommands and stable exit codes.

mod args;
mod client;
mod supervisor;
mod worker;

use args::{Command, ExitCode, USAGE, parse_args};
use std::process;

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let result = match parse_args(&raw) {
        Ok(Command::Help) => {
            print!("{USAGE}");
            Ok(())
        }
        Ok(Command::Version { json }) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "protocol_version": winhand_proto::protocol::PROTOCOL_VERSION,
                        "os": std::env::consts::OS,
                        "arch": std::env::consts::ARCH,
                    })
                );
            } else {
                println!("winhand {}", env!("CARGO_PKG_VERSION"));
            }
            Ok(())
        }
        Ok(Command::Worker) => worker::run_worker(),
        Ok(Command::Serve(serve_args)) => supervisor::run_serve(&serve_args),
        Ok(Command::Call(call_args)) => client::run_call(&call_args),
        Ok(Command::Doctor { json }) => client::run_doctor(json),
        Ok(Command::InstallTask(task_args)) => {
            if task_args.print_xml {
                print!(
                    "{}",
                    winhand_win::install::render_interactive_task_xml(
                        &task_args.exe_path,
                        task_args.port,
                        &task_args.token_file,
                        task_args.pipe.as_deref(),
                    )
                );
                Ok(())
            } else {
                winhand_win::install::install_interactive_task(
                    &task_args.task_name,
                    &task_args.exe_path,
                    task_args.port,
                    &task_args.token_file,
                    task_args.pipe.as_deref(),
                )
                .map_err(args::CliError::failed)
            }
        }
        Err(err) => Err(err),
    };

    if let Err(err) = result {
        eprintln!("winhand: {}", err.message);
        process::exit(err.exit as i32);
    }
    process::exit(ExitCode::Ok as i32);
}
