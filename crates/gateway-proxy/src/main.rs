use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let (message, code) = match arguments.as_slice() {
        [option, file] if option == "--config" => match gateway_proxy::run(Path::new(file)) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => (error.to_string(), 1),
        },
        _ => ("usage: invoker-gateway --config <file>".to_owned(), 2),
    };
    // Nobody may be reading. The exit code still tells what happened.
    let _ = writeln!(std::io::stderr(), "{message}");
    ExitCode::from(code)
}
