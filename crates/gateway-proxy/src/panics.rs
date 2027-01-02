//! What a panic prints. Its message can contain text from Pingora, and so parts of a request.

use std::io::Write;
use std::panic;

/// Prints only where the panic happened, for every thread from now on.
pub(crate) fn print_only_the_location() {
    panic::set_hook(Box::new(|info| {
        let place = info.location().map_or_else(
            || "an unknown place".to_owned(),
            |location| format!("{}:{}", location.file(), location.line()),
        );
        // Nobody may be reading.
        let _ = writeln!(std::io::stderr(), "internal error at {place}");
    }));
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    /// Runs only in the process that the next test starts.
    #[test]
    #[ignore = "panics, started by another test"]
    fn panics_with_a_secret() {
        super::print_only_the_location();
        panic!("secret {}", 1);
    }

    #[test]
    fn a_panic_prints_only_the_location() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "--exact"])
            .arg("panics::tests::panics_with_a_secret")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let all = [output.stdout, output.stderr].concat();
        let all = String::from_utf8(all).unwrap();
        let place = format!("internal error at {}:", file!());
        assert!(all.contains(&place), "{all}");
        assert!(!all.contains("secret 1"), "{all}");
    }
}
