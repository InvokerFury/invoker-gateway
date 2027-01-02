//! Rules about the source, not the behaviour.

use std::fs;
use std::path::Path;

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}

/// `uri.path()` hides the absolute form of a target.
#[test]
fn the_uri_is_used_only_for_the_authority() {
    let sources = fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap();
    let mut uses = 0;
    for entry in sources {
        let source = fs::read_to_string(entry.unwrap().path()).unwrap();
        uses += source.matches("uri.authority()").count();
        let rest = source.replace("uri.authority()", "").to_ascii_lowercase();
        assert!(!rest.contains("uri"), "another use of the URI");
    }
    assert_eq!(uses, 1);
}

/// ADR-0001: no Pingora type is public, so that it can be replaced.
#[test]
fn only_run_and_its_error_are_public() {
    let library = read("src/lib.rs");
    let public: Vec<_> = library
        .lines()
        .filter(|line| line.starts_with("pub "))
        .collect();
    assert_eq!(
        public,
        [
            "pub enum StartError {",
            "pub fn run(config: &Path) -> Result<(), StartError> {"
        ]
    );
    for module in ["own_address", "panics", "proxy", "tls", "unenforced"] {
        assert!(library.contains(&format!("\nmod {module};\n")), "{module}");
    }
}

#[test]
fn dependencies() {
    assert!(read("Cargo.toml").contains("\npingora = { version = \"=0.9.1\","));
    for (manifest, expected) in [
        ("../gateway-core/Cargo.toml", &[][..]),
        (
            "../gateway-config/Cargo.toml",
            &["gateway-core", "serde", "toml"],
        ),
    ] {
        let manifest = read(manifest);
        let names: Vec<_> = manifest
            .lines()
            .skip_while(|line| *line != "[dependencies]")
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .filter_map(|line| line.split_once(" = "))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, expected);
    }
}
