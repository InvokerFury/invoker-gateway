//! The file as a whole: format, locations, limits on size and nesting, secrets, determinism.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a panic is a failed test"
)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use common::{LISTENER, ROUTE, UPSTREAM, invalid, rejects, replaced, valid, with};
use gateway_config::{ConfigErrors, LoadError, Transport, compile, load};
use proptest::collection::vec;
use proptest::prelude::*;

const MIB: usize = 1024 * 1024;

/// The example of the design document, so that the two cannot differ.
fn example() -> &'static str {
    let document = include_str!("../../../docs/architecture/configuration.md");
    let (_, rest) = document.split_once("```toml\n").unwrap();
    rest.split_once("```").unwrap().0
}

fn temporary_file(name: &str, content: &[u8]) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::write(&path, content).unwrap();
    path
}

fn assert_no_internal_error(errors: &ConfigErrors) {
    // `compile` turns a panic of the parser thread into this error.
    assert!(!errors.to_string().contains("internal error"), "{errors}");
}

#[test]
fn the_documented_example_loads() {
    let path = temporary_file("example.toml", example().as_bytes());
    let snapshot = load(&path).unwrap();
    assert_eq!(snapshot.listener().address.port(), 8443);
    assert!(matches!(snapshot.listener().transport, Transport::Tls(_)));
}

#[test]
fn unknown_fields_are_rejected_at_every_level() {
    let route = "[[routes]]\nname = 's'\nhosts = ['i']\nmatch = 'exact'\npath = '/'\n";
    for marked in [
        with("").replacen("version", "§x = 1\nversion", 1),
        replaced("plaintext", "§x = 1\nplaintext"),
        replaced(UPSTREAM, &format!("{UPSTREAM}§x = 1\n")),
        with("§x = 1\n"),
        with("[limits]\n  §x = 1\n"),
        with("[timeouts]\n§x = 1\n"),
        with("[headers]\n§x = 1\n"),
        with("[§x]\n"),
        with("[[§x]]\n"),
        with(&format!("{route}upstream = 'u'\n§x.y = 1\n")),
        replaced(
            "plaintext = true",
            "tls = { certificate = '/c', private_key = { file = '/k' }, §x = 1 }",
        ),
        replaced(
            "plaintext = true",
            "tls = { certificate = '/c', private_key = { file = '/k', §x = 1 } }",
        ),
        replaced(
            "'10.0.0.1:80'\nplaintext = true",
            "'10.0.0.1:80'\ntls = { server_name = 'n', §x = 1 }",
        ),
    ] {
        rejects(&marked, &["unknown field `x`"]);
    }
}

#[test]
fn duplicate_keys_and_tables_are_rejected() {
    for marked in [
        with("").replacen("version = 1", "version = 1\n§version = 1", 1),
        with("[limits]\nmax_header_count = 1\n§max_header_count = 1\n"),
        with("[limits]\n[§limits]\n"),
        replaced(
            "plaintext = true",
            "tls = { certificate = '/c', §certificate = '/c' }",
        ),
    ] {
        rejects(&marked, &["duplicate key"]);
    }
}

#[test]
fn wrong_types_are_rejected() {
    for marked in [
        replaced("version = 1", "version = §'1'"),
        replaced("version = 1", "version = §1.0"),
        replaced("'0.0.0.0:80'", "§80"),
        replaced("plaintext = true", "plaintext = §'true'"),
        replaced("plaintext = true", "tls = §true"),
        replaced("['h']", "§'h'"),
        replaced("['h']", "[§1]"),
        replaced("path = '/'", "path = §['/']"),
        with("[limits]\nmax_body_bytes = §1.5\n"),
        with("[limits]\nmax_body_bytes = §'1'\n"),
        with("[timeouts]\nshutdown_s = §30:00\n").replace("30:00", "07:30:00"),
        with("upgrade = §1\n"),
        with("§[[limits]]\n"),
        // An array must not fill a table by position.
        replaced("plaintext = true", "tls = §['/c', { file = '/k' }]"),
        replaced(
            "plaintext = true",
            "tls = { certificate = '/c', private_key = §['/k'] }",
        ),
        format!("version = 1\nlimits = §[1024, 1, 1]\n{LISTENER}{UPSTREAM}{ROUTE}"),
        format!("version = 1\ntimeouts = §[1000]\n{LISTENER}{UPSTREAM}{ROUTE}"),
        format!("version = 1\nheaders = §[['X-A']]\n{LISTENER}{UPSTREAM}{ROUTE}"),
        format!("version = 1\nupstreams = [§['u', '10.0.0.1:80']]\n{LISTENER}{ROUTE}"),
        format!("version = 1\nroutes = [§['r', ['h'], 'prefix', '/']]\n{LISTENER}{UPSTREAM}"),
        replaced(
            "'10.0.0.1:80'\nplaintext = true",
            "'10.0.0.1:80'\ntls = §['n']",
        ),
        format!("version = 1\nlimits = §1979-05-27\n{LISTENER}{UPSTREAM}{ROUTE}"),
        format!("version = 1\nlisteners = [§['0.0.0.0:80']]\n{UPSTREAM}{ROUTE}"),
    ] {
        rejects(&marked, &["wrong type"]);
    }
}

#[test]
fn missing_fields_point_to_their_table() {
    let tls = "tls = { certificate = '/c', private_key = { file = '/k' } }";
    let secure = replaced("plaintext = true", tls);
    let server = replaced(
        "'10.0.0.1:80'\nplaintext = true",
        "'10.0.0.1:80'\ntls = §{ ca_file = '/c' }",
    );
    for (marked, field) in [
        (
            format!("§{}", with("").replacen("version = 1\n", "", 1)),
            "version",
        ),
        (format!("§version = 1\n{UPSTREAM}{ROUTE}"), "listeners"),
        (format!("§version = 1\n{LISTENER}{ROUTE}"), "upstreams"),
        (format!("§version = 1\n{LISTENER}{UPSTREAM}"), "routes"),
        (
            replaced("[[listeners]]\naddress = '0.0.0.0:80'", "§[[listeners]]"),
            "address",
        ),
        (
            secure.replacen("{ certificate = '/c', ", "§{ ", 1),
            "certificate",
        ),
        (
            secure.replacen("tls = {", "tls = §{", 1).replacen(
                ", private_key = { file = '/k' }",
                "",
                1,
            ),
            "private_key",
        ),
        (secure.replacen("{ file = '/k' }", "§{}", 1), "file"),
        (
            replaced("[[upstreams]]\nname = 'u'", "§[[upstreams]]"),
            "name",
        ),
        (
            replaced("[[upstreams]]", "§[[upstreams]]").replacen(
                "address = '10.0.0.1:80'\n",
                "",
                1,
            ),
            "address",
        ),
        (server, "server_name"),
        (replaced("[[routes]]\nname = 'r'", "§[[routes]]"), "name"),
        (
            replaced("[[routes]]", "§[[routes]]").replacen("hosts = ['h']\n", "", 1),
            "hosts",
        ),
        (
            replaced("[[routes]]", "§[[routes]]").replacen("match = 'prefix'\n", "", 1),
            "match",
        ),
        (
            replaced("[[routes]]", "§[[routes]]").replacen("path = '/'\n", "", 1),
            "path",
        ),
        (
            replaced("[[routes]]", "§[[routes]]").replacen("upstream = 'u'\n", "", 1),
            "upstream",
        ),
    ] {
        rejects(&marked, &[&format!("missing field `{field}`")]);
    }
}

#[test]
fn locations_count_characters_and_lines_in_every_encoding() {
    let rows = [
        (with("[limits]\n§'é' = 1\n"), "unknown field"),
        (
            with("# é日本\n[limits]\nmax_header_count = §0 # é\n"),
            "expected a number",
        ),
        (
            replaced("version = 1", "§x = 'é'\nversion = 1"),
            "unknown field",
        ),
        (
            replaced("version = 1", "version = 1\nx = 'é' §y"),
            "invalid TOML syntax",
        ),
        (
            replaced("['h']", "['é日本', 'h', §'h']").replace("'é日本'", "'xn--e'"),
            "listed twice",
        ),
        (
            replaced(
                "plaintext = true",
                "tls = { certificate = '/é日', private_key = §'k' }",
            ),
            "wrong type",
        ),
        (
            with("[limits]\nx = '''\né\n''' §y\n"),
            "invalid TOML syntax",
        ),
    ];
    for (marked, message) in rows {
        let crlf = marked.replace('\n', "\r\n");
        rejects(&marked, &[message]);
        rejects(&crlf, &[message]);
        rejects(&format!("\u{FEFF}{marked}"), &[message]);
        rejects(&format!("\u{FEFF}{crlf}"), &[message]);
    }
}

#[test]
fn the_version_is_checked_first() {
    for version in ["2", "0", "-1", "99999999999999999999"] {
        rejects(
            &format!("a = 1\nversion = §{version}\nunknown = 1\n"),
            &["unsupported version"],
        );
    }
    // A file that does not parse has no reliable version.
    rejects("version = 2\nx = §y\n", &["invalid TOML syntax"]);
    rejects("version = 2\nx = 1\n§x = 1\n", &["duplicate key"]);
    rejects("§unknown = 1\n", &["missing field `version`"]);
    rejects("§", &["missing field `version`"]);
}

#[test]
fn independent_errors_are_all_reported_in_order() {
    let source = "\
version = 1
routes = [{ name = 'r', hosts = ['h'], match = §'regex', path = '/', upstream = §'x' }]
upstreams = [{ name = 'u', address = §'host:80', plaintext = true }]
listeners = [{ address = §'1.2.3.4:0', plaintext = true }]
";
    rejects(
        source,
        &[
            "`exact` or `prefix`",
            "no upstream `x`",
            "IP address",
            "IP address",
        ],
    );
}

#[test]
fn at_most_100_errors_are_reported() {
    let hosts =
        "[[upstreams]]\nname = 'U'\naddress = '10.0.0.1:80'\nplaintext = true\n".repeat(150);
    let errors = invalid(&with(&hosts));
    assert_eq!(errors.as_slice().len(), 100);
    assert_eq!(errors.as_slice()[0].line(), 16);
}

#[test]
fn field_names_are_escaped_and_cut() {
    let long = "x".repeat(200);
    let errors = invalid(&with(&format!("[limits]\n{long} = 1\n"))).to_string();
    assert!(
        errors.contains(&"x".repeat(64)) && !errors.contains(&"x".repeat(65)),
        "{errors}"
    );
    let errors = invalid(&with("[limits]\n\"a\\n\\u001b[31m`, expected \" = 1\n")).to_string();
    assert!(errors.contains(r"a\n\u{1b}[31m`, expected "), "{errors}");
}

#[test]
fn a_file_of_1_mib_is_accepted_and_one_byte_more_is_not() {
    let mut content = with("#").into_bytes();
    content.resize(MIB, b'x');
    assert!(load(&temporary_file("largest.toml", &content)).is_ok());

    content.push(b'x');
    let error = load(&temporary_file("too-large.toml", &content)).unwrap_err();
    assert!(error.to_string().contains("larger than 1 MiB"), "{error}");
    assert!(compile(&content).is_err());
}

/// The device never ends, so this returns only if `load` stops reading.
#[cfg(target_os = "linux")]
#[test]
fn load_does_not_read_beyond_the_limit() {
    let error = load(Path::new("/dev/zero")).unwrap_err();
    assert!(error.to_string().contains("larger than 1 MiB"), "{error}");
}

#[test]
fn a_missing_file_is_an_error() {
    let result = load(Path::new("/nonexistent/gateway.toml"));
    assert!(matches!(result, Err(LoadError::Read(_))));
}

#[test]
fn invalid_utf8_is_an_error_with_its_location() {
    let errors = compile(b"version = 1\n# \xC3\xA9 \xFF\n").unwrap_err();
    assert_eq!(
        errors.to_string(),
        "line 2, column 5: file is not valid UTF-8"
    );
}

#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let key = vec!["a"; 79].join(".");
    let tables = format!("{}1{}", format!("{{{key} = ").repeat(80), "}".repeat(80));
    let sources = [
        format!("version = 1\nx = {tables}\n"),
        format!("version = 1\n[[{key}]]\n{key} = {tables}\n"),
        format!(
            "version = 1\nx = {}{}\n",
            "[".repeat(100_000),
            "]".repeat(100_000)
        ),
    ];
    // The last one is refused by the depth limit of `toml`.
    let messages = ["unknown field", "unknown field", "invalid TOML syntax"];
    for (source, message) in sources.into_iter().zip(messages) {
        let caller = thread::Builder::new().stack_size(2 * MIB);
        let result = caller
            .spawn(move || compile(source.as_bytes()))
            .unwrap()
            .join();
        let errors = result.unwrap().unwrap_err();
        assert!(errors.to_string().contains(message), "{errors}");
    }
}

/// None of the named files exist.
#[test]
fn compile_opens_no_file() {
    let source = replaced(
        "plaintext = true",
        "tls = { certificate = '/nonexistent/c', private_key = { file = '/nonexistent/k' } }",
    )
    .replace(
        "'10.0.0.1:80'\nplaintext = true",
        "'10.0.0.1:80'\ntls = { server_name = 'n', ca_file = '/nonexistent/ca' }",
    );
    valid(&source);
}

#[test]
fn errors_do_not_contain_values() {
    let key = |value: &str| {
        replaced(
            "plaintext = true",
            &format!("tls = {{ certificate = '/c', private_key = {value} }}"),
        )
    };
    let pem = "{ file = \"\"\"\n-----BEGIN PRIVATE KEY-----\nhunter2\n-----END PRIVATE KEY-----\n\"\"\" }";
    let sources = [
        key("\"hunter2\""),
        key(pem),
        key("{ file = 'hunter2' }"),
        key("[\"hunter2\"]"),
        with("[limits]\nmax_body_bytes = \"hunter2\"\n"),
        with("[limits]\nunknown = \"hunter2\"\n"),
        with("x = \"hunter2\" y\n"),
        with("x = hunter2\n"),
        with("x = \"hunter2\n"),
        with("x = 1\nx = \"hunter2\"\n"),
        with("[headers]\nremove = ['hunter2 ']\n"),
        with("[headers]\nallow = ['hunter2']\n"),
        replaced("version = 1", "version = \"hunter2\""),
        replaced("'0.0.0.0:80'", "'hunter2'"),
        replaced("'10.0.0.1:80'", "'hunter2'"),
        replaced("name = 'u'", "name = 'hunter2!'"),
        replaced("['h']", "['hunter2!']"),
        replaced("match = 'prefix'", "match = 'hunter2'"),
        replaced("path = '/'", "path = 'hunter2'"),
        replaced("upstream = 'u'", "upstream = 'hunter2!'"),
        with("methods = ['hunter2']\n"),
        replaced(
            "plaintext = true\n[[routes]]",
            "plaintext = true\nprotocol = 'hunter2'\n[[routes]]",
        ),
        replaced(
            "plaintext = true\n[[routes]]",
            "plaintext = true\nallow_address_classes = ['hunter2']\n[[routes]]",
        ),
    ];
    for source in sources {
        let errors = invalid(&source);
        assert!(
            !format!("{errors} {errors:?}").contains("hunter2"),
            "{errors}"
        );
        let load_error = LoadError::Invalid(errors);
        assert!(!format!("{load_error} {load_error:?}").contains("hunter2"));
    }
}

#[test]
fn debug_of_the_snapshot_hides_the_key_path() {
    let snapshot = valid(example());
    for text in [format!("{snapshot:?}"), format!("{snapshot:#?}")] {
        assert!(
            text.contains("api.crt") && !text.contains("api.key"),
            "{text}"
        );
    }
}

#[test]
fn the_same_file_gives_the_same_snapshot_in_every_process() {
    const CHILD: &str = "GATEWAY_CONFIG_TEST_CHILD";
    let snapshot = valid(example());
    let debug = format!("snapshot={snapshot:?}");
    if std::env::var_os(CHILD).is_some() {
        println!("{debug}");
        return;
    }
    assert_eq!(snapshot, valid(example()));
    assert_eq!(debug, format!("snapshot={:?}", valid(example())));
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "the_same_file_gives_the_same_snapshot_in_every_process",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let output = String::from_utf8(child.stdout).unwrap();
    assert!(output.contains(&debug), "{output}");
}

proptest! {
    #[test]
    fn compile_never_panics(source in vec(any::<u8>(), 0..200)) {
        if let Err(errors) = compile(&source) {
            assert_no_internal_error(&errors);
        }
    }

    /// Damaged valid files get further than random bytes.
    #[test]
    fn compile_never_panics_for_damaged_files(
        damage in vec((any::<prop::sample::Index>(), 0..8_usize, vec(any::<u8>(), 0..4)), 1..4),
    ) {
        let mut source = example().as_bytes().to_vec();
        for (at, removed, added) in damage {
            let at = at.index(source.len());
            let end = (at + removed).min(source.len());
            source.splice(at..end, added);
        }
        if let Err(errors) = compile(&source) {
            assert_no_internal_error(&errors);
            prop_assert!(!errors.as_slice().is_empty());
        }
    }
}
