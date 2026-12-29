//! The file as written: field names and types only. `validate` checks the values.

use std::fmt;
use std::marker::PhantomData;
use std::thread;

use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, MapAccess, Visitor};
use toml::Spanned;
use toml::de::{DeTable, DeValue};

/// Enough for the deepest nesting that `toml` accepts, also in a debug build.
const STACK_LEN: usize = 16 * 1024 * 1024;
const MAX_SHOWN_FIELD_NAME: usize = 64;

/// A table, and only a table: serde would also fill a struct from an array.
pub(crate) struct Table<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Table<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TableVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for TableVisitor<T> {
            type Value = Table<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a table")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Table)
            }
        }

        deserializer.deserialize_map(TableVisitor(PhantomData))
    }
}

pub(crate) type List<T> = Spanned<Vec<Spanned<T>>>;
type Text = Spanned<String>;
type Integer = Option<Spanned<i64>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct File {
    /// Already checked by [`parse`].
    #[serde(rename = "version")]
    _version: i64,
    pub(crate) listeners: List<Table<Listener>>,
    pub(crate) limits: Option<Table<Limits>>,
    pub(crate) timeouts: Option<Table<Timeouts>>,
    pub(crate) headers: Option<Table<Headers>>,
    pub(crate) upstreams: List<Table<Upstream>>,
    pub(crate) routes: List<Table<Route>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Listener {
    pub(crate) address: Text,
    pub(crate) tls: Option<Table<ListenerTls>>,
    pub(crate) plaintext: Option<Spanned<bool>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListenerTls {
    pub(crate) certificate: Text,
    pub(crate) private_key: Table<SecretRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRef {
    pub(crate) file: Text,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Limits {
    pub(crate) max_header_bytes: Integer,
    pub(crate) max_header_count: Integer,
    pub(crate) max_body_bytes: Integer,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Timeouts {
    pub(crate) client_read_ms: Integer,
    pub(crate) client_write_ms: Integer,
    pub(crate) client_keepalive_s: Integer,
    pub(crate) upstream_connect_ms: Integer,
    pub(crate) upstream_read_ms: Integer,
    pub(crate) upstream_write_ms: Integer,
    pub(crate) upstream_idle_ms: Integer,
    pub(crate) request_total_ms: Integer,
    pub(crate) upgrade_idle_ms: Integer,
    pub(crate) shutdown_s: Integer,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Headers {
    #[serde(default)]
    pub(crate) reject: Vec<Text>,
    #[serde(default)]
    pub(crate) remove: Vec<Text>,
    #[serde(default)]
    pub(crate) allow: Vec<Text>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Upstream {
    pub(crate) name: Text,
    pub(crate) address: Text,
    #[serde(default)]
    pub(crate) allow_address_classes: Vec<Text>,
    pub(crate) protocol: Option<Text>,
    pub(crate) tls: Option<Table<UpstreamTls>>,
    pub(crate) plaintext: Option<Spanned<bool>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpstreamTls {
    pub(crate) server_name: Text,
    pub(crate) ca_file: Option<Text>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Route {
    pub(crate) name: Text,
    pub(crate) hosts: List<String>,
    #[serde(rename = "match")]
    pub(crate) kind: Text,
    pub(crate) path: Text,
    pub(crate) methods: Option<List<String>>,
    pub(crate) upstream: Text,
    pub(crate) upgrade: Option<Spanned<bool>>,
}

/// Byte offset and message.
type SchemaError = (usize, String);

/// Parses on a thread of its own, because `toml` recurses deeply enough to overflow the stack of
/// an ordinary thread, which would abort the process.
pub(crate) fn parse(source: &str) -> Result<File, SchemaError> {
    thread::scope(|scope| {
        thread::Builder::new()
            .name("config-parser".to_owned())
            .stack_size(STACK_LEN)
            .spawn_scoped(scope, || parse_here(source))
            .map_err(|_| (0, "cannot start the parser thread".to_owned()))?
            .join()
            .unwrap_or_else(|_| Err((0, "internal error in the parser".to_owned())))
    })
}

fn parse_here(source: &str) -> Result<File, SchemaError> {
    let root = DeTable::parse(source).map_err(|error| {
        // Only this message is known to contain nothing from the file.
        let message = match error.message() {
            "duplicate key" => "duplicate key",
            _ => "invalid TOML syntax",
        };
        (start(&error), message.to_owned())
    })?;
    check_version(root.get_ref())?;
    let deserializer = toml::Deserializer::from(root);
    Table::<File>::deserialize(deserializer)
        .map(|Table(file)| file)
        .map_err(|error| (start(&error), describe(error.message())))
}

fn start(error: &toml::de::Error) -> usize {
    error.span().map_or(0, |span| span.start)
}

/// Comes before every other check of the content, so that a newer file gives this error.
fn check_version(root: &DeTable<'_>) -> Result<(), SchemaError> {
    let version = root.iter().find(|(key, _)| key.get_ref() == "version");
    let Some((_, version)) = version else {
        return Err((0, "missing field `version`".to_owned()));
    };
    let at = version.span().start;
    let DeValue::Integer(number) = version.get_ref() else {
        return Err((at, WRONG_TYPE.to_owned()));
    };
    if i64::from_str_radix(number.as_str(), number.radix()) == Ok(1) {
        Ok(())
    } else {
        Err((at, "unsupported version, expected 1".to_owned()))
    }
}

const WRONG_TYPE: &str = "wrong type";

/// Type errors of serde can contain the value. Only the two that contain a field name are kept.
fn describe(message: &str) -> String {
    if let Some((name, _)) = message
        .strip_prefix("unknown field `")
        // The list of expected fields after the name has no such text, but the name could.
        .and_then(|rest| rest.rsplit_once("`, expected "))
        // How serde shows a date where a table is expected.
        .filter(|(name, _)| !name.starts_with("$__toml_private"))
    {
        let mut shown: String = name.escape_debug().take(MAX_SHOWN_FIELD_NAME).collect();
        if name.escape_debug().nth(MAX_SHOWN_FIELD_NAME).is_some() {
            shown.push('…');
        }
        return format!("unknown field `{shown}`");
    }
    match message
        .strip_prefix("missing field `")
        .and_then(|rest| rest.strip_suffix('`'))
    {
        Some(name) => format!("missing field `{name}`"),
        None => WRONG_TYPE.to_owned(),
    }
}
