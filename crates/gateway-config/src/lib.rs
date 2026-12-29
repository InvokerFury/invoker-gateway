//! Reads the gateway's configuration file and compiles it into an immutable [`Snapshot`].
//!
//! Implements `docs/architecture/configuration.md`. An invalid file gives errors with their
//! location and never a partial snapshot.

mod error;
mod headers;
mod router;
mod schema;
mod snapshot;
mod validate;

use std::fs::File;
use std::io::Read;
use std::path::Path;

pub use error::{ConfigError, ConfigErrors, LoadError};
pub use headers::HeaderAction;
pub use router::{Lookup, NoRoute};
pub use snapshot::{
    Limits, Listener, ListenerTls, Protocol, Route, SecretRef, Snapshot, Timeouts, Transport,
    Upstream, UpstreamTls,
};

use error::Errors;

/// Largest accepted file in bytes.
const MAX_FILE_LEN: usize = 1024 * 1024;

/// Reads the file at `path` and compiles it.
pub fn load(path: &Path) -> Result<Snapshot, LoadError> {
    let mut source = Vec::new();
    // One byte more than allowed, so that `compile` sees that the file is too large.
    let limit = MAX_FILE_LEN as u64 + 1;
    File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut source))
        .map_err(LoadError::Read)?;
    compile(&source).map_err(LoadError::Invalid)
}

/// Compiles the content of a configuration file.
///
/// The result depends only on `source`: files named in it are not opened.
pub fn compile(source: &[u8]) -> Result<Snapshot, ConfigErrors> {
    if source.len() > MAX_FILE_LEN {
        return Err(ConfigErrors::at_start("file is larger than 1 MiB"));
    }
    let (text, invalid) = match str::from_utf8(source) {
        Ok(text) => (text, false),
        Err(error) => {
            let valid = source.get(..error.valid_up_to()).unwrap_or_default();
            (str::from_utf8(valid).unwrap_or_default(), true)
        }
    };
    let mut errors = Errors::new(text);
    if invalid {
        errors.push(text.len(), "file is not valid UTF-8");
        return Err(errors.finish());
    }
    let file = match schema::parse(text) {
        Ok(file) => file,
        Err((at, message)) => {
            errors.push(at, message);
            return Err(errors.finish());
        }
    };
    let snapshot = validate::snapshot(file, &mut errors);
    match snapshot {
        Some(snapshot) if errors.is_empty() => Ok(snapshot),
        _ => Err(errors.finish()),
    }
}
