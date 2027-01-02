//! Certificate and key of the listener. Not through `TlsSettings::intermediate`, which accepts a
//! certificate that does not fit the key, and asks for a passphrase on the terminal.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use gateway_config::{ListenerTls, SecretRef};
use pingora::listeners::tls::TlsSettings;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::{SslAcceptor, SslMethod};
use pingora::tls::x509::X509;

use crate::StartError;

/// Largest accepted certificate or key file in bytes.
const MAX_FILE_LEN: u64 = 1024 * 1024;

const CERTIFICATE: &str = "listeners.tls.certificate";
const PRIVATE_KEY: &str = "listeners.tls.private_key";

/// Permission bits of a file for everyone who is neither its owner nor in its group.
const EVERYONE_CAN_WRITE: u32 = 0o002;
const EVERYONE_CAN_READ: u32 = 0o004;

/// Also returns a warning if there is one. Warning and errors never contain the text of OpenSSL, the path of the key or its content.
pub(crate) fn settings(files: &ListenerTls) -> Result<(TlsSettings, Option<String>), StartError> {
    let mut chain = certificates(&files.certificate)?.into_iter();
    let leaf = chain
        .next()
        .ok_or_else(|| invalid(CERTIFICATE, "the file contains no certificate"))?;
    let (key, warning) = private_key(&files.private_key)?;

    // The Mozilla profile "intermediate": TLS 1.2 and 1.3.
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
        .map_err(|_| invalid("listeners.tls", "cannot set up TLS"))?;
    acceptor
        .set_certificate(&leaf)
        .map_err(|_| invalid(CERTIFICATE, "the certificate cannot be used"))?;
    for certificate in chain {
        acceptor
            .add_extra_chain_cert(certificate)
            .map_err(|_| invalid(CERTIFICATE, "the certificate chain cannot be used"))?;
    }
    acceptor
        .set_private_key(&key)
        .and_then(|()| acceptor.check_private_key())
        .map_err(|_| invalid(PRIVATE_KEY, "the key does not fit the certificate"))?;

    let mut settings = TlsSettings::from(acceptor);
    settings.enable_h2();
    Ok((settings, warning))
}

fn certificates(path: &Path) -> Result<Vec<X509>, StartError> {
    X509::stack_from_pem(&read(path, CERTIFICATE)?.content)
        .map_err(|_| invalid(CERTIFICATE, "the file is not a valid PEM certificate"))
}

fn private_key(secret: &SecretRef) -> Result<(PKey<Private>, Option<String>), StartError> {
    let SecretRef::File(path) = secret else {
        return Err(invalid(PRIVATE_KEY, "this kind of secret is not supported"));
    };
    let file = read(path, PRIVATE_KEY)?;
    if file.mode & EVERYONE_CAN_WRITE != 0 {
        return Err(invalid(PRIVATE_KEY, "everyone can write the file"));
    }
    // Only a warning, because Kubernetes mounts secrets like this by default.
    let warning = (file.mode & EVERYONE_CAN_READ != 0)
        .then(|| format!("warning: `{PRIVATE_KEY}`: everyone can read the file"));
    // Without the callback OpenSSL would ask for a passphrase.
    let key = PKey::private_key_from_pem_callback(&file.content, |_| Ok(0)).map_err(|_| {
        invalid(
            PRIVATE_KEY,
            "the file is not a valid PEM key without a passphrase",
        )
    })?;
    Ok((key, warning))
}

struct Content {
    content: Vec<u8>,
    mode: u32,
}

fn read(path: &Path, setting: &'static str) -> Result<Content, StartError> {
    let unreadable = |error: io::Error| invalid(setting, &format!("cannot read the file: {error}"));
    // Before opening it: a named pipe would wait for a writer.
    if !fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(invalid(setting, "not a regular file"));
    }
    let file = File::open(path).map_err(unreadable)?;
    let mode = file.metadata().map_err(unreadable)?.permissions().mode();
    let mut content = Vec::new();
    // One byte more than allowed, to notice a file that is too large.
    let read = file
        .take(MAX_FILE_LEN + 1)
        .read_to_end(&mut content)
        .map_err(unreadable)?;
    if read as u64 > MAX_FILE_LEN {
        return Err(invalid(setting, "the file is larger than 1 MiB"));
    }
    Ok(Content { content, mode })
}

fn invalid(setting: &'static str, reason: &str) -> StartError {
    StartError::Tls {
        setting,
        reason: reason.to_owned(),
    }
}
