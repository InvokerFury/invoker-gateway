//! Certificate and key of the listener. Not through `TlsSettings::intermediate`, which accepts a
//! certificate that does not fit the key, and asks for a passphrase on the terminal.

use std::fs::File;
use std::io::Read;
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

/// The errors never contain the text of OpenSSL, the path of the key or its content.
pub(crate) fn settings(files: &ListenerTls) -> Result<TlsSettings, StartError> {
    let mut chain = certificates(&files.certificate)?.into_iter();
    let leaf = chain
        .next()
        .ok_or_else(|| invalid(CERTIFICATE, "the file contains no certificate"))?;
    let key = private_key(&files.private_key)?;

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
    Ok(settings)
}

fn certificates(path: &Path) -> Result<Vec<X509>, StartError> {
    X509::stack_from_pem(&read(path, CERTIFICATE)?)
        .map_err(|_| invalid(CERTIFICATE, "the file is not a valid PEM certificate"))
}

fn private_key(secret: &SecretRef) -> Result<PKey<Private>, StartError> {
    let SecretRef::File(path) = secret else {
        return Err(invalid(PRIVATE_KEY, "this kind of secret is not supported"));
    };
    let pem = read(path, PRIVATE_KEY)?;
    // Without the callback OpenSSL would ask for a passphrase.
    PKey::private_key_from_pem_callback(&pem, |_| Ok(0)).map_err(|_| {
        invalid(
            PRIVATE_KEY,
            "the file is not a valid PEM key without a passphrase",
        )
    })
}

fn read(path: &Path, setting: &'static str) -> Result<Vec<u8>, StartError> {
    let mut content = Vec::new();
    // One byte more than allowed, to notice a file that is too large.
    let read = File::open(path)
        .and_then(|file| file.take(MAX_FILE_LEN + 1).read_to_end(&mut content))
        .map_err(|error| invalid(setting, &format!("cannot read the file: {error}")))?;
    if read as u64 > MAX_FILE_LEN {
        return Err(invalid(setting, "the file is larger than 1 MiB"));
    }
    Ok(content)
}

fn invalid(setting: &'static str, reason: &str) -> StartError {
    StartError::Tls {
        setting,
        reason: reason.to_owned(),
    }
}
