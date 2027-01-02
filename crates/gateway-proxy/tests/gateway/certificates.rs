//! Certificates and keys, generated for each run.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::symm::Cipher;
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509Name};

use crate::gateway::temp_dir;

/// Part of the path of every file, to find paths in the output.
pub const DIRECTORY: &str = "certificate-directory";

pub struct Files {
    pub root: X509,
    /// Leaf, then intermediate.
    pub chain: PathBuf,
    pub key: PathBuf,
    pub other_key: PathBuf,
    pub encrypted_keys: [PathBuf; 2],
}

pub static FILES: LazyLock<Files> = LazyLock::new(|| {
    let (root_key, root) = issue("root", None);
    let (intermediate_key, intermediate) = issue("intermediate", Some((&root_key, &root)));
    let (key, leaf) = issue("api.example.com", Some((&intermediate_key, &intermediate)));
    let chain = [leaf.to_pem().unwrap(), intermediate.to_pem().unwrap()].concat();
    let cipher = Cipher::aes_128_cbc();
    let pkcs8 = key.private_key_to_pem_pkcs8_passphrase(cipher, b"p4ss");
    let traditional = key
        .ec_key()
        .unwrap()
        .private_key_to_pem_passphrase(cipher, b"p4ss");
    Files {
        root,
        chain: write("chain", &chain),
        key: write("key", &key.private_key_to_pem_pkcs8().unwrap()),
        other_key: write("other-key", &root_key.private_key_to_pem_pkcs8().unwrap()),
        encrypted_keys: [
            write("encrypted-pkcs8", &pkcs8.unwrap()),
            write("encrypted-traditional", &traditional.unwrap()),
        ],
    }
});

pub fn write(name: &str, content: &[u8]) -> PathBuf {
    let directory = temp_dir().join(DIRECTORY);
    fs::create_dir_all(&directory).unwrap();
    let path = directory.join(name);
    fs::write(&path, content).unwrap();
    set_mode(&path, 0o600);
    path
}

pub fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn issue(name: &str, issuer: Option<(&PKey<Private>, &X509)>) -> (PKey<Private>, X509) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509Name::builder().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
    let subject = subject.build();
    let mut serial = BigNum::new().unwrap();
    serial.rand(127, MsbOption::MAYBE_ZERO, false).unwrap();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&subject).unwrap();
    let issuer_name = issuer.map_or(&*subject, |(_, issuer)| issuer.subject_name());
    builder.set_issuer_name(issuer_name).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder.set_pubkey(&key).unwrap();
    if name.contains('.') {
        let mut names = SubjectAlternativeName::new();
        let context = builder.x509v3_context(None, None);
        let extension = names.dns(name).build(&context).unwrap();
        builder.append_extension(extension).unwrap();
    } else {
        let authority = BasicConstraints::new().critical().ca().build().unwrap();
        builder.append_extension(authority).unwrap();
    }
    builder
        .sign(issuer.map_or(&key, |(key, _)| key), MessageDigest::sha256())
        .unwrap();
    (key, builder.build())
}
