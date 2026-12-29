//! A certificate chain made for the test run.
use std::path::PathBuf;
use std::sync::OnceLock;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};

pub struct Files {
    pub leaf: Vec<u8>,
    pub intermediate: Vec<u8>,
    pub key_pem: Vec<u8>,
    /// PEM of the leaf and its intermediate.
    pub chain: PathBuf,
    pub key: PathBuf,
}

pub fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn certificate(name: &str, key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>) -> X509 {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(u32::try_from(name.len()).unwrap()).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(issuer.map_or(&subject, |(c, _)| c.subject_name()))
        .unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    cert.set_pubkey(key).unwrap();
    if name == "api.test" {
        let context = cert.x509v3_context(None, None);
        let names = SubjectAlternativeName::new()
            .dns(name)
            .build(&context)
            .unwrap();
        cert.append_extension(names).unwrap();
    } else {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
    }
    cert.sign(issuer.map_or(key, |(_, k)| k), MessageDigest::sha256())
        .unwrap();
    cert.build()
}

pub fn shared() -> &'static Files {
    static FILES: OnceLock<Files> = OnceLock::new();
    FILES.get_or_init(|| {
        let (root_key, middle_key, key) = (new_key(), new_key(), new_key());
        let root = certificate("root", &root_key, None);
        let middle = certificate("intermediate", &middle_key, Some((&root, &root_key)));
        let leaf = certificate("api.test", &key, Some((&middle, &middle_key)));
        let dir = super::gateway::directory();
        let files = Files {
            leaf: leaf.to_pem().unwrap(),
            intermediate: middle.to_pem().unwrap(),
            key_pem: key.private_key_to_pem_pkcs8().unwrap(),
            chain: dir.join("chain.pem"),
            key: dir.join("key.pem"),
        };
        std::fs::write(
            &files.chain,
            [files.leaf.clone(), files.intermediate.clone()].concat(),
        )
        .unwrap();
        std::fs::write(&files.key, &files.key_pem).unwrap();
        files
    })
}
