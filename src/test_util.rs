//! Shared helpers for tests: a tiny PKI and an OCSP response builder

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use chrono::{DateTime, FixedOffset, SubsecRound, TimeDelta, Utc};
use rasn::types::{Integer, OctetString, Oid};
use rasn_ocsp::{
    CertId, CertStatus, OcspResponse, OcspResponseStatus, ResponderId, ResponseBytes, ResponseData,
    SingleResponse,
};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CustomExtension, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber, SigningKey,
};
use rustls::{
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use sha1::{Digest, Sha1};
use x509_parser::prelude::*;

use crate::client::resolve_provider;

pub const CHAIN: &[u8] = include_bytes!("../test/chain.pem");
pub const KEY: &[u8] = include_bytes!("../test/key.pem");
/// LetsEncrypt R3 intermediate, signer of `test/ocsp_response.bin`
pub const R3: &[u8] = include_bytes!("../test/r3.pem");

static SERIAL: AtomicU64 = AtomicU64::new(1);

/// ECDSA P-256 key, responses are signed with ecdsa-with-SHA256
fn new_key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

pub fn provider() -> Arc<CryptoProvider> {
    resolve_provider().expect("no crypto provider")
}

pub fn sig_algs() -> WebPkiSupportedAlgorithms {
    provider().signature_verification_algorithms
}

pub fn pem_certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

pub fn test_chain() -> Vec<CertificateDer<'static>> {
    pem_certs(CHAIN)
}

pub fn certified_key(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> CertifiedKey {
    let key = provider().key_provider.load_private_key(key).unwrap();
    CertifiedKey::new(chain, key)
}

/// LetsEncrypt staging chain & key, valid 2024-05-27 .. 2024-08-25
pub fn test_ckey() -> CertifiedKey {
    certified_key(test_chain(), PrivateKeyDer::from_pem_slice(KEY).unwrap())
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }

    let b = n.to_be_bytes();
    let b = &b[b.iter().position(|&x| x != 0).unwrap()..];
    [vec![0x80 | b.len() as u8], b.to_vec()].concat()
}

/// Encodes a DER element
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    [vec![tag], der_len(content.len()), content.to_vec()].concat()
}

/// Authority Information Access extension contents with a single OCSP URL
fn aia(url: &str) -> Vec<u8> {
    // id-ad-ocsp 1.3.6.1.5.5.7.48.1
    let oid = tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
    // [6] IMPLICIT IA5String
    let location = tlv(0x86, url.as_bytes());
    tlv(0x30, &tlv(0x30, &[oid, location].concat()))
}

fn next_serial() -> SerialNumber {
    SerialNumber::from(
        SERIAL
            .fetch_add(1, Ordering::Relaxed)
            .to_be_bytes()
            .to_vec(),
    )
}

pub struct Responder {
    pub der: Vec<u8>,
    pub key: KeyPair,
}

pub struct ResponderOpts {
    pub eku: bool,
    pub expired: bool,
}

impl Default for ResponderOpts {
    fn default() -> Self {
        Self {
            eku: true,
            expired: false,
        }
    }
}

pub enum Signer<'a> {
    Issuer,
    Delegated(&'a Responder),
}

/// Which certificate the ResponderID refers to, and how
pub enum Rid<'a> {
    NameOf(&'a [u8]),
    KeyOf(&'a [u8]),
}

/// Test certificate authority
pub struct Pki {
    params: CertificateParams,
    key: KeyPair,
    pub ca_der: Vec<u8>,
}

impl Pki {
    pub fn new() -> Self {
        let key = new_key();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(
            DnType::CommonName,
            format!("Test CA {}", SERIAL.fetch_add(1, Ordering::Relaxed)),
        );
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2040, 1, 1);
        params.serial_number = Some(next_serial());

        let ca_der = params.self_signed(&key).unwrap().der().to_vec();
        Self {
            params,
            key,
            ca_der,
        }
    }

    fn issue(&self, params: CertificateParams, key: &KeyPair) -> Vec<u8> {
        let issuer = Issuer::from_params(&self.params, &self.key);
        params.signed_by(key, &issuer).unwrap().der().to_vec()
    }

    /// Issues an end-entity certificate valid 2020..2040 with an optional OCSP URL
    pub fn leaf(&self, ocsp_url: Option<&str>) -> (Vec<u8>, KeyPair) {
        let key = new_key();
        let mut params = CertificateParams::new(vec!["leaf.example.com".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "leaf.example.com");
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2040, 1, 1);
        params.serial_number = Some(next_serial());

        if let Some(v) = ocsp_url {
            params.custom_extensions = vec![CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                aia(v),
            )];
        }

        (self.issue(params, &key), key)
    }

    /// Issues a leaf and wraps it with the CA into a CertifiedKey
    pub fn leaf_ckey(&self, ocsp_url: Option<&str>) -> CertifiedKey {
        let (leaf, key) = self.leaf(ocsp_url);
        certified_key(
            vec![leaf.into(), self.ca_der.clone().into()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    /// Issues a delegated OCSP responder certificate
    pub fn responder(&self, opts: ResponderOpts) -> Responder {
        let key = new_key();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Test OCSP Responder");
        params.serial_number = Some(next_serial());
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = if opts.expired {
            date_time_ymd(2021, 1, 1)
        } else {
            date_time_ymd(2040, 1, 1)
        };

        if opts.eku {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
        }

        Responder {
            der: self.issue(params, &key),
            key,
        }
    }

    /// Builds a "good" OCSP response valid around current time.
    /// The ResponderID refers to the signer by name or by key.
    pub fn response(
        &self,
        cert_id: &CertId,
        signer: Signer,
        by_name: bool,
        certs: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let signer_der = match &signer {
            Signer::Issuer => self.ca_der.clone(),
            Signer::Delegated(r) => r.der.clone(),
        };

        let rid = if by_name {
            Rid::NameOf(&signer_der)
        } else {
            Rid::KeyOf(&signer_der)
        };

        let now: DateTime<FixedOffset> = Utc::now().trunc_subsecs(0).into();
        self.response_with(
            cert_id,
            signer,
            rid,
            certs,
            now - TimeDelta::hours(1),
            now + TimeDelta::days(1),
        )
    }

    pub fn response_with(
        &self,
        cert_id: &CertId,
        signer: Signer,
        rid: Rid,
        certs: Vec<Vec<u8>>,
        this_update: DateTime<FixedOffset>,
        next_update: DateTime<FixedOffset>,
    ) -> Vec<u8> {
        let responder_id = match rid {
            Rid::NameOf(der) => {
                let cert = X509Certificate::from_der(der).unwrap().1;
                ResponderId::ByName(rasn::der::decode(cert.subject().as_raw()).unwrap())
            }
            Rid::KeyOf(der) => {
                let cert = X509Certificate::from_der(der).unwrap().1;
                ResponderId::ByKey(OctetString::from_slice(
                    Sha1::digest(&cert.public_key().subject_public_key.data).as_slice(),
                ))
            }
        };

        let tbs = ResponseData {
            version: Integer::ZERO,
            responder_id,
            produced_at: this_update,
            responses: vec![SingleResponse {
                cert_id: cert_id.clone(),
                cert_status: CertStatus::Good,
                this_update,
                next_update: Some(next_update),
                single_extensions: None,
            }],
            response_extensions: None,
        };

        let tbs = rasn::der::encode(&tbs).unwrap();
        let signature = match signer {
            Signer::Issuer => self.key.sign(&tbs).unwrap(),
            Signer::Delegated(r) => r.key.sign(&tbs).unwrap(),
        };

        // ecdsa-with-SHA256 1.2.840.10045.4.3.2
        let algorithm = tlv(
            0x30,
            &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        );
        let signature = tlv(0x03, &[&[0u8][..], &signature].concat());

        let mut body = [tbs, algorithm, signature].concat();
        if !certs.is_empty() {
            body.extend(tlv(0xa0, &tlv(0x30, &certs.concat())));
        }

        let resp = OcspResponse {
            status: OcspResponseStatus::Successful,
            bytes: Some(ResponseBytes {
                r#type: Oid::new_unchecked(&[1, 3, 6, 1, 5, 5, 7, 48, 1, 1]).to_owned(),
                response: OctetString::from(tlv(0x30, &body)),
            }),
        };

        rasn::der::encode(&resp).unwrap()
    }
}
