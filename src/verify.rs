//! OCSP response authentication (RFC 6960 sections 3.2 and 4.2.2.2).
//!
//! The signature is checked against the exact bytes received from the responder:
//! nothing is re-encoded before verification.

use anyhow::{anyhow, bail, ensure, Context, Error};
use chrono::{DateTime, FixedOffset};
use rasn_ocsp::{CertId, ResponderId, ResponseData, SingleResponse};
use rustls::crypto::WebPkiSupportedAlgorithms;
use sha1::{Digest, Sha1};
use x509_parser::{
    asn1_rs::{Any, Class, FromDer, Tag},
    prelude::X509Certificate,
};

use crate::Validity;

/// One DER element split off the front of a buffer
struct Tlv<'a> {
    /// The complete encoding: tag, length and contents
    raw: &'a [u8],
    /// The parsed element, `any.data` holds the contents only
    any: Any<'a>,
}

/// Splits one DER element off the front of `input`, returns it with the remaining bytes
fn next_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (rest, any) = Any::from_der(input).map_err(|e| anyhow!("malformed DER: {e}"))?;
    let raw = &input[..input.len() - rest.len()];
    Ok((Tlv { raw, any }, rest))
}

/// Parses exactly one DER element that must span the whole input
fn single_tlv(input: &[u8]) -> Result<Tlv<'_>, Error> {
    let (tlv, rest) = next_tlv(input)?;
    ensure!(rest.is_empty(), "trailing data after DER element");
    Ok(tlv)
}

fn expect_sequence(tlv: &Tlv) -> Result<(), Error> {
    let h = &tlv.any.header;
    ensure!(
        h.class() == Class::Universal && h.tag() == Tag::Sequence && h.is_constructed(),
        "expected a SEQUENCE"
    );
    Ok(())
}

/// Returns the bits of a DER BIT STRING that has no unused bits
fn bit_string_bytes<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8], Error> {
    let h = &tlv.any.header;
    ensure!(
        h.class() == Class::Universal && h.tag() == Tag::BitString && !h.is_constructed(),
        "expected a BIT STRING"
    );

    match tlv.any.data.split_first() {
        Some((0, bits)) => Ok(bits),
        _ => bail!("BIT STRING with unused bits"),
    }
}

/// Parts of a signed structure (`Certificate`, `BasicOCSPResponse`):
/// `SEQUENCE { tbs, signatureAlgorithm, signature, ... }`
struct Signed<'a> {
    /// Complete encoding of the signed data
    tbs: &'a [u8],
    /// Contents of the signature `AlgorithmIdentifier`
    algorithm: &'a [u8],
    signature: &'a [u8],
    /// Whatever follows the signature in the outer SEQUENCE
    rest: &'a [u8],
}

impl<'a> Signed<'a> {
    fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let outer = single_tlv(der)?;
        expect_sequence(&outer)?;

        let (tbs, rest) = next_tlv(outer.any.data)?;
        expect_sequence(&tbs)?;

        let (algorithm, rest) = next_tlv(rest)?;
        expect_sequence(&algorithm)?;

        let (signature, rest) = next_tlv(rest)?;
        let signature = bit_string_bytes(&signature)?;

        Ok(Self {
            tbs: tbs.raw,
            algorithm: algorithm.any.data,
            signature,
            rest,
        })
    }
}

/// Returns the contents of the `AlgorithmIdentifier` and the key bits of a `SubjectPublicKeyInfo`
fn spki_parts(spki: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let outer = single_tlv(spki)?;
    expect_sequence(&outer)?;

    let (algorithm, rest) = next_tlv(outer.any.data)?;
    expect_sequence(&algorithm)?;

    let key = single_tlv(rest)?;
    Ok((algorithm.any.data, bit_string_bytes(&key)?))
}

/// Verifies `signature` over `message` using the public key from the DER-encoded `spki`.
/// Only algorithms supported by the rustls `CryptoProvider` are accepted.
pub fn verify_signature(
    algs: &WebPkiSupportedAlgorithms,
    spki: &[u8],
    signature_algorithm: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let (key_algorithm, key) = spki_parts(spki).context("unable to parse public key")?;

    let mut supported = false;
    for alg in algs.all.iter().filter(|x| {
        x.signature_alg_id().as_ref() == signature_algorithm
            && x.public_key_alg_id().as_ref() == key_algorithm
    }) {
        supported = true;
        if alg.verify_signature(key, message, signature).is_ok() {
            return Ok(());
        }
    }

    if supported {
        bail!("invalid signature")
    } else {
        bail!("unsupported signature or public key algorithm")
    }
}

/// Verifies that `issuer` signed `cert`
pub fn verify_issued_by(
    algs: &WebPkiSupportedAlgorithms,
    cert: &X509Certificate,
    issuer: &X509Certificate,
) -> Result<(), Error> {
    ensure!(
        cert.issuer().as_raw() == issuer.subject().as_raw(),
        "certificate issuer [{}] does not match the issuer certificate subject [{}]",
        cert.issuer(),
        issuer.subject()
    );

    let signed = Signed::parse(cert.as_raw()).context("unable to parse certificate")?;
    verify_signature(
        algs,
        issuer.public_key().raw,
        signed.algorithm,
        signed.tbs,
        signed.signature,
    )
    .context("certificate signature check failed")
}

/// Compares the identifying fields of two `CertId`s.
/// Hash algorithm parameters are ignored since they can be either absent or NULL.
fn cert_id_matches(a: &CertId, b: &CertId) -> bool {
    a.hash_algorithm.algorithm == b.hash_algorithm.algorithm
        && a.issuer_name_hash == b.issuer_name_hash
        && a.issuer_key_hash == b.issuer_key_hash
        && a.serial_number == b.serial_number
}

/// Checks if the `ResponderID` identifies the given certificate
fn responder_matches(id: &ResponderId, cert: &X509Certificate) -> bool {
    match id {
        ResponderId::ByName(name) => rasn::der::encode(name)
            .map(|x| x == cert.subject().as_raw())
            .unwrap_or(false),

        ResponderId::ByKey(hash) => {
            Sha1::digest(&cert.public_key().subject_public_key.data).as_slice() == hash.as_ref()
        }
    }
}

/// Checks that `responder` is authorized by `issuer` to sign OCSP responses (RFC 6960 4.2.2.2)
fn check_delegated_responder(
    algs: &WebPkiSupportedAlgorithms,
    responder: &X509Certificate,
    issuer: &X509Certificate,
    now: DateTime<FixedOffset>,
) -> Result<(), Error> {
    verify_issued_by(algs, responder, issuer)?;

    let eku = responder
        .extended_key_usage()
        .map_err(|e| anyhow!("unable to parse Extended Key Usage: {e}"))?
        .ok_or_else(|| anyhow!("no Extended Key Usage extension"))?;
    ensure!(eku.value.ocsp_signing, "OCSPSigning key usage missing");

    let validity = Validity::try_from(responder.validity())?;
    ensure!(
        validity.valid(now),
        "responder certificate is not valid at current time ({validity})"
    );

    Ok(())
}

/// Authenticates a DER-encoded `BasicOCSPResponse` and returns the `SingleResponse` matching `expected`.
///
/// The response must be signed either by `issuer` itself, or by a responder certificate
/// that is included in the response, issued directly by `issuer`, carries the
/// `id-kp-OCSPSigning` extended key usage and is valid at `now`.
/// The signer must also be the one named by the response's `ResponderID`.
pub fn verify_basic_response(
    basic: &[u8],
    expected: &CertId,
    issuer: &X509Certificate,
    algs: &WebPkiSupportedAlgorithms,
    now: DateTime<FixedOffset>,
) -> Result<SingleResponse, Error> {
    let signed = Signed::parse(basic).context("unable to parse BasicOCSPResponse")?;

    // Optional certificates: [0] EXPLICIT SEQUENCE OF Certificate
    let mut certs = vec![];
    if !signed.rest.is_empty() {
        let tagged = single_tlv(signed.rest).context("unable to parse BasicOCSPResponse certs")?;
        let h = &tagged.any.header;
        ensure!(
            h.class() == Class::ContextSpecific && h.tag() == Tag(0) && h.is_constructed(),
            "unexpected element in BasicOCSPResponse"
        );

        let seq = single_tlv(tagged.any.data)?;
        expect_sequence(&seq)?;

        let mut data = seq.any.data;
        while !data.is_empty() {
            let (cert, rest) = next_tlv(data)?;
            certs.push(cert.raw);
            data = rest;
        }
    }

    let tbs: ResponseData =
        rasn::der::decode(signed.tbs).map_err(|e| anyhow!("unable to decode ResponseData: {e}"))?;

    let single = tbs
        .responses
        .iter()
        .find(|x| cert_id_matches(&x.cert_id, expected))
        .ok_or_else(|| anyhow!("OCSP response does not contain the requested certificate"))?
        .clone();

    // Response signed by the issuer itself
    if responder_matches(&tbs.responder_id, issuer) {
        verify_signature(
            algs,
            issuer.public_key().raw,
            signed.algorithm,
            signed.tbs,
            signed.signature,
        )
        .context("OCSP response signature check failed")?;

        return Ok(single);
    }

    // Response signed by a delegated responder
    for raw in certs {
        let (rest, cert) = X509Certificate::from_der(raw)
            .map_err(|e| anyhow!("unable to parse responder certificate: {e}"))?;
        ensure!(rest.is_empty(), "trailing data after responder certificate");

        if !responder_matches(&tbs.responder_id, &cert) {
            continue;
        }

        check_delegated_responder(algs, &cert, issuer, now).with_context(|| {
            format!(
                "responder certificate [{}] is not authorized",
                cert.subject()
            )
        })?;

        verify_signature(
            algs,
            cert.public_key().raw,
            signed.algorithm,
            signed.tbs,
            signed.signature,
        )
        .context("OCSP response signature check failed")?;

        return Ok(single);
    }

    bail!("OCSP response signer named in ResponderID was not found")
}
