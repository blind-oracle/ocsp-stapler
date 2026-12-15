use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Error};
use base64::prelude::*;
use chrono::{DateTime, FixedOffset, Utc};
use rasn::{
    types::{Integer, IntegerType, OctetString, Oid},
    Codec,
};
use rasn_ocsp::{
    CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request, TbsRequest,
};
use rasn_pkix::AlgorithmIdentifier;
use reqwest::{header::CONTENT_TYPE, redirect, StatusCode};
use rustls::{
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    ClientConfig, RootCertStore,
};
use sha1::{Digest, Sha1};
use url::Url;
use x509_parser::{oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP, prelude::*};

use crate::{verify, Validity};

/// Maximum size of an OCSP response body that the client accepts
pub const MAX_RESPONSE_SIZE: usize = 64 * 1024;

/// Requests are sent using GET only if the resulting URL fits in this many bytes (RFC 5019 section 5)
const MAX_GET_URL_LEN: usize = 255;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const TIMEOUT: Duration = Duration::from_secs(6);

/// id-pkix-ocsp-basic
const OID_PKIX_OCSP_BASIC: &Oid = Oid::new_unchecked(&[1, 3, 6, 1, 5, 5, 7, 48, 1, 1]);

/// OCSP response
pub struct Response {
    /// Raw OCSP response body exactly as received from the responder.
    /// Useful e.g. for stapling
    pub raw: Vec<u8>,
    /// OCSP response validity interval
    pub ocsp_validity: Validity,
    /// Certificate revocation status
    pub cert_status: CertStatus,
}

/// Returns the rustls `CryptoProvider` to use: the process default if one is installed,
/// otherwise the one selected by the crate features (`aws-lc-rs` is preferred over `ring`).
pub(crate) fn resolve_provider() -> Option<Arc<CryptoProvider>> {
    if let Some(v) = CryptoProvider::get_default() {
        return Some(v.clone());
    }

    #[cfg(feature = "aws-lc-rs")]
    let provider = Some(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[allow(deprecated)]
    let provider = Some(Arc::new(rustls::crypto::ring::default_provider()));

    #[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
    let provider = None;

    provider
}

fn no_provider_error() -> Error {
    anyhow!(
        "no rustls CryptoProvider available: enable the `aws-lc-rs` or `ring` feature, \
        or install a process-wide default provider"
    )
}

/// Extracts the OCSP responder URL from the given certificate.
/// Returns `Ok(None)` if the certificate doesn't have one, and an error if it's unusable.
pub(crate) fn ocsp_url(cert: &X509Certificate) -> Result<Option<Url>, Error> {
    let Some(aia) = cert.extensions().iter().find_map(|x| {
        if let ParsedExtension::AuthorityInfoAccess(v) = x.parsed_extension() {
            Some(v)
        } else {
            None
        }
    }) else {
        return Ok(None);
    };

    let Some(url) = aia
        .accessdescs
        .iter()
        .filter(|x| x.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP)
        .find_map(|x| {
            if let GeneralName::URI(v) = x.access_location {
                Some(v)
            } else {
                None
            }
        })
    else {
        return Ok(None);
    };

    let url = Url::parse(url).context("unable to parse OCSP URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "unsupported OCSP URL scheme: {}",
        url.scheme()
    );

    Ok(Some(url))
}

/// OCSP request for a specific certificate
struct Prepared<'a> {
    request: OcspRequest,
    cert_id: CertId,
    url: Url,
    issuer: X509Certificate<'a>,
}

/// Prepares the OCSP request for given cert/issuer pair
fn prepare_ocsp_request<'a>(
    cert: &[u8],
    issuer: &'a [u8],
    algs: &WebPkiSupportedAlgorithms,
) -> Result<Prepared<'a>, Error> {
    // Parse the DER-encoded cert & issuer
    let cert = X509Certificate::from_der(cert)
        .context("unable to parse cert")?
        .1;
    let issuer = X509Certificate::from_der(issuer)
        .context("unable to parse issuer")?
        .1;

    // Make sure that the issuer is the real one: it is the trust anchor for the OCSP response
    verify::verify_issued_by(algs, &cert, &issuer)
        .context("certificate was not issued by the provided issuer")?;

    // Extract OCSP responder URL
    let url = ocsp_url(&cert)?.ok_or_else(|| anyhow!("certificate has no OCSP URL"))?;

    // LetsEncrypt supports only lightweight OCSP profile with SHA1 exclusively.
    // Since its purpose here is non-cryptographic - it's not a security issue.
    //
    // See:
    // - https://github.com/letsencrypt/boulder/issues/5523#issuecomment-877301162
    // - https://datatracker.ietf.org/doc/html/rfc5019
    let hash_algorithm = AlgorithmIdentifier {
        algorithm: Oid::ISO_IDENTIFIED_ORGANISATION_OIW_SECSIG_ALGORITHM_SHA1.to_owned(),
        parameters: None,
    };

    // Calculate the hashes required for OCSP request
    let issuer_name_hash = OctetString::from_slice(Sha1::digest(cert.issuer().as_raw()).as_slice());
    let issuer_key_hash = OctetString::from_slice(
        Sha1::digest(&issuer.public_key().subject_public_key.data).as_slice(),
    );

    let serial_number = Integer::try_from_signed_bytes(cert.raw_serial(), Codec::Der)
        .map_err(|e| anyhow!("unable to parse certificate serial number: {e}"))?;

    // Prepare the request
    let cert_id = CertId {
        hash_algorithm,
        serial_number,
        issuer_name_hash,
        issuer_key_hash,
    };

    let request = Request {
        req_cert: cert_id.clone(),
        single_request_extensions: None,
    };

    let tbs_request = TbsRequest {
        version: Integer::ZERO,
        requestor_name: None,
        request_list: vec![request],
        request_extensions: None,
    };

    Ok(Prepared {
        request: OcspRequest {
            tbs_request,
            optional_signature: None,
        },
        cert_id,
        url,
        issuer,
    })
}

/// Builds the GET request URL as defined in RFC 6960 Appendix A.1:
/// `{url}/{url-encoding of base-64 encoding of the DER encoding of the OCSPRequest}`
fn build_get_url(base: &Url, request: &[u8]) -> Url {
    let encoded = BASE64_STANDARD
        .encode(request)
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");

    let mut url = base.clone();
    url.set_path(&format!("{}/{encoded}", base.path().trim_end_matches('/')));
    url
}

/// Decodes & authenticates the raw OCSP response body
fn process_response(
    body: Vec<u8>,
    cert_id: &CertId,
    issuer: &X509Certificate,
    algs: &WebPkiSupportedAlgorithms,
    now: DateTime<FixedOffset>,
) -> Result<Response, Error> {
    let ocsp_response: OcspResponse =
        rasn::der::decode(&body).map_err(|e| anyhow!("unable to decode OcspResponse: {e}"))?;

    if ocsp_response.status != OcspResponseStatus::Successful {
        bail!("Incorrect OCSP response status: {:?}", ocsp_response.status);
    }

    let bytes = ocsp_response
        .bytes
        .ok_or_else(|| anyhow!("empty OCSP response"))?;

    ensure!(
        bytes.r#type == OID_PKIX_OCSP_BASIC,
        "unsupported OCSP response type: {}",
        bytes.r#type
    );

    let resp = verify::verify_basic_response(&bytes.response, cert_id, issuer, algs, now)
        .context("unable to verify OCSP response")?;

    let ocsp_validity = Validity {
        not_before: resp.this_update,
        not_after: resp
            .next_update
            .ok_or_else(|| anyhow!("No next-update field in the response"))?,
    };

    ensure!(
        ocsp_validity.not_before <= ocsp_validity.not_after,
        "OCSP response validity interval is inverted ({ocsp_validity})"
    );

    ensure!(
        ocsp_validity.valid(now),
        "OCSP response is not valid at current time ({ocsp_validity})"
    );

    Ok(Response {
        raw: body,
        cert_status: resp.cert_status,
        ocsp_validity,
    })
}

/// OCSP client
#[derive(Clone)]
pub struct Client {
    http_client: reqwest::Client,
    sig_algs: WebPkiSupportedAlgorithms,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// Creates a new OCSP client with a default Reqwest client.
    ///
    /// # Panics
    ///
    /// If no rustls `CryptoProvider` is available, which can only happen when neither the `aws-lc-rs`
    /// nor the `ring` feature is enabled and no process-wide default provider is installed.
    /// See [`Client::try_new`] for a non-panicking version.
    pub fn new() -> Self {
        Self::try_new().expect("unable to create OCSP client")
    }

    /// Creates a new OCSP client with a default Reqwest client.
    ///
    /// The Reqwest client does not follow redirects and uses the bundled Mozilla root
    /// certificates for HTTPS responders.
    pub fn try_new() -> Result<Self, Error> {
        let provider = resolve_provider().ok_or_else(no_provider_error)?;

        let tls = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .context("unable to configure TLS")?
            .with_root_certificates(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth();

        let http_client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            .redirect(redirect::Policy::none())
            .tls_backend_preconfigured(tls)
            .build()
            .context("unable to create HTTP client")?;

        Ok(Self {
            http_client,
            sig_algs: provider.signature_verification_algorithms,
        })
    }

    /// Creates a new OCSP client using provided Reqwest client.
    ///
    /// OCSP response signatures are verified using the process-wide default rustls `CryptoProvider`
    /// if one is installed, otherwise the one selected by the crate features.
    pub fn new_with_client(http_client: reqwest::Client) -> Result<Self, Error> {
        let provider = resolve_provider().ok_or_else(no_provider_error)?;

        Ok(Self {
            http_client,
            sig_algs: provider.signature_verification_algorithms,
        })
    }

    /// Sends the request and returns the raw response body
    async fn execute(&self, url: Url, ocsp_request: &OcspRequest) -> Result<Vec<u8>, Error> {
        // DER-encode it
        let ocsp_request = rasn::der::encode(ocsp_request)
            .map_err(|e| anyhow!("unable to serialize OCSP request: {e}"))?;

        // Send using GET if the resulting URL is <= 255 bytes as required by
        // https://datatracker.ietf.org/doc/html/rfc5019, otherwise use POST
        let get_url = build_get_url(&url, &ocsp_request);
        let request = if get_url.as_str().len() <= MAX_GET_URL_LEN {
            self.http_client.get(get_url)
        } else {
            self.http_client
                .post(url)
                .header(CONTENT_TYPE, "application/ocsp-request")
                .body(ocsp_request)
        };

        let mut response = request.send().await.context("HTTP request failed")?;

        if response.status() != StatusCode::OK {
            return Err(anyhow!("Incorrect HTTP code: {}", response.status()));
        }

        if let Some(v) = response.content_length() {
            ensure!(
                v <= MAX_RESPONSE_SIZE as u64,
                "OCSP response is too large ({v} bytes)"
            );
        }

        // Read the body enforcing the size limit
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .context("unable to read OCSP response body")?
        {
            ensure!(
                body.len() + chunk.len() <= MAX_RESPONSE_SIZE,
                "OCSP response is too large (more than {MAX_RESPONSE_SIZE} bytes)"
            );
            body.extend_from_slice(&chunk);
        }

        Ok(body)
    }

    /// Fetches the raw OCSP response for the given certificate chain.
    /// Certificates must be DER-encoded.
    ///
    /// The response is **not verified** in any way: neither its signature nor its contents.
    /// Use [`Client::query`] to get an authenticated response.
    pub async fn query_raw(&self, cert: &[u8], issuer: &[u8]) -> Result<OcspResponse, Error> {
        // Prepare OCSP request & URL
        let prepared = prepare_ocsp_request(cert, issuer, &self.sig_algs)
            .context("unable to prepare OCSP request")?;

        let body = self.execute(prepared.url, &prepared.request).await?;
        rasn::der::decode(&body).map_err(|e| anyhow!("unable to decode OcspResponse: {e:#}"))
    }

    /// Fetches the OCSP response, verifies it and returns its validity & status.
    /// Certificates must be DER-encoded.
    ///
    /// The response must be signed by the issuer or by its authorized delegated responder,
    /// must be about the requested certificate and must be valid at current time.
    pub async fn query(&self, cert: &[u8], issuer: &[u8]) -> Result<Response, Error> {
        let prepared = prepare_ocsp_request(cert, issuer, &self.sig_algs)
            .context("unable to prepare OCSP request")?;

        let body = self
            .execute(prepared.url.clone(), &prepared.request)
            .await
            .context("Unable to perform OCSP query")?;

        process_response(
            body,
            &prepared.cert_id,
            &prepared.issuer,
            &self.sig_algs,
            Utc::now().into(),
        )
    }
}

#[cfg(test)]
pub(crate) mod test {
    use std::str::FromStr;

    use super::*;
    use crate::test_util::*;

    use chrono::TimeDelta;
    use hex_literal::hex;
    use httptest::{matchers::*, responders::*, Expectation, Server};

    /// DER encoding of `test_request()`. The default `version` field is omitted as DER requires
    /// (OpenSSL encodes it the same way)
    const OCSP_REQUEST: &[u8] = &hex!(
        "3051304f304d304b3049300706052b0e03021a041436175faa02c887bdd95ca13549512d1e97fadfa9"
        "04146691287b8d8654baf6203197aec491e9afb70bcb02122bd751263b84e5e6eef9c6fb837fe02432ae"
    );
    const OCSP_RESPONSE: &[u8] = include_bytes!("../test/ocsp_response.bin");

    fn test_request() -> OcspRequest {
        OcspRequest {
            tbs_request: TbsRequest {
                version: Integer::ZERO,
                requestor_name: None,
                request_list: vec![Request {
                    req_cert: CertId {
                        hash_algorithm: AlgorithmIdentifier {
                            algorithm: Oid::ISO_IDENTIFIED_ORGANISATION_OIW_SECSIG_ALGORITHM_SHA1
                                .to_owned(),
                            parameters: None,
                        },
                        issuer_name_hash: OctetString::from_slice(&hex!(
                            "36175FAA02C887BDD95CA13549512D1E97FADFA9"
                        )),
                        issuer_key_hash: OctetString::from_slice(&hex!(
                            "6691287B8D8654BAF6203197AEC491E9AFB70BCB"
                        )),
                        serial_number: num_bigint::BigInt::from_str(
                            "3819096869935823013274658159093914787918510",
                        )
                        .unwrap()
                        .into(),
                    },
                    single_request_extensions: None,
                }],
                request_extensions: None,
            },
            optional_signature: None,
        }
    }

    /// CertId of the certificate the stored LetsEncrypt R3 response is about
    fn r3_cert_id(issuer: &X509Certificate) -> CertId {
        CertId {
            hash_algorithm: AlgorithmIdentifier {
                algorithm: Oid::ISO_IDENTIFIED_ORGANISATION_OIW_SECSIG_ALGORITHM_SHA1.to_owned(),
                parameters: None,
            },
            issuer_name_hash: OctetString::from_slice(
                Sha1::digest(issuer.subject().as_raw()).as_slice(),
            ),
            issuer_key_hash: OctetString::from_slice(
                Sha1::digest(&issuer.public_key().subject_public_key.data).as_slice(),
            ),
            serial_number: Integer::try_from_signed_bytes(
                &hex!("03A2EFCFE72D618DD0C6C1F65AD975E55962"),
                Codec::Der,
            )
            .unwrap(),
        }
    }

    #[test]
    fn test_extract_url() {
        let certs = test_chain();
        let cert = X509Certificate::from_der(&certs[0]).unwrap().1;

        assert_eq!(
            ocsp_url(&cert).unwrap().unwrap().as_str(),
            "http://stg-e5.o.lencr.org/"
        );

        // No AIA extension at all
        let pki = Pki::new();
        let (leaf, _) = pki.leaf(None);
        let leaf = X509Certificate::from_der(&leaf).unwrap().1;
        assert!(ocsp_url(&leaf).unwrap().is_none());

        // Non-HTTP scheme
        let (leaf, _) = pki.leaf(Some("ldap://ocsp.example.com"));
        let leaf = X509Certificate::from_der(&leaf).unwrap().1;
        assert!(ocsp_url(&leaf).is_err());
    }

    #[test]
    fn test_prepare_request() {
        let certs = test_chain();
        let prepared = prepare_ocsp_request(&certs[0], &certs[1], &sig_algs()).unwrap();

        assert_eq!(prepared.url.to_string(), "http://stg-e5.o.lencr.org/");
        assert_eq!(prepared.request, test_request());
        assert_eq!(rasn::der::encode(&prepared.request).unwrap(), OCSP_REQUEST);

        // Wrong issuer
        let pki = Pki::new();
        assert!(prepare_ocsp_request(&certs[0], &pki.ca_der, &sig_algs()).is_err());
        // Reversed chain
        assert!(prepare_ocsp_request(&certs[1], &certs[0], &sig_algs()).is_err());
    }

    #[test]
    fn test_build_get_url() {
        // No path
        let url = build_get_url(
            &Url::parse("http://ocsp.example.com").unwrap(),
            &[0xfb, 0xff],
        );
        assert_eq!(url.as_str(), "http://ocsp.example.com/%2B%2F8%3D");

        // Path without trailing slash must be preserved
        let url = build_get_url(
            &Url::parse("http://ocsp.pki.goog/gts1c3").unwrap(),
            &[0xfb, 0xff],
        );
        assert_eq!(url.as_str(), "http://ocsp.pki.goog/gts1c3/%2B%2F8%3D");

        // Path with trailing slash
        let url = build_get_url(
            &Url::parse("http://ocsp.example.com/a/").unwrap(),
            &[0xfb, 0xff],
        );
        assert_eq!(url.as_str(), "http://ocsp.example.com/a/%2B%2F8%3D");
    }

    #[test]
    fn test_verify_real_response() {
        // Response signed directly by LetsEncrypt R3
        let issuer = pem_certs(R3)[0].clone();
        let issuer = X509Certificate::from_der(&issuer).unwrap().1;
        let cert_id = r3_cert_id(&issuer);
        let now = DateTime::parse_from_rfc3339("2024-05-25T00:00:00Z").unwrap();

        let resp =
            process_response(OCSP_RESPONSE.to_vec(), &cert_id, &issuer, &sig_algs(), now).unwrap();

        assert_eq!(resp.cert_status, CertStatus::Good);
        assert_eq!(resp.raw, OCSP_RESPONSE);
        assert_eq!(
            resp.ocsp_validity.not_before,
            DateTime::parse_from_rfc3339("2024-05-22T19:45:00Z").unwrap()
        );

        // Not valid at this time
        let late = DateTime::parse_from_rfc3339("2024-06-25T00:00:00Z").unwrap();
        assert!(
            process_response(OCSP_RESPONSE.to_vec(), &cert_id, &issuer, &sig_algs(), late).is_err()
        );

        // Different serial
        let mut other = cert_id.clone();
        other.serial_number = Integer::from(1);
        assert!(
            process_response(OCSP_RESPONSE.to_vec(), &other, &issuer, &sig_algs(), now).is_err()
        );

        // Wrong issuer: CertId matches but the signature is not by this key
        let wrong = test_chain()[1].clone();
        let wrong = X509Certificate::from_der(&wrong).unwrap().1;
        assert!(
            process_response(OCSP_RESPONSE.to_vec(), &cert_id, &wrong, &sig_algs(), now).is_err()
        );

        // Tampered signature
        let mut tampered = OCSP_RESPONSE.to_vec();
        let n = tampered.len();
        tampered[n - 10] ^= 0x01;
        assert!(process_response(tampered, &cert_id, &issuer, &sig_algs(), now).is_err());
    }

    #[test]
    fn test_verify_delegated() {
        let pki = Pki::new();
        let (leaf, _) = pki.leaf(Some("http://ocsp.example.com"));
        let prepared = prepare_ocsp_request(&leaf, &pki.ca_der, &sig_algs()).unwrap();
        let now: DateTime<FixedOffset> = Utc::now().into();

        let check = |resp: Vec<u8>| {
            process_response(resp, &prepared.cert_id, &prepared.issuer, &sig_algs(), now)
        };

        // Signed by the issuer, by name & by key
        let resp = pki.response(&prepared.cert_id, Signer::Issuer, true, vec![]);
        assert_eq!(check(resp).unwrap().cert_status, CertStatus::Good);
        let resp = pki.response(&prepared.cert_id, Signer::Issuer, false, vec![]);
        assert!(check(resp).is_ok());

        // Valid delegated responder
        let r = pki.responder(ResponderOpts::default());
        let resp = pki.response(
            &prepared.cert_id,
            Signer::Delegated(&r),
            true,
            vec![r.der.clone()],
        );
        assert!(check(resp).is_ok());
        let resp = pki.response(
            &prepared.cert_id,
            Signer::Delegated(&r),
            false,
            vec![r.der.clone()],
        );
        assert!(check(resp).is_ok());

        // Responder cert not included
        let resp = pki.response(&prepared.cert_id, Signer::Delegated(&r), true, vec![]);
        assert!(check(resp).is_err());

        // No OCSPSigning EKU
        let r = pki.responder(ResponderOpts {
            eku: false,
            ..Default::default()
        });
        let resp = pki.response(
            &prepared.cert_id,
            Signer::Delegated(&r),
            true,
            vec![r.der.clone()],
        );
        assert!(check(resp).is_err());

        // Expired responder cert
        let r = pki.responder(ResponderOpts {
            expired: true,
            ..Default::default()
        });
        let resp = pki.response(
            &prepared.cert_id,
            Signer::Delegated(&r),
            true,
            vec![r.der.clone()],
        );
        assert!(check(resp).is_err());

        // Responder not issued by the issuer
        let other = Pki::new();
        let r = other.responder(ResponderOpts::default());
        let resp = pki.response(
            &prepared.cert_id,
            Signer::Delegated(&r),
            true,
            vec![r.der.clone()],
        );
        assert!(check(resp).is_err());

        // ResponderID names the issuer but the response is signed by the delegate
        let r = pki.responder(ResponderOpts::default());
        let validity = (now - TimeDelta::hours(1), now + TimeDelta::days(1));
        let resp = pki.response_with(
            &prepared.cert_id,
            Signer::Delegated(&r),
            Rid::NameOf(&pki.ca_der),
            vec![r.der.clone()],
            validity.0,
            validity.1,
        );
        assert!(check(resp).is_err());

        // ResponderID names another authorized responder than the one that signed
        let r2 = pki.responder(ResponderOpts::default());
        let resp = pki.response_with(
            &prepared.cert_id,
            Signer::Delegated(&r),
            Rid::KeyOf(&r2.der),
            vec![r.der.clone(), r2.der.clone()],
            validity.0,
            validity.1,
        );
        assert!(check(resp).is_err());

        // Same, but correctly attributed: passes
        let resp = pki.response_with(
            &prepared.cert_id,
            Signer::Delegated(&r),
            Rid::KeyOf(&r.der),
            vec![r2.der, r.der.clone()],
            validity.0,
            validity.1,
        );
        assert!(check(resp).is_ok());

        // Inverted validity interval
        let resp = pki.response_with(
            &prepared.cert_id,
            Signer::Issuer,
            Rid::KeyOf(&pki.ca_der),
            vec![],
            validity.1,
            validity.0,
        );
        assert!(check(resp).is_err());

        // Response for another certificate
        let (other_leaf, _) = pki.leaf(Some("http://ocsp.example.com"));
        let other_prepared = prepare_ocsp_request(&other_leaf, &pki.ca_der, &sig_algs()).unwrap();
        let resp = pki.response(&other_prepared.cert_id, Signer::Issuer, true, vec![]);
        assert!(check(resp).is_err());
    }

    #[tokio::test]
    async fn test_execute() {
        let server = Server::run();

        server.expect(
            Expectation::matching(request::method("GET"))
                .respond_with(status_code(200).body(OCSP_RESPONSE)),
        );

        let client = Client::new();
        let body = client
            .execute(Url::parse(&server.url_str("/")).unwrap(), &test_request())
            .await
            .unwrap();

        assert_eq!(OCSP_RESPONSE, body);
    }

    #[tokio::test]
    async fn test_execute_get_path() {
        let server = Server::run();
        let encoded = BASE64_STANDARD
            .encode(rasn::der::encode(&test_request()).unwrap())
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");

        server.expect(
            Expectation::matching(all_of![
                request::method("GET"),
                request::path(format!("/ocsp/{encoded}")),
            ])
            .respond_with(status_code(200).body(OCSP_RESPONSE)),
        );

        let client = Client::new();
        client
            .execute(
                Url::parse(&server.url_str("/ocsp")).unwrap(),
                &test_request(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_execute_post() {
        let server = Server::run();

        // Make the request large enough so that the GET URL exceeds 255 bytes
        let mut req = test_request();
        let r = req.tbs_request.request_list[0].clone();
        req.tbs_request.request_list = vec![r; 4];
        let der = rasn::der::encode(&req).unwrap();

        server.expect(
            Expectation::matching(all_of![
                request::method("POST"),
                request::headers(contains(("content-type", "application/ocsp-request"))),
                request::body(der),
            ])
            .respond_with(status_code(200).body(OCSP_RESPONSE)),
        );

        let client = Client::new();
        client
            .execute(Url::parse(&server.url_str("/")).unwrap(), &req)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_execute_limits() {
        let server = Server::run();
        let client = Client::new();
        let url = Url::parse(&server.url_str("/")).unwrap();

        // Too large
        server.expect(
            Expectation::matching(request::method("GET"))
                .respond_with(status_code(200).body(vec![0u8; MAX_RESPONSE_SIZE + 1])),
        );
        assert!(client.execute(url.clone(), &test_request()).await.is_err());

        // Redirects must not be followed
        server.expect(
            Expectation::matching(request::method("GET"))
                .respond_with(status_code(302).insert_header("location", server.url_str("/x"))),
        );
        assert!(client.execute(url.clone(), &test_request()).await.is_err());

        // Non-200
        server.expect(Expectation::matching(request::method("GET")).respond_with(status_code(500)));
        assert!(client.execute(url, &test_request()).await.is_err());
    }

    #[tokio::test]
    async fn test_query() {
        let server = Server::run();
        let pki = Pki::new();
        let (leaf, _) = pki.leaf(Some(&server.url_str("/")));
        let prepared = prepare_ocsp_request(&leaf, &pki.ca_der, &sig_algs()).unwrap();
        let resp = pki.response(&prepared.cert_id, Signer::Issuer, true, vec![]);

        server.expect(
            Expectation::matching(request::method("GET"))
                .respond_with(status_code(200).body(resp.clone())),
        );

        let client = Client::new();
        let r = client.query(&leaf, &pki.ca_der).await.unwrap();
        assert_eq!(r.cert_status, CertStatus::Good);
        assert_eq!(r.raw, resp);
    }
}
