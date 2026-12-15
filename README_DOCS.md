# ocsp-stapler

The `ocsp-stapler` crate provides the following main structs:

## [`Client`]
[`Client`] is an OCSP client that can be used to query the OCSP responders of the Certificate Authorities. It tries to mostly conform to the [lightweight OCSP profile](https://datatracker.ietf.org/doc/html/rfc5019) that LetsEncrypt used.

- Currently only SHA-1 digest for OCSP request is supported
- Requests are sent using GET (Base64 + URL-encoded and appended to the responder URL) if the resulting URL is <= 255 bytes, otherwise using POST
- Only `http` and `https` responder URLs are accepted, redirects are not followed and responses larger than [`client::MAX_RESPONSE_SIZE`] are rejected

[`Client::query`](client::Client::query) verifies the OCSP response before returning it:
- It must contain a response for the requested certificate (serial number, issuer name & key hashes)
- It must be signed either by the issuer of the certificate, or by a delegated responder whose certificate is included in the response, is issued directly by the issuer, has the `id-kp-OCSPSigning` extended key usage and is currently valid. The signer must be the one named in the response's `ResponderID`
- It must be valid at current time and have the `nextUpdate` field
- The issuer certificate must have signed the certificate being checked

Signatures are verified using the Rustls [`CryptoProvider`](rustls::crypto::CryptoProvider): the process-wide default one if it's installed, otherwise the one enabled by the crate features (`aws-lc-rs`, which is the default, or `ring`). Responses signed with algorithms that the provider doesn't support (e.g. SHA-1 based ones) are rejected.

[`Client::query_raw`](client::Client::query_raw) returns the response without any verification.

## [`Stapler`]
[`Stapler`] uses [`Client`] internally and provides a Rustls-compatible API to attach (staple) OCSP responses to the certificates.

It wraps anything that implements [`ResolvesServerCert`](rustls::server::ResolvesServerCert) and also implements the same trait itself.

The workflow is the following:
- [`Stapler`] receives a [`ClientHello`](rustls::server::ClientHello) from Rustls and forwards it to the wrapped resolver to retrieve the certificate chain
- It calculates the SHA-256 fingerprint over the whole certificate chain and uses that to check if it has the same chain in the local storage:
    - If not, then it sends the chain to the background worker for eventual processing & stapling. Meanwhile it returns to Rustls the original unstapled certificate
    - If found, it responds with a stapled version of the certificate (or the original one if it can't be stapled)

Since the certificates are only stapled eventually then the `Must-Staple` marked certificates will not work out of the box - first request for them will always be failed by the client. In this case you can use [`Stapler::preload`](stapler::Stapler::preload) to pre-staple the certificate and [`Stapler::status`](stapler::Stapler::status) to check if the stapling was done.

Background worker duties:
- Receives the certificates from [`Stapler`], processes them and inserts into the local storage. Certificates without an OCSP responder URL are remembered and passed through unstapled, the ones that can't be processed (e.g. expired) are remembered for an hour so that they're not processed on each request
- Wakes up every minute (or when a new certificate is added) to do the following:
    - Obtain OCSP responses for the newly added certificates if any
    - Renew the OCSP responses that are already past 50% of their validity interval
    - Failed requests are retried with an exponential backoff (1 minute doubling up to 30 minutes). Up to 16 requests are sent concurrently
    - A new response is accepted only if it's not older than the current one
    - Check for expired certificates & purge them
    - Check for expired OCSP responses and clear them. This is needed to make sure we don't serve expired OCSP responses for whatever reason (e.g. OCSP responder might return us stale results etc)
    - Post an updated version of storage that is shared with [`Stapler`]

Background worker is spawned by [`Stapler::new`](stapler::Stapler::new) using `tokio::spawn` so it must be executed in Tokio context.
It runs until stopped with [`Stapler::stop`](stapler::Stapler::stop) or until the [`Stapler`] is dropped.

Other notes:
- Stapler does not check the certificate chain (i.e. does not traverse the chain up to the root), it only checks that current time fits in its validity period. If it's not valid - we don't try staple it and pass through as-is.

- Certificates without the issuers (i.e. when [`CertifiedKey`](rustls::sign::CertifiedKey) contains only single end-entity certificate) are passed through as-is since we can't query the OCSP without access to the issuer's public key.

### Metrics

Stapler supports a few Prometheus metrics - enable the `prometheus` feature (it is enabled by default), create it using one of `new_..._with_registry()` constructors and provide a Prometheus [`Registry`](prometheus::Registry) reference to register the metrics in.

### Example

```rust,ignore
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

// Read the chain & private key and combine them into CertifiedKey
let certs = CertificateDer::pem_file_iter("chain.pem").unwrap().collect::<Result<Vec<_>, _>>().unwrap();
let key = PrivateKeyDer::from_pem_file("private.pem").unwrap();
let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();

let ckey = rustls::sign::CertifiedKey::new(certs, key);

// Inner service that provides certificates to Rustls, can be anything
let mut inner = rustls::server::ResolvesServerCertUsingSni::new();
inner.add("crates.io", ckey).unwrap();

// Create a Stapler wrapping inner resolver
let stapler = Arc::new(ocsp_stapler::Stapler::new(Arc::new(inner)));

// Then you can build & use ServerConfig wherever applicable
let server_config = rustls::server::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(stapler.clone());

// Stop the background worker to clean up resources
stapler.stop().await;
```
