# Warning

Be advised that LetsEncrypt [has ended](https://letsencrypt.org/2024/12/05/ending-ocsp/) support for OCSP in 2025: its certificates no longer contain an OCSP responder URL.
The Stapler passes such certificates through unstapled. Certificates from CAs that still run OCSP responders are stapled as before.

# ocsp-stapler

[![crates.io](https://img.shields.io/crates/v/ocsp-stapler.svg)](https://crates.io/crates/ocsp-stapler)
[![Documentation](https://docs.rs/ocsp-stapler/badge.svg)](https://docs.rs/ocsp-stapler)
[![MPL-2 Licensed](https://img.shields.io/crates/l/ocsp-stapler.svg)](./LICENSE)

OCSP stapler for Rustls.

- OCSP `Client` that can be used separately. It verifies the responses: signature by the issuer or its authorized delegated responder, certificate identity and validity period
- `Stapler` wraps `Arc<dyn ResolvesServerCert>` trait object and automatically staples all certificates provided by it

Please see the [docs](https://docs.rs/ocsp-stapler) for more details.

## Crypto providers

The crate uses a [Rustls `CryptoProvider`](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html) to verify OCSP response signatures and for HTTPS. A process-wide default provider is used if one is installed; otherwise the one enabled by the crate features:
- `aws-lc-rs` (default)
- `ring`

## Example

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
