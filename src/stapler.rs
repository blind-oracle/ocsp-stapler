use std::{
    collections::BTreeMap,
    fmt::{self, Display},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Error};
use arc_swap::ArcSwapOption;
use chrono::{DateTime, FixedOffset, TimeDelta, Utc};
use futures_util::{stream, StreamExt};
use rasn_ocsp::CertStatus;
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sha2::{Digest, Sha256};
use tokio::{sync::mpsc, time::MissedTickBehavior};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{info, warn};
use x509_parser::prelude::*;

#[cfg(feature = "prometheus")]
use prometheus::{
    register_histogram_vec_with_registry, register_int_counter_vec_with_registry,
    register_int_gauge_vec_with_registry, HistogramVec, IntCounterVec, IntGaugeVec, Registry,
};

#[cfg(feature = "prometheus")]
use itertools::Itertools;

use super::{
    client::{self, Client, Response},
    Validity, LEEWAY,
};

/// How often the background worker wakes up to refresh the OCSP responses
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// How many OCSP requests can be in flight at the same time
const MAX_CONCURRENT_REQUESTS: usize = 16;
/// Retry delay after the first failed OCSP request, doubled with each subsequent failure
const BACKOFF_BASE: TimeDelta = TimeDelta::minutes(1);
/// Maximum retry delay
const BACKOFF_MAX: TimeDelta = TimeDelta::minutes(30);
/// How long to remember the certificates that can't be processed
const INVALID_TTL: TimeDelta = TimeDelta::hours(1);
/// Size of the queue of certificates waiting to be processed
const QUEUE_SIZE: usize = 1024;

type Storage = BTreeMap<Fingerprint, Cert>;

/// Uniquely identifies the certificate chain: SHA-256 over all its certificates
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct Fingerprint([u8; 32]);

impl From<&CertifiedKey> for Fingerprint {
    fn from(v: &CertifiedKey) -> Self {
        let mut h = Sha256::new();
        for cert in &v.cert {
            // Prefix each certificate with its length to make the encoding unambiguous
            h.update((cert.len() as u64).to_be_bytes());
            h.update(cert.as_ref());
        }
        Self(h.finalize().into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The certificate is being stapled
    Active,
    /// The certificate has no usable OCSP responder URL and won't be stapled
    NoOcsp,
    /// The certificate couldn't be processed (unparseable, not valid at current time etc).
    /// It's kept for a while to avoid processing it on each request.
    Invalid,
}

#[derive(Clone)]
struct Cert {
    ckey: Arc<CertifiedKey>,
    subject: String,
    kind: Kind,
    /// Revocation status from the latest OCSP response, None if there was none yet
    status: Option<CertStatus>,
    /// When the entry is removed from the storage
    expires: DateTime<FixedOffset>,
    ocsp_validity: Option<Validity>,
    /// Number of consecutive failed OCSP requests
    failures: u32,
    /// Do not send OCSP requests before this time
    next_attempt: DateTime<FixedOffset>,
}

impl Display for Cert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.subject)
    }
}

impl Cert {
    const fn new(
        ckey: Arc<CertifiedKey>,
        subject: String,
        kind: Kind,
        expires: DateTime<FixedOffset>,
        now: DateTime<FixedOffset>,
    ) -> Self {
        Self {
            ckey,
            subject,
            kind,
            status: None,
            expires,
            ocsp_validity: None,
            failures: 0,
            next_attempt: now,
        }
    }

    /// Checks if an OCSP request should be sent now
    fn needs_refresh(&self, now: DateTime<FixedOffset>) -> bool {
        self.kind == Kind::Active
            && now >= self.next_attempt
            && self
                .ocsp_validity
                .as_ref()
                .is_none_or(|v| v.past_half_validity(now))
    }

    fn record_failure(&mut self, now: DateTime<FixedOffset>) {
        self.failures = self.failures.saturating_add(1);
        self.next_attempt = now + backoff(self.failures);
    }

    /// Staples the OCSP response to the certificate
    fn apply(&mut self, resp: Response) -> Result<(), Error> {
        // Do not let a replayed older response replace a newer one
        if let Some(v) = &self.ocsp_validity {
            if resp.ocsp_validity.not_before < v.not_before {
                bail!(
                    "OCSP response is older than the current one ({} < {})",
                    resp.ocsp_validity.not_before,
                    v.not_before
                );
            }
        }

        let mut ckey = self.ckey.as_ref().clone();
        ckey.ocsp = Some(resp.raw);

        self.ckey = Arc::new(ckey);
        self.status = Some(resp.cert_status);
        self.ocsp_validity = Some(resp.ocsp_validity);
        self.failures = 0;

        Ok(())
    }
}

/// Delay before the next OCSP request after `failures` consecutive failures
fn backoff(failures: u32) -> TimeDelta {
    let exp = failures.saturating_sub(1).min(16);
    (BACKOFF_BASE * 2i32.pow(exp)).min(BACKOFF_MAX)
}

#[cfg(feature = "prometheus")]
#[derive(Clone)]
struct Metrics {
    resolves: IntCounterVec,
    ocsp_requests: IntCounterVec,
    ocsp_requests_duration: HistogramVec,
    certificate_count: IntGaugeVec,
}

#[cfg(feature = "prometheus")]
impl Metrics {
    fn new(registry: &Registry) -> Self {
        Self {
            resolves: register_int_counter_vec_with_registry!(
                "ocsp_resolves_total",
                "Counts the number of certificate resolve requests",
                &["stapled"],
                registry
            )
            .unwrap(),

            ocsp_requests: register_int_counter_vec_with_registry!(
                "ocsp_requests_total",
                "Counts the number of OCSP requests",
                &["status"],
                registry
            )
            .unwrap(),

            ocsp_requests_duration: register_histogram_vec_with_registry!(
                "ocsp_requests_duration",
                "Observes OCSP requests duration",
                &["status"],
                registry
            )
            .unwrap(),

            certificate_count: register_int_gauge_vec_with_registry!(
                "ocsp_certificate_count",
                "Current number of certificates in storage",
                &["status"],
                registry
            )
            .unwrap(),
        }
    }
}

/// Implements OCSP certificate stapling
pub struct Stapler {
    tx: mpsc::Sender<(Fingerprint, Arc<CertifiedKey>)>,
    storage: Arc<ArcSwapOption<Storage>>,
    inner: Arc<dyn ResolvesServerCert>,
    tracker: TaskTracker,
    token: CancellationToken,
    #[cfg(feature = "prometheus")]
    metrics: Option<Metrics>,
}

impl Stapler {
    /// Creates a Stapler with a default OCSP Client and no metrics
    pub fn new(inner: Arc<dyn ResolvesServerCert>) -> Self {
        Self::new_with_client(inner, Client::new())
    }

    /// Creates a Stapler with a default OCSP Client and Registry
    #[cfg(feature = "prometheus")]
    pub fn new_with_registry(inner: Arc<dyn ResolvesServerCert>, registry: &Registry) -> Self {
        Self::new_with_client_and_registry(inner, Client::new(), Some(registry))
    }

    /// Creates a Stapler with a provided OCSP Client and no metrics
    pub fn new_with_client(inner: Arc<dyn ResolvesServerCert>, client: Client) -> Self {
        #[cfg(feature = "prometheus")]
        return Self::new_with_client_and_registry(inner, client, None);

        #[cfg(not(feature = "prometheus"))]
        Self::build(inner, client)
    }

    /// Creates a Stapler with a provided OCSP Client and Registry
    #[cfg(feature = "prometheus")]
    pub fn new_with_client_and_registry(
        inner: Arc<dyn ResolvesServerCert>,
        client: Client,
        registry: Option<&Registry>,
    ) -> Self {
        Self::build(inner, client, registry.map(Metrics::new))
    }

    fn build(
        inner: Arc<dyn ResolvesServerCert>,
        client: Client,
        #[cfg(feature = "prometheus")] metrics: Option<Metrics>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE_SIZE);
        let storage = Arc::new(ArcSwapOption::empty());
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();

        let mut actor = StaplerActor {
            client,
            storage: BTreeMap::new(),
            rx,
            published: storage.clone(),
            #[cfg(feature = "prometheus")]
            metrics: metrics.clone(),
        };

        // Spawn the background task
        let actor_token = token.clone();
        tracker.spawn(async move {
            actor.run(actor_token).await;
        });

        Self {
            tx,
            storage,
            inner,
            tracker,
            token,
            #[cfg(feature = "prometheus")]
            metrics,
        }
    }

    /// Preloads the certificate into the Stapler before the request to resolve() comes.
    /// This allows e.g. to load certificates with `Must-Staple` extension in a way that
    /// when the first request comes they're already stapled.
    /// Has no effect if the same certificate was already preloaded. Silently discards the certificate
    /// if it's not correct (doesn't have the issuer, out of validity window etc)
    pub fn preload(&self, ckey: Arc<CertifiedKey>) {
        if ckey.cert.len() < 2 {
            return;
        }

        let fp = Fingerprint::from(ckey.as_ref());
        let _ = self.tx.try_send((fp, ckey));
    }

    /// Returns the certificate revocation status of the provided CertifiedKey.
    /// It will be None if no successful OCSP request was made.
    pub fn status(&self, ckey: Arc<CertifiedKey>) -> Option<CertStatus> {
        if ckey.cert.len() < 2 {
            return None;
        }

        let fp = Fingerprint::from(ckey.as_ref());
        self.storage.load().as_ref()?.get(&fp)?.status.clone()
    }

    /// Tells the background worker to stop and waits until it does
    pub async fn stop(&self) {
        self.token.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }

    fn staple(&self, ckey: Arc<CertifiedKey>) -> (Arc<CertifiedKey>, bool) {
        // Check that we have at least two certificates in the chain.
        // Otherwise we can't staple it since we need an issuer certificate too.
        // In this case just return it back unstapled.
        if ckey.cert.len() < 2 {
            return (ckey, false);
        }

        // Compute the fingerprint
        let fp = Fingerprint::from(ckey.as_ref());

        // See if the storage is already published
        if let Some(map) = self.storage.load().as_ref() {
            // Check if we already know about this certificate chain
            if let Some(v) = map.get(&fp) {
                // Check if its OCSP validity is set.
                // Otherwise it hasn't been yet stapled, the OCSP response has expired
                // or the certificate can't be stapled at all.
                if v.ocsp_validity.is_some() {
                    return (v.ckey.clone(), true);
                }

                // Return unstapled
                return (ckey, false);
            }
        }

        // In some rare cases of very high load the messages can be lost but since they'll be
        // sent again by subsequent requests - it's not a problem.
        let _ = self.tx.try_send((fp, ckey.clone()));

        // Return the original unstapled cert
        (ckey, false)
    }
}

/// Make sure the background worker stops if the Stapler is dropped without calling stop()
impl Drop for Stapler {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// Debug is required for ResolvesServerCert trait
impl fmt::Debug for Stapler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OcspStapler")
    }
}

impl ResolvesServerCert for Stapler {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        // Try to get the cert from the wrapped resolver
        let ckey = self.inner.resolve(client_hello)?;

        // Process it through stapler
        #[cfg(feature = "prometheus")]
        let (ckey, stapled) = self.staple(ckey);

        #[cfg(not(feature = "prometheus"))]
        let (ckey, _stapled) = self.staple(ckey);

        // Record metrics
        #[cfg(feature = "prometheus")]
        if let Some(v) = &self.metrics {
            v.resolves
                .with_label_values(&[if stapled { "yes" } else { "no" }])
                .inc();
        }

        Some(ckey)
    }
}

/// Parses the certificate and creates a storage entry for it
fn process_certificate(ckey: Arc<CertifiedKey>, now: DateTime<FixedOffset>) -> Result<Cert, Error> {
    let der = ckey
        .end_entity_cert()
        .map_err(|e| anyhow!("no end-entity certificate: {e}"))?;

    // Parse the DER-encoded certificate
    let cert = X509Certificate::from_der(der.as_ref())
        .context("unable to parse certificate as X.509")?
        .1;

    let subject = cert.subject().to_string();

    let cert_validity = Validity::try_from(cert.validity())
        .with_context(|| format!("unable to parse certificate [{subject}] validity"))?;

    if !cert_validity.valid(now) {
        bail!("the certificate [{subject}] is not valid at current time ({cert_validity})");
    }

    let kind = match client::ocsp_url(&cert) {
        Ok(Some(_)) => Kind::Active,
        Ok(None) => {
            info!("OCSP-Stapler: certificate [{subject}] has no OCSP responder URL, it won't be stapled");
            Kind::NoOcsp
        }
        Err(e) => {
            warn!("OCSP-Stapler: certificate [{subject}] has an unusable OCSP responder URL, it won't be stapled: {e:#}");
            Kind::NoOcsp
        }
    };

    Ok(Cert::new(
        ckey,
        subject,
        kind,
        cert_validity.not_after + LEEWAY,
        now,
    ))
}

struct StaplerActor {
    client: Client,
    storage: Storage,
    rx: mpsc::Receiver<(Fingerprint, Arc<CertifiedKey>)>,
    published: Arc<ArcSwapOption<Storage>>,
    #[cfg(feature = "prometheus")]
    metrics: Option<Metrics>,
}

impl StaplerActor {
    async fn refresh(&mut self, now: DateTime<FixedOffset>) {
        // Remove expired certificates & stale negative entries to free up resources
        self.storage.retain(|_, v| now <= v.expires);

        // Collect the certificates that need a new OCSP response
        let due = self
            .storage
            .iter()
            .filter(|(_, v)| v.needs_refresh(now))
            .map(|(fp, v)| (*fp, v.ckey.clone()))
            .collect::<Vec<_>>();

        if !due.is_empty() {
            // Query the OCSP responders concurrently
            let client = &self.client;
            let results = stream::iter(due)
                .map(|(fp, ckey)| async move {
                    let start = Instant::now();
                    // Stapler makes sure that we have at least two certificates in the chain
                    let res = client
                        .query(ckey.cert[0].as_ref(), ckey.cert[1].as_ref())
                        .await;
                    (fp, res, start.elapsed())
                })
                .buffer_unordered(MAX_CONCURRENT_REQUESTS)
                .collect::<Vec<_>>()
                .await;

            for (fp, res, duration) in results {
                // Record metrics
                #[cfg(feature = "prometheus")]
                if let Some(v) = &self.metrics {
                    let lbl = &[if res.is_err() { "error" } else { "ok" }];

                    v.ocsp_requests_duration
                        .with_label_values(lbl)
                        .observe(duration.as_secs_f64());

                    v.ocsp_requests.with_label_values(lbl).inc()
                };

                let Some(cert) = self.storage.get_mut(&fp) else {
                    continue;
                };

                match res.and_then(|x| cert.apply(x)) {
                    Ok(()) => {
                        info!(
                            "OCSP-Stapler: certificate [{cert}] was refreshed ({}) in {}ms",
                            cert.ocsp_validity.as_ref().unwrap(),
                            duration.as_millis()
                        );

                        if let Some(CertStatus::Revoked(v)) = &cert.status {
                            warn!(
                                "OCSP-Stapler: certificate [{cert}] is REVOKED since {}",
                                v.revocation_time
                            );
                        }
                    }

                    Err(e) => {
                        cert.record_failure(now);
                        warn!(
                            "OCSP-Stapler: unable to refresh certificate [{cert}] (failures: {}, next attempt at {}): {e:#}",
                            cert.failures, cert.next_attempt
                        );
                    }
                }
            }
        }

        // If the validity is about to expire for whatever reason - clear it.
        // This makes sure we don't serve expired OCSP responses in Stapler::resolve()
        for cert in self.storage.values_mut() {
            if let Some(v) = &cert.ocsp_validity {
                if v.not_after - now < LEEWAY {
                    info!("OCSP-Stapler: certificate [{cert}] OCSP response has expired");
                    cert.ocsp_validity = None;
                }
            }
        }

        // Publish the updated storage version
        let new = Arc::new(self.storage.clone());
        self.published.store(Some(new));

        // Record some metrics
        #[cfg(feature = "prometheus")]
        if let Some(m) = &self.metrics {
            let status = self
                .storage
                .values()
                .filter(|x| x.kind == Kind::Active)
                .map(|x| {
                    x.status
                        .as_ref()
                        .map_or_else(|| "Pending".to_string(), |v| format!("{v:?}"))
                })
                .counts();

            // Remove the statuses that are no longer present
            m.certificate_count.reset();
            for (k, v) in status {
                m.certificate_count.with_label_values(&[&k]).set(v as i64);
            }
        }
    }

    /// Adds the certificate to the storage, returns true if it was not there before
    fn add_certificate(
        &mut self,
        fp: Fingerprint,
        ckey: Arc<CertifiedKey>,
        now: DateTime<FixedOffset>,
    ) -> bool {
        if self.storage.contains_key(&fp) {
            return false;
        }

        let cert = process_certificate(ckey.clone(), now).unwrap_or_else(|e| {
            warn!("OCSP-Stapler: unable to process certificate: {e:#}");
            // Remember it to avoid processing it over and over again
            Cert::new(
                ckey,
                "unknown".into(),
                Kind::Invalid,
                now + INVALID_TTL,
                now,
            )
        });

        self.storage.insert(fp, cert);
        true
    }

    async fn run(&mut self, token: CancellationToken) {
        let mut interval = tokio::time::interval(REFRESH_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;

                () = token.cancelled() => break,

                _ = interval.tick() => {},

                msg = self.rx.recv() => {
                    // The Stapler was dropped
                    let Some((fp, ckey)) = msg else {
                        break;
                    };

                    let now = Utc::now().into();
                    let mut added = self.add_certificate(fp, ckey, now);

                    // Process the other pending certificates in the same batch
                    while let Ok((fp, ckey)) = self.rx.try_recv() {
                        added |= self.add_certificate(fp, ckey, now);
                    }

                    if !added {
                        continue;
                    }
                }
            }

            // Make sure that the cancellation does not have to wait for the refresh to finish
            tokio::select! {
                biased;
                () = token.cancelled() => break,
                () = self.refresh(Utc::now().into()) => {},
            }
        }

        warn!("OCSP-Stapler: exiting");
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::test_util::*;
    use httptest::{matchers::*, responders::*, Expectation, Server};

    fn actor() -> StaplerActor {
        let (_, rx) = mpsc::channel(QUEUE_SIZE);

        StaplerActor {
            client: Client::new(),
            storage: BTreeMap::new(),
            rx,
            published: Arc::new(ArcSwapOption::empty()),
            #[cfg(feature = "prometheus")]
            metrics: None,
        }
    }

    #[test]
    fn test_backoff() {
        assert_eq!(backoff(1), TimeDelta::minutes(1));
        assert_eq!(backoff(2), TimeDelta::minutes(2));
        assert_eq!(backoff(3), TimeDelta::minutes(4));
        assert_eq!(backoff(5), TimeDelta::minutes(16));
        assert_eq!(backoff(6), BACKOFF_MAX);
        assert_eq!(backoff(u32::MAX), BACKOFF_MAX);
    }

    #[test]
    fn test_fingerprint() {
        let pki = Pki::new();
        let ckey = pki.leaf_ckey(None);

        // Same leaf, different chain
        let mut other = ckey.clone();
        other.cert[1] = Pki::new().ca_der.into();
        assert_ne!(Fingerprint::from(&ckey), Fingerprint::from(&other));

        // Moving bytes between certificates must change the fingerprint
        let mut a = ckey.clone();
        a.cert = vec![vec![1, 2].into(), vec![3].into()];
        let mut b = ckey.clone();
        b.cert = vec![vec![1].into(), vec![2, 3].into()];
        assert_ne!(Fingerprint::from(&a), Fingerprint::from(&b));

        // Deterministic
        assert_eq!(Fingerprint::from(&ckey), Fingerprint::from(&ckey));
    }

    #[tokio::test]
    async fn test_add_certificate() {
        let mut actor = actor();

        let ckey = test_ckey();
        let fp = Fingerprint::from(&ckey);
        let ckey = Arc::new(ckey);

        // Certificate that is not yet valid is remembered as invalid
        let now = DateTime::parse_from_rfc3339("2024-05-25T00:00:00-00:00").unwrap();
        assert!(actor.add_certificate(fp, ckey.clone(), now));
        assert_eq!(actor.storage[&fp].kind, Kind::Invalid);
        assert!(!actor.add_certificate(fp, ckey.clone(), now));

        // Negative entry expires
        actor
            .refresh(now + INVALID_TTL + TimeDelta::seconds(1))
            .await;
        assert!(actor.storage.is_empty());

        // Make sure that both additions succeed and second returns false
        let now = DateTime::parse_from_rfc3339("2024-05-28T00:00:00-00:00").unwrap();
        assert!(actor.add_certificate(fp, ckey.clone(), now));
        assert!(!actor.add_certificate(fp, ckey.clone(), now));

        let cert = &actor.storage[&fp];
        assert_eq!(cert.kind, Kind::Active);
        assert!(cert.status.is_none());
        assert_eq!(cert.subject, "CN=icp2.io");
    }

    #[tokio::test]
    async fn test_no_ocsp_url() {
        let mut actor = actor();
        let pki = Pki::new();
        let ckey = pki.leaf_ckey(None);
        let fp = Fingerprint::from(&ckey);
        let now = Utc::now().into();

        assert!(actor.add_certificate(fp, Arc::new(ckey), now));
        assert_eq!(actor.storage[&fp].kind, Kind::NoOcsp);
        assert!(!actor.storage[&fp].needs_refresh(now));
    }

    #[tokio::test]
    async fn test_refresh_failure_backoff() {
        let server = Server::run();
        server.expect(
            Expectation::matching(request::method("GET"))
                .times(1)
                .respond_with(status_code(500)),
        );

        let mut actor = actor();
        let pki = Pki::new();
        let ckey = pki.leaf_ckey(Some(&server.url_str("/")));
        let fp = Fingerprint::from(&ckey);
        let now: DateTime<FixedOffset> = Utc::now().into();

        actor.add_certificate(fp, Arc::new(ckey), now);
        actor.refresh(now).await;

        let cert = &actor.storage[&fp];
        assert_eq!(cert.failures, 1);
        assert_eq!(cert.next_attempt, now + BACKOFF_BASE);
        assert!(!cert.needs_refresh(now));

        // Not retried until the backoff expires (server expects exactly one request)
        actor.refresh(now + TimeDelta::seconds(30)).await;
        assert_eq!(actor.storage[&fp].failures, 1);
    }

    #[tokio::test]
    async fn test_stapler_end_to_end() {
        let server = Server::run();
        let pki = Pki::new();
        let ckey = Arc::new(pki.leaf_ckey(Some(&server.url_str("/ocsp"))));

        // CertId the stapler is going to ask for
        let cert_id = {
            let leaf = X509Certificate::from_der(ckey.cert[0].as_ref()).unwrap().1;
            let ca = X509Certificate::from_der(ckey.cert[1].as_ref()).unwrap().1;

            rasn_ocsp::CertId {
                hash_algorithm: rasn_pkix::AlgorithmIdentifier {
                    algorithm:
                        rasn::types::Oid::ISO_IDENTIFIED_ORGANISATION_OIW_SECSIG_ALGORITHM_SHA1
                            .to_owned(),
                    parameters: None,
                },
                issuer_name_hash: rasn::types::OctetString::from_slice(
                    sha1::Sha1::digest(leaf.issuer().as_raw()).as_slice(),
                ),
                issuer_key_hash: rasn::types::OctetString::from_slice(
                    sha1::Sha1::digest(&ca.public_key().subject_public_key.data).as_slice(),
                ),
                serial_number: num_bigint::BigInt::from_signed_bytes_be(leaf.raw_serial()).into(),
            }
        };

        let resp = pki.response(&cert_id, Signer::Issuer, true, vec![]);
        server.expect(
            Expectation::matching(all_of![
                request::method("GET"),
                request::path(matches("^/ocsp/")),
            ])
            .respond_with(status_code(200).body(resp.clone())),
        );

        let stapler = Stapler::new_with_client(
            Arc::new(rustls::server::ResolvesServerCertUsingSni::new()),
            Client::new(),
        );

        // Not yet stapled
        let (out, stapled) = stapler.staple(ckey.clone());
        assert!(!stapled);
        assert!(out.ocsp.is_none());
        assert!(stapler.status(ckey.clone()).is_none());

        // Wait for the background worker
        let mut ok = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if stapler.status(ckey.clone()).is_some() {
                ok = true;
                break;
            }
        }
        assert!(ok, "certificate was not stapled");

        assert_eq!(stapler.status(ckey.clone()), Some(CertStatus::Good));
        let (out, stapled) = stapler.staple(ckey.clone());
        assert!(stapled);
        assert_eq!(out.ocsp.as_deref(), Some(resp.as_slice()));

        stapler.stop().await;
    }
}
