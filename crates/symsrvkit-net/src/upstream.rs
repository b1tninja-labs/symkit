//! An upstream symbol server over `https`: what is asked, where a redirect may lead, and the limits
//! (`docs/architecture.md` sections 5 and 7). The file is not verified here; the store does that as it writes it.

use std::fmt::Write as _;
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use pdbkit::key::SymbolKey;
use symsrvkit::net::{Clock, HttpsUrl, Reach, RedirectPolicy, TokenBucket, UrlError};
use symsrvkit::resolver::{Budget, Fetch, FetchError, Upstream};

use crate::client::{Client, HttpError, Reply, Timing};
use crate::trust::Anchors;

/// The Microsoft public symbol server (`msdocs:microsoft-public-symbols`).
pub const MSDL_BASE: &str = "https://msdl.microsoft.com/download/symbols";

/// The hosts `msdl` redirected to when measured (`docs/sources.md`): shards 21, 61, 66 and 85 of one set on
/// 2026-12-21, and shard 5 on 2026-12-24, each `#` standing for one digit. Another region would be refused, and named on
/// standard error.
pub const MSDL_REDIRECT_HOSTS: &[&str] = &[
    "vsblobprodscussu5shard#.blob.core.windows.net",
    "vsblobprodscussu5shard##.blob.core.windows.net",
];

/// Names this program. What the public server expects of a client is unconfirmed (`docs/protocol.md` row 21).
pub const USER_AGENT: &str = concat!("symsrvkit/", env!("CARGO_PKG_VERSION"));

/// The operator's description of one upstream. Nothing in it comes from a request.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The name recorded in provenance.
    pub name: String,
    /// The `https` URL the store paths are appended to.
    pub base: String,
    /// `host` or `host:port` values a redirect may lead to, besides the base's own.
    pub redirect_hosts: Vec<String>,
    /// Which addresses the base and every redirect target may resolve to.
    pub reach: Reach,
    /// The `User-Agent` sent.
    pub user_agent: String,
    /// The trust anchors.
    pub anchors: Anchors,
    /// The largest file accepted.
    pub max_bytes: u64,
    /// Fetches allowed at once from a full token bucket.
    pub burst: u32,
    /// The time that earns one more fetch.
    pub period: Duration,
    /// Fetches in flight at once; more wait, up to their deadline.
    pub max_in_flight: u32,
    /// How long the circuit stays open after three failures in a row.
    pub cool_off: Duration,
    /// Given one line for each fetch when it ends: the file name, the id and how long each step took. No host, address
    /// or URL is in it. `None`, the default, logs nothing.
    pub timing_log: Option<fn(&str)>,
}

impl Settings {
    /// The Microsoft public server with the default limits: 2 GiB a file, 30 fetches and one more every 2 s, 4 in
    /// flight, 60 s of rest after three failures.
    #[must_use]
    pub fn msdl(anchors: Anchors) -> Self {
        Self {
            name: "msdl".to_owned(),
            base: MSDL_BASE.to_owned(),
            redirect_hosts: MSDL_REDIRECT_HOSTS
                .iter()
                .map(|h| (*h).to_owned())
                .collect(),
            reach: Reach::Public,
            user_agent: USER_AGENT.to_owned(),
            anchors,
            max_bytes: 2 << 30,
            burst: 30,
            period: Duration::from_secs(2),
            max_in_flight: 4,
            cool_off: Duration::from_secs(60),
            timing_log: None,
        }
    }
}

#[derive(Debug)]
struct Mono(Instant);

impl Clock for Mono {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

#[derive(Debug, Default)]
struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
}

#[derive(Debug)]
struct Limits {
    bucket: Mutex<TokenBucket<Mono>>,
    in_flight: Mutex<u32>,
    freed: Condvar,
    max_in_flight: u32,
    breaker: Mutex<Breaker>,
    cool_off: Duration,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Limits {
    fn succeeded(&self) {
        *lock(&self.breaker) = Breaker::default();
    }

    fn failed(&self) {
        let mut breaker = lock(&self.breaker);
        breaker.failures = breaker.failures.saturating_add(1);
        if breaker.failures >= 3 {
            breaker.open_until = Instant::now().checked_add(self.cool_off);
        }
    }

    /// One fetch's place: the circuit is closed, a token is taken and a slot is free. A fetch that spent more of its
    /// time waiting for the slot than it has left is marked, so that running out of time is not the server's fault.
    fn admit(self: &Arc<Self>, deadline: Instant) -> Result<Permit, FetchError> {
        if let Some(until) = lock(&self.breaker).open_until {
            let rest = until.saturating_duration_since(Instant::now());
            if !rest.is_zero() {
                return Err(FetchError::RateLimited(rest));
            }
        }
        lock(&self.bucket)
            .try_take()
            .map_err(FetchError::RateLimited)?;
        let arrived = Instant::now();
        let mut queued = false;
        let mut running = lock(&self.in_flight);
        while *running >= self.max_in_flight {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(FetchError::RateLimited(Duration::from_secs(1)));
            }
            queued = true;
            running = self
                .freed
                .wait_timeout(running, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        // Woken with no time left: nothing is sent.
        if queued && left.is_zero() {
            self.freed.notify_one();
            return Err(FetchError::RateLimited(Duration::from_secs(1)));
        }
        *running += 1;
        Ok(Permit {
            limits: Arc::clone(self),
            starved_until: (queued && arrived.elapsed() > left).then_some(deadline),
        })
    }
}

/// How long before its deadline a socket timeout may fire.
const EARLY: Duration = Duration::from_millis(100);

/// A slot in flight, held until the content has been read.
struct Permit {
    limits: Arc<Limits>,
    /// The deadline of a fetch that mostly waited for this slot.
    starved_until: Option<Instant>,
}

impl Permit {
    /// Whether a failure now was for want of time that the queue took, and says nothing about the server.
    fn starved(&self) -> bool {
        self.starved_until
            .is_some_and(|deadline| Instant::now() + EARLY >= deadline)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut running = lock(&self.limits.in_flight);
        *running = running.saturating_sub(1);
        self.limits.freed.notify_one();
    }
}

/// The line of one fetch for [`Settings::timing_log`], written when this is dropped.
struct Trace {
    sink: fn(&str),
    /// The requested file name and the id, and nothing of where it was asked for.
    line: String,
    started: Instant,
    /// When the content began to be read.
    body: Option<Instant>,
}

impl Trace {
    fn new(sink: fn(&str), key: &SymbolKey, compressed: bool) -> Self {
        let mut name = key.file.as_str().to_owned();
        if compressed {
            name.pop();
            name.push('_');
        }
        Self {
            sink,
            line: format!("{name}/{}:", key.id.as_str()),
            started: Instant::now(),
            body: None,
        }
    }

    fn hop(&mut self, timing: Timing) {
        let after = if self.line.ends_with(':') { "" } else { ";" };
        // Writing to a `String` cannot fail.
        let _ = write!(
            self.line,
            "{after} dns {} ms, connect {} ms, tls {} ms, head {} ms",
            timing.resolve.as_millis(),
            timing.connect.as_millis(),
            timing.tls.as_millis(),
            timing.head.as_millis()
        );
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        // A hop that failed has no steps; its time is in the total.
        let after = if self.line.ends_with(':') { "" } else { ";" };
        if let Some(body) = self.body {
            let _ = write!(self.line, "{after} body {} ms,", body.elapsed().as_millis());
        } else {
            self.line.push_str(after);
        }
        let _ = write!(
            self.line,
            " total {} ms",
            self.started.elapsed().as_millis()
        );
        (self.sink)(&self.line);
    }
}

struct Body {
    reply: Reply,
    permit: Permit,
    /// Dropped with the content, once it has been read and stored.
    _trace: Option<Trace>,
}

impl Read for Body {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.reply.read(buffer);
        match &read {
            Ok(0) if !buffer.is_empty() => self.permit.limits.succeeded(),
            // Our own cap says nothing about the server's health.
            Err(e) if e.kind() != io::ErrorKind::FileTooLarge && !self.permit.starved() => {
                self.permit.limits.failed();
            }
            _ => {}
        }
        read
    }
}

/// Why [`Settings`] were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsError {
    /// The base or a redirect host does not parse, or the base has a query.
    Url(UrlError),
    /// A limit is zero.
    Limit,
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Url(e) => write!(f, "bad upstream address: {e}"),
            Self::Limit => f.write_str("an upstream limit is zero"),
        }
    }
}

impl std::error::Error for SettingsError {}

/// A configured, enabled upstream. Share it with [`Arc`] so that its limits are shared.
#[derive(Debug)]
pub struct SymbolServer {
    name: String,
    base: HttpsUrl,
    redirects: RedirectPolicy,
    client: Client,
    max_bytes: u64,
    limits: Arc<Limits>,
    requests: AtomicU64,
    timing_log: Option<fn(&str)>,
}

/// One path segment, everything but the unreserved characters percent-encoded (RFC 3986 section 2.3).
fn segment(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Only PDBs are asked for: they are all the store can verify.
fn wanted(key: &SymbolKey) -> bool {
    std::path::Path::new(key.file.as_str())
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("pdb"))
        && key.id.as_str().len() > 32
}

impl SymbolServer {
    /// Checks `settings`. Nothing is contacted.
    ///
    /// # Errors
    ///
    /// [`SettingsError`].
    pub fn new(settings: Settings) -> Result<Self, SettingsError> {
        let base = HttpsUrl::parse(&settings.base).map_err(SettingsError::Url)?;
        if base.path_and_query().contains('?') {
            return Err(SettingsError::Url(UrlError::Character));
        }
        let own = format!("{}:{}", base.host, base.port);
        let allowed = settings
            .redirect_hosts
            .iter()
            .map(String::as_str)
            .chain([own.as_str()]);
        let redirects = RedirectPolicy::new(allowed).map_err(SettingsError::Url)?;
        let bucket = TokenBucket::new(Mono(Instant::now()), settings.burst, settings.period)
            .ok_or(SettingsError::Limit)?;
        if settings.max_in_flight == 0 || settings.max_bytes == 0 {
            return Err(SettingsError::Limit);
        }
        Ok(Self {
            name: settings.name,
            base,
            redirects,
            client: Client {
                anchors: settings.anchors,
                reach: settings.reach,
                user_agent: settings.user_agent,
            },
            max_bytes: settings.max_bytes,
            limits: Arc::new(Limits {
                bucket: Mutex::new(bucket),
                in_flight: Mutex::new(0),
                freed: Condvar::new(),
                max_in_flight: settings.max_in_flight,
                breaker: Mutex::default(),
                cool_off: settings.cool_off,
            }),
            requests: AtomicU64::new(0),
            timing_log: settings.timing_log,
        })
    }

    /// The host of the base URL.
    #[must_use]
    pub fn host(&self) -> String {
        self.base.host.to_string()
    }

    /// The URL of `key`: `<base>/<file>/<id>/<file>`; with `compressed`, the last segment is the `_` name.
    fn url(&self, key: &SymbolKey, compressed: bool) -> Result<HttpsUrl, UrlError> {
        let name = key.file.as_str();
        let file = segment(name);
        let last = if compressed {
            let mut shorter = name.to_owned();
            shorter.pop();
            segment(&shorter) + "_"
        } else {
            file.clone()
        };
        let path = self.base.path_and_query().trim_end_matches('/');
        HttpsUrl::parse(&format!(
            "https://{}:{}{path}/{file}/{}/{last}",
            self.base.host,
            self.base.port,
            key.id.as_str()
        ))
    }

    /// Follows allowed redirects to the content. `Ok(None)` is a 404.
    fn get(
        &self,
        key: &SymbolKey,
        compressed: bool,
        budget: &Budget,
        mut trace: Option<&mut Trace>,
    ) -> Result<Option<Reply>, FetchError> {
        let cap = self.max_bytes.min(budget.max_bytes);
        let mut url = self.url(key, compressed).map_err(|_| FetchError::Failed)?;
        let mut hops = 0;
        loop {
            self.requests.fetch_add(1, Ordering::Relaxed);
            // The query of a redirect target can be an access token, so only the host is ever logged.
            let fail = |what: &dyn std::fmt::Display| {
                eprintln!("symsrvkit: upstream {}: {}: {what}", self.name, url.host);
            };
            let reply = self
                .client
                .request("GET", &url, cap, budget.deadline)
                .map_err(|e| {
                    fail(&e);
                    if e == HttpError::TooLarge {
                        FetchError::TooLarge
                    } else {
                        FetchError::Failed
                    }
                })?;
            if let Some(trace) = &mut trace {
                trace.hop(reply.timing);
            }
            match reply.status {
                200 => return Ok(Some(reply)),
                404 => return Ok(None),
                status => {
                    let location = reply.header("location").unwrap_or_default();
                    url = self
                        .redirects
                        .follow(&url, status, location, hops)
                        .map_err(|e| {
                            // The refused host is what the operator needs to see; nothing after it is shown.
                            let to = HttpsUrl::parse(location).map(|u| u.host.to_string());
                            fail(&format_args!(
                                "status {status}, {e} {}",
                                to.unwrap_or_default()
                            ));
                            FetchError::Failed
                        })?;
                    hops += 1;
                }
            }
        }
    }
}

impl SymbolServer {
    /// One fetch of the plain or the compressed (`_`) name of `key`, within the limits.
    fn fetch_one(&self, key: &SymbolKey, compressed: bool, budget: &Budget) -> Fetch {
        if !wanted(key) {
            return Fetch::Skipped;
        }
        // A caller whose time ran out says nothing about the server.
        if budget.deadline <= Instant::now() {
            return Fetch::Failed(FetchError::Failed);
        }
        let permit = match self.limits.admit(budget.deadline) {
            Ok(permit) => permit,
            Err(why) => return Fetch::Failed(why),
        };
        let mut trace = self
            .timing_log
            .map(|sink| Trace::new(sink, key, compressed));
        match self.get(key, compressed, budget, trace.as_mut()) {
            Ok(Some(reply)) => {
                if let Some(trace) = &mut trace {
                    trace.body = Some(Instant::now());
                }
                Fetch::Body(Box::new(Body {
                    reply,
                    permit,
                    _trace: trace,
                }))
            }
            Ok(None) => {
                self.limits.succeeded();
                Fetch::NotFound
            }
            Err(FetchError::Failed) if permit.starved() => {
                Fetch::Failed(FetchError::RateLimited(Duration::from_secs(1)))
            }
            Err(why) => {
                if why == FetchError::Failed {
                    self.limits.failed();
                }
                Fetch::Failed(why)
            }
        }
    }
}

impl Upstream for SymbolServer {
    fn name(&self) -> &str {
        &self.name
    }

    fn fetch(&self, key: &SymbolKey, budget: &Budget) -> Fetch {
        self.fetch_one(key, false, budget)
    }

    fn fetch_compressed(&self, key: &SymbolKey, budget: &Budget) -> Fetch {
        self.fetch_one(key, true, budget)
    }

    fn asks(&self, key: &SymbolKey) -> bool {
        wanted(key)
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }
}
