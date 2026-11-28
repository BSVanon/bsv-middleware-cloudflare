//! The request body bounds of the auth layer: a bound on one request's body,
//! and a total over the bodies the layer holds at once.
//!
//! The auth layer reads a request's body before it authenticates the caller
//! (the BRC-104 signature covers the body). It reads at most
//! [`DEFAULT_MAX_REQUEST_BODY_BYTES`] of one request unless the host names
//! another figure, and refuses a body whose declared length is over the
//! figure with nothing read, or stops reading once it holds one byte past it:
//! [`BodyRefusal::TooLarge`], 413 [`ERR_AUTH_BODY_TOO_LARGE`].
//!
//! A Worker's isolate is memory-limited and serves several requests at once,
//! so the layer also keeps a count of the request-body bytes it is holding at
//! this moment ([`BodyLedger`], one per isolate). A body is charged to the
//! count as it arrives, each chunk before it is kept, and a chunk that would
//! take the count past [`DEFAULT_MAX_HELD_BODY_BYTES`] (unless the host names
//! another figure) ends that body's read: [`BodyRefusal::BodiesFull`], 503
//! [`ERR_AUTH_BODIES_FULL`] with `Retry-After`. The count covers the bodies the
//! layer holds while their callers are not yet authenticated; a body handed to
//! the host leaves the count, so the bodies an authenticated request's handler
//! is still holding are not counted, and a host bounds those by its own work.
//!
//! A body that has not arrived in full within [`DEFAULT_BODY_DEADLINE`]
//! (unless the host names another) is not read further:
//! [`BodyRefusal::TimedOut`], 408 [`ERR_AUTH_BODY_TIMEOUT`].
//!
//! The bounds are this host's, not a rule of the protocol. Everything here
//! is data: the host reads the body, pushes each chunk through
//! [`BoundedBody`], and renders a refusal with [`BodyRefusal::status`],
//! [`BodyRefusal::to_json`] and [`BodyRefusal::log_line`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The most bytes of one request's body the auth layer reads unless the host
/// names another figure: 8,388,608 (8 MiB), the figure of the reference's
/// auth middleware (`DEFAULT_MAX_REQUEST_BYTES`).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: u64 = 8 * 1024 * 1024;

/// The most bytes of request bodies the auth layer holds at once in one
/// isolate unless the host names another figure: 33,554,432 (32 MiB), four
/// bodies at [`DEFAULT_MAX_REQUEST_BODY_BYTES`].
///
/// The layer keeps one total for the isolate (see the module's text), smaller
/// than the reference's 64 MiB. The total bounds the bodies the layer is
/// holding while their callers are not yet authenticated; a body is given back
/// to the count when it is handed to the host, so the bodies authenticated
/// requests' handlers are still holding are not counted: a host bounds those
/// by its own work. A host names another figure at least its bound on a
/// request, or a body at the bound is never read. One total serves every caller: it does not
/// tell a known caller from an unknown one, because the layer holds no session
/// in the isolate and telling them apart would take a storage round trip
/// before every read.
pub const DEFAULT_MAX_HELD_BODY_BYTES: u64 = 32 * 1024 * 1024;

/// The longest the auth layer waits for a request's body to arrive in full
/// unless the host names another: 30 seconds, the reference's figure. The
/// deadline covers the whole read, not each chunk.
pub const DEFAULT_BODY_DEADLINE: Duration = Duration::from_secs(30);

/// The figures of the auth layer's body bounds, as a host names them to the
/// `_with_body_bounds` entry points of the adapter. [`Default`] is
/// [`DEFAULT_MAX_REQUEST_BODY_BYTES`], [`DEFAULT_MAX_HELD_BODY_BYTES`] and
/// [`DEFAULT_BODY_DEADLINE`], the figures the entry points without the suffix
/// apply. Built with [`BodyBounds::new`] (the deadline at its default) or from
/// the default with the `with_` methods; a later figure joins without changing
/// a host's code. Every figure is this host's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BodyBounds {
    /// The most bytes of one request's body the layer reads before it
    /// authenticates the caller: 413 [`ERR_AUTH_BODY_TOO_LARGE`] past it.
    pub max_request_body_bytes: u64,
    /// The most bytes of request bodies the layer holds at once in this
    /// isolate, every request it is reading counted together, each body
    /// charged as it arrives: 503 [`ERR_AUTH_BODIES_FULL`] past it. It bounds
    /// the bodies the layer holds while their callers are not yet
    /// authenticated; a body is given back to the count when it is handed to
    /// the host, so the bodies authenticated requests' handlers are still
    /// holding are not counted: a host bounds those by its own work. Name a
    /// figure at least `max_request_body_bytes`.
    pub max_held_body_bytes: u64,
    /// The longest the layer waits for one request's body to arrive in full,
    /// over the whole read: 408 [`ERR_AUTH_BODY_TIMEOUT`] past it.
    pub body_deadline: Duration,
}

impl BodyBounds {
    /// The bound on one request's body and the total held at once in the
    /// isolate, with the deadline at [`DEFAULT_BODY_DEADLINE`].
    pub const fn new(max_request_body_bytes: u64, max_held_body_bytes: u64) -> Self {
        Self {
            max_request_body_bytes,
            max_held_body_bytes,
            body_deadline: DEFAULT_BODY_DEADLINE,
        }
    }

    /// These bounds with another bound on one request's body.
    pub const fn with_max_request_body_bytes(mut self, bytes: u64) -> Self {
        self.max_request_body_bytes = bytes;
        self
    }

    /// These bounds with another total held at once in the isolate.
    pub const fn with_max_held_body_bytes(mut self, bytes: u64) -> Self {
        self.max_held_body_bytes = bytes;
        self
    }

    /// These bounds with another deadline for one request's body to arrive.
    pub const fn with_body_deadline(mut self, deadline: Duration) -> Self {
        self.body_deadline = deadline;
        self
    }
}

impl Default for BodyBounds {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_MAX_HELD_BODY_BYTES)
    }
}

/// The `Retry-After` of a [`BodyRefusal::BodiesFull`] answer, in seconds.
pub const BODIES_FULL_RETRY_AFTER_SECONDS: u64 = 2;

/// The code of a body over the host's bound on one request (413).
pub const ERR_AUTH_BODY_TOO_LARGE: &str = "ERR_AUTH_BODY_TOO_LARGE";

/// The code of a body the host does not read because it is holding as many
/// request bodies as it reads at once (503).
pub const ERR_AUTH_BODIES_FULL: &str = "ERR_AUTH_BODIES_FULL";

/// The code of a body that did not arrive in full within the host's deadline
/// (408).
pub const ERR_AUTH_BODY_TIMEOUT: &str = "ERR_AUTH_BODY_TIMEOUT";

/// Why the auth layer did not read (or stopped reading) a request's body.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyRefusal {
    /// The body is over the bound on one request: `size` is the declared
    /// length where one was declared (and nothing was read), `None` where the
    /// read stopped at the bound; `budget` is the bound in force. 413.
    TooLarge { size: Option<u64>, budget: u64 },
    /// The next chunk of the body would take the bytes the layer holds at
    /// once past the total: `held` is the count when the chunk was refused,
    /// `total` the figure in force. 503 with `Retry-After`.
    BodiesFull { held: u64, total: u64 },
    /// The body did not arrive in full within the deadline: `held` is the
    /// bytes of it that had arrived, `waited_ms` how long the read ran,
    /// `deadline_ms` the deadline in force. 408.
    TimedOut {
        held: u64,
        waited_ms: u64,
        deadline_ms: u64,
    },
}

impl BodyRefusal {
    /// The HTTP status: 413, 503 or 408.
    pub fn status(&self) -> u16 {
        match self {
            Self::TooLarge { .. } => 413,
            Self::BodiesFull { .. } => 503,
            Self::TimedOut { .. } => 408,
        }
    }

    /// The wire code: [`ERR_AUTH_BODY_TOO_LARGE`], [`ERR_AUTH_BODIES_FULL`]
    /// or [`ERR_AUTH_BODY_TIMEOUT`].
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge { .. } => ERR_AUTH_BODY_TOO_LARGE,
            Self::BodiesFull { .. } => ERR_AUTH_BODIES_FULL,
            Self::TimedOut { .. } => ERR_AUTH_BODY_TIMEOUT,
        }
    }

    /// The `Retry-After` seconds of the answer, where it has one.
    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::TooLarge { .. } | Self::TimedOut { .. } => None,
            Self::BodiesFull { .. } => Some(BODIES_FULL_RETRY_AFTER_SECONDS),
        }
    }

    /// The answer's JSON body: `code` and `description`; for a body over the
    /// bound also `budget`, and `size` where a length was declared.
    pub fn to_json(&self) -> serde_json::Value {
        let mut body = serde_json::json!({
            "code": self.code(),
            "description": self.to_string(),
        });
        if let Self::TooLarge { size, budget } = self {
            body["budget"] = serde_json::json!(budget);
            if let Some(size) = size {
                body["size"] = serde_json::json!(size);
            }
        }
        body
    }

    /// The one line a refusal leaves for a host to count.
    pub fn log_line(&self) -> String {
        match self {
            Self::TooLarge { size, budget } => {
                let size = size.map_or_else(|| "none".to_string(), |s| s.to_string());
                format!(
                    "auth.body_refused code={ERR_AUTH_BODY_TOO_LARGE} size={size} budget={budget}"
                )
            }
            Self::BodiesFull { held, total } => {
                format!("auth.body_refused code={ERR_AUTH_BODIES_FULL} held={held} total={total}")
            }
            Self::TimedOut {
                held, waited_ms, ..
            } => format!(
                "auth.body_refused code={ERR_AUTH_BODY_TIMEOUT} held={held} waited={waited_ms}"
            ),
        }
    }
}

/// A deadline in milliseconds as seconds for the answer's text: whole seconds
/// as an integer (`30`), otherwise with the fraction (`0.25`).
fn seconds_text(ms: u64) -> String {
    let (whole, rest) = (ms / 1000, ms % 1000);
    if rest == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{rest:03}")
            .trim_end_matches('0')
            .to_string()
    }
}

impl std::fmt::Display for BodyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge {
                size: Some(size),
                budget,
            } => write!(
                f,
                "This request's body is {size} bytes, and this host reads at most {budget} bytes of a request: a bound of this host."
            ),
            Self::TooLarge { size: None, budget } => write!(
                f,
                "This request's body is more than {budget} bytes, the most this host reads of a request: a bound of this host."
            ),
            Self::BodiesFull { .. } => f.write_str(
                "This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this host, not a fault of the request.",
            ),
            Self::TimedOut { deadline_ms, .. } => write!(
                f,
                "This request's body did not arrive within {} seconds, the longest this host waits for one: a bound of this host.",
                seconds_text(*deadline_ms)
            ),
        }
    }
}

impl std::error::Error for BodyRefusal {}

/// A `Content-Length` value as a length: decimal digits only (surrounding
/// spaces allowed). Anything else is no declared length, and the body is read
/// under the bound as it arrives.
pub fn declared_length(content_length: Option<&str>) -> Option<u64> {
    let value = content_length?.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Digits that overflow a u64 are more than any bound.
    Some(value.parse::<u64>().unwrap_or(u64::MAX))
}

/// The count of request-body bytes the auth layer holds at this moment: one
/// per isolate (a host keeps it in a `static`). [`BoundedBody`] charges it
/// with each chunk as it arrives, before the chunk is kept, and gives its
/// charge back when it is dropped or hands its bytes over
/// ([`BoundedBody::into_vec`]), on every path.
#[derive(Debug, Default)]
pub struct BodyLedger {
    held: AtomicU64,
}

impl BodyLedger {
    /// An empty count.
    pub const fn new() -> Self {
        Self {
            held: AtomicU64::new(0),
        }
    }

    /// The bytes held at this moment.
    pub fn held(&self) -> u64 {
        self.held.load(Ordering::SeqCst)
    }

    /// Charge `bytes` if the count stays at or under `total`; otherwise the
    /// count as it stood.
    fn charge(&self, bytes: u64, total: u64) -> Result<(), u64> {
        let mut held = self.held.load(Ordering::SeqCst);
        loop {
            let Some(after) = held.checked_add(bytes).filter(|after| *after <= total) else {
                return Err(held);
            };
            match self
                .held
                .compare_exchange_weak(held, after, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Ok(()),
                Err(now) => held = now,
            }
        }
    }

    fn release(&self, bytes: u64) {
        self.held.fetch_sub(bytes, Ordering::SeqCst);
    }
}

/// One request's body as the layer reads it: admitted against the bound
/// before any byte is read ([`BoundedBody::admit`], which charges nothing and
/// reserves nothing), then filled chunk by chunk ([`BoundedBody::push`]) up
/// to the bound plus one byte. Each chunk is charged to the [`BodyLedger`]
/// under the total before it is kept, and the charge is given back when the
/// value is dropped or its bytes are handed over. The buffer grows with what
/// has arrived and never has room past the bound plus one.
#[derive(Debug)]
pub struct BoundedBody<'a> {
    ledger: &'a BodyLedger,
    bytes: Vec<u8>,
    charged: u64,
    budget: u64,
    total: u64,
}

impl<'a> BoundedBody<'a> {
    /// Admit a body before any of it is read: a declared length over `budget`
    /// is [`BodyRefusal::TooLarge`] with the length as its `size`, the only
    /// use of the declared length. Admission charges nothing to `ledger` and
    /// reserves nothing; `total` is the figure each chunk is charged under.
    pub fn admit(
        ledger: &'a BodyLedger,
        declared: Option<u64>,
        budget: u64,
        total: u64,
    ) -> Result<Self, BodyRefusal> {
        if let Some(size) = declared.filter(|size| *size > budget) {
            return Err(BodyRefusal::TooLarge {
                size: Some(size),
                budget,
            });
        }
        Ok(Self {
            ledger,
            bytes: Vec::new(),
            charged: 0,
            budget,
            total,
        })
    }

    /// The most bytes this body keeps: the bound plus one.
    fn ceiling(&self) -> u64 {
        self.budget.saturating_add(1)
    }

    /// Append the next chunk, charged to the count before it is kept. At most
    /// the bound plus one byte is kept; once the body holds one byte past the
    /// bound it is [`BodyRefusal::TooLarge`] with no `size`, and the caller
    /// reads no further. A chunk whose bytes would take the count past the
    /// total is not kept: [`BodyRefusal::BodiesFull`] (or `TooLarge` where the
    /// chunk also crosses the bound, the bound answered first), and the caller
    /// reads no further.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), BodyRefusal> {
        let len = self.bytes.len() as u64;
        let take = (chunk.len() as u64).min(self.ceiling() - len);
        let needed = len + take;
        if let Err(held) = self.ledger.charge(take, self.total) {
            return Err(if needed > self.budget {
                BodyRefusal::TooLarge {
                    size: None,
                    budget: self.budget,
                }
            } else {
                BodyRefusal::BodiesFull {
                    held,
                    total: self.total,
                }
            });
        }
        self.charged += take;
        if needed > self.bytes.capacity() as u64 {
            let room = needed
                .max((self.bytes.capacity() as u64).saturating_mul(2))
                .min(self.ceiling());
            self.bytes
                .reserve_exact(usize::try_from(room).unwrap_or(usize::MAX) - self.bytes.len());
        }
        self.bytes.extend_from_slice(&chunk[..take as usize]);
        if self.bytes.len() as u64 > self.budget {
            return Err(BodyRefusal::TooLarge {
                size: None,
                budget: self.budget,
            });
        }
        Ok(())
    }

    /// The bytes read so far.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The number of bytes read so far.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether no byte has been read.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The bytes the body has room for: never more than the bound plus one.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Hand the bytes over: from here they are the caller's, and the charge
    /// is given back to the count.
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for BoundedBody<'_> {
    fn drop(&mut self) {
        self.ledger.release(self.charged);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIG: u64 = 1 << 40;

    #[test]
    fn the_bounds_default_to_the_two_figures_and_take_a_hosts_own() {
        let d = BodyBounds::default();
        assert_eq!(d.max_request_body_bytes, 8_388_608);
        assert_eq!(d.max_held_body_bytes, 33_554_432);
        let host = d
            .with_max_request_body_bytes(64)
            .with_max_held_body_bytes(256);
        assert_eq!(host, BodyBounds::new(64, 256));
        assert_eq!(BodyBounds::new(64, 256).max_held_body_bytes, 256);
        assert_eq!(d.body_deadline, Duration::from_secs(30));
        assert_eq!(
            BodyBounds::new(64, 256).body_deadline,
            DEFAULT_BODY_DEADLINE
        );
        let short = d.with_body_deadline(Duration::from_millis(250));
        assert_eq!(short.body_deadline, Duration::from_millis(250));
        assert_eq!(short.max_request_body_bytes, d.max_request_body_bytes);
    }

    #[test]
    fn exactly_the_bound_is_read_in_chunks_of_every_size() {
        let body: Vec<u8> = (0..64u8).collect();
        for chunk in 1..=body.len() + 1 {
            for declared in [None, Some(64)] {
                let ledger = BodyLedger::new();
                let mut read = BoundedBody::admit(&ledger, declared, 64, BIG).unwrap();
                for part in body.chunks(chunk) {
                    read.push(part).unwrap();
                    assert!(read.capacity() <= 65);
                }
                assert_eq!(read.bytes(), &body[..]);
                assert_eq!(read.into_vec(), body);
                assert_eq!(ledger.held(), 0, "handed over, released");
            }
        }
    }

    #[test]
    fn one_byte_over_is_refused_holding_the_bound_plus_one() {
        let body = [7u8; 65];
        for chunk in 1..=66 {
            let ledger = BodyLedger::new();
            let mut read = BoundedBody::admit(&ledger, None, 64, BIG).unwrap();
            let mut refused = None;
            for part in body.chunks(chunk) {
                if let Err(r) = read.push(part) {
                    refused = Some(r);
                    break;
                }
            }
            assert_eq!(
                refused,
                Some(BodyRefusal::TooLarge {
                    size: None,
                    budget: 64
                })
            );
            assert_eq!(read.len(), 65);
            assert!(read.capacity() <= 65);
            assert!(ledger.held() <= 65);
            drop(read);
            assert_eq!(ledger.held(), 0);
        }
        // A chunk far larger than the bound keeps the bound plus one.
        let ledger = BodyLedger::new();
        let mut read = BoundedBody::admit(&ledger, None, 64, BIG).unwrap();
        assert!(read.push(&[1u8; 4096]).is_err());
        assert_eq!(read.len(), 65);
        assert!(read.capacity() <= 65);
    }

    #[test]
    fn a_declared_length_over_the_bound_is_refused_before_any_charge() {
        let ledger = BodyLedger::new();
        let refused = BoundedBody::admit(&ledger, Some(65), 64, BIG).unwrap_err();
        assert_eq!(
            refused,
            BodyRefusal::TooLarge {
                size: Some(65),
                budget: 64
            }
        );
        assert_eq!(ledger.held(), 0);
        assert_eq!(refused.status(), 413);
        assert!(BoundedBody::admit(&ledger, Some(64), 64, BIG).is_ok());
    }

    #[test]
    fn the_total_refuses_a_chunk_that_would_pass_it_and_reads_once_released() {
        let ledger = BodyLedger::new();
        let mut first = BoundedBody::admit(&ledger, Some(60), 64, 100).unwrap();
        first.push(&[1u8; 60]).unwrap();
        assert_eq!(ledger.held(), 60);
        let mut refused = BoundedBody::admit(&ledger, Some(41), 64, 100).unwrap();
        assert_eq!(ledger.held(), 60, "admission charges nothing");
        let refusal = refused.push(&[2u8; 41]).unwrap_err();
        assert_eq!(
            refusal,
            BodyRefusal::BodiesFull {
                held: 60,
                total: 100
            }
        );
        assert_eq!(refusal.status(), 503);
        assert_eq!(refusal.retry_after_seconds(), Some(2));
        assert!(refused.is_empty(), "the refused chunk is not kept");
        assert_eq!(ledger.held(), 60, "a refused chunk charges nothing");
        drop(refused);
        let mut fits = BoundedBody::admit(&ledger, Some(40), 64, 100).unwrap();
        fits.push(&[3u8; 40]).unwrap();
        assert_eq!(ledger.held(), 100);
        drop(fits);
        drop(first);
        assert_eq!(ledger.held(), 0);
        let mut again = BoundedBody::admit(&ledger, Some(41), 64, 100).unwrap();
        again.push(&[2u8; 41]).unwrap();
        assert_eq!(ledger.held(), 41);
        drop(again);
        assert_eq!(ledger.held(), 0);
    }

    #[test]
    fn an_undeclared_body_is_charged_as_it_grows_and_refused_at_the_total() {
        let ledger = BodyLedger::new();
        let mut one = BoundedBody::admit(&ledger, Some(45), 64, 100).unwrap();
        let mut other = BoundedBody::admit(&ledger, None, 64, 100).unwrap();
        one.push(&[0u8; 45]).unwrap();
        other.push(&[0u8; 45]).unwrap();
        let mut read = BoundedBody::admit(&ledger, None, 64, 100).unwrap();
        assert_eq!(ledger.held(), 90);
        read.push(&[0u8; 10]).unwrap();
        assert_eq!(ledger.held(), 100);
        assert_eq!(
            read.push(&[0u8; 1]).unwrap_err(),
            BodyRefusal::BodiesFull {
                held: 100,
                total: 100
            }
        );
        assert_eq!(read.len(), 10);
        drop(read);
        assert_eq!(ledger.held(), 90, "the refused body's charge is given back");
        drop(other);
        drop(one);
        assert_eq!(ledger.held(), 0);
    }

    #[test]
    fn a_declared_length_within_the_figure_charges_nothing_before_bytes_arrive() {
        let ledger = BodyLedger::new();
        let held: Vec<_> = (0..4)
            .map(|_| BoundedBody::admit(&ledger, Some(64), 64, 100).unwrap())
            .collect();
        assert_eq!(
            ledger.held(),
            0,
            "four admitted at the figure, none charged"
        );
        assert!(held.iter().all(|b| b.capacity() == 0), "nothing reserved");
        let mut read = BoundedBody::admit(&ledger, Some(64), 64, 100).unwrap();
        for part in [[5u8; 16]; 4] {
            read.push(&part).unwrap();
            assert_eq!(ledger.held(), read.len() as u64, "charged as it arrives");
            assert!(read.capacity() <= 65);
        }
        assert_eq!(read.into_vec(), vec![5u8; 64]);
        assert_eq!(ledger.held(), 0);
        drop(held);
    }

    #[test]
    fn a_chunk_that_crosses_the_bound_and_the_total_is_answered_by_the_bound() {
        let ledger = BodyLedger::new();
        let mut first = BoundedBody::admit(&ledger, None, 64, 100).unwrap();
        first.push(&[0u8; 50]).unwrap();
        let mut read = BoundedBody::admit(&ledger, None, 64, 100).unwrap();
        read.push(&[0u8; 40]).unwrap();
        assert_eq!(
            read.push(&[0u8; 30]).unwrap_err(),
            BodyRefusal::TooLarge {
                size: None,
                budget: 64
            }
        );
        drop(read);
        drop(first);
        assert_eq!(ledger.held(), 0);
    }

    #[test]
    fn declared_length_reads_decimal_digits_only() {
        assert_eq!(declared_length(Some("0")), Some(0));
        assert_eq!(declared_length(Some(" 65 ")), Some(65));
        assert_eq!(
            declared_length(Some("99999999999999999999999")),
            Some(u64::MAX)
        );
        for not_a_length in ["", " ", "-1", "+1", "1e3", "0x10", "1,2"] {
            assert_eq!(declared_length(Some(not_a_length)), None, "{not_a_length}");
        }
        assert_eq!(declared_length(None), None);
    }

    #[test]
    fn the_three_bodies_and_the_two_lines() {
        let declared = BodyRefusal::TooLarge {
            size: Some(65),
            budget: 64,
        };
        assert_eq!(
            declared.to_json().to_string(),
            r#"{"budget":64,"code":"ERR_AUTH_BODY_TOO_LARGE","description":"This request's body is 65 bytes, and this host reads at most 64 bytes of a request: a bound of this host.","size":65}"#
        );
        let read = BodyRefusal::TooLarge {
            size: None,
            budget: 64,
        };
        assert_eq!(
            read.to_json().to_string(),
            r#"{"budget":64,"code":"ERR_AUTH_BODY_TOO_LARGE","description":"This request's body is more than 64 bytes, the most this host reads of a request: a bound of this host."}"#
        );
        let full = BodyRefusal::BodiesFull {
            held: 60,
            total: 100,
        };
        assert_eq!(
            full.to_json().to_string(),
            r#"{"code":"ERR_AUTH_BODIES_FULL","description":"This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this host, not a fault of the request."}"#
        );
        assert_eq!(
            declared.log_line(),
            "auth.body_refused code=ERR_AUTH_BODY_TOO_LARGE size=65 budget=64"
        );
        assert_eq!(
            read.log_line(),
            "auth.body_refused code=ERR_AUTH_BODY_TOO_LARGE size=none budget=64"
        );
        assert_eq!(
            full.log_line(),
            "auth.body_refused code=ERR_AUTH_BODIES_FULL held=60 total=100"
        );
    }

    #[test]
    fn the_timeout_answer_and_its_line() {
        let timed_out = BodyRefusal::TimedOut {
            held: 100,
            waited_ms: 30_004,
            deadline_ms: 30_000,
        };
        assert_eq!(timed_out.status(), 408);
        assert_eq!(timed_out.code(), "ERR_AUTH_BODY_TIMEOUT");
        assert_eq!(timed_out.retry_after_seconds(), None);
        assert_eq!(
            timed_out.to_json().to_string(),
            r#"{"code":"ERR_AUTH_BODY_TIMEOUT","description":"This request's body did not arrive within 30 seconds, the longest this host waits for one: a bound of this host."}"#
        );
        assert_eq!(
            timed_out.log_line(),
            "auth.body_refused code=ERR_AUTH_BODY_TIMEOUT held=100 waited=30004"
        );
        let short = BodyRefusal::TimedOut {
            held: 0,
            waited_ms: 251,
            deadline_ms: 250,
        };
        assert_eq!(
            short.to_string(),
            "This request's body did not arrive within 0.25 seconds, the longest this host waits for one: a bound of this host."
        );
        assert_eq!(seconds_text(1500), "1.5");
        assert_eq!(seconds_text(1001), "1.001");
        assert_eq!(seconds_text(0), "0");
    }

    #[test]
    fn the_defaults() {
        assert_eq!(DEFAULT_MAX_REQUEST_BODY_BYTES, 8_388_608);
        assert_eq!(DEFAULT_MAX_HELD_BODY_BYTES, 33_554_432);
        assert_eq!(DEFAULT_BODY_DEADLINE.as_millis(), 30_000);
        assert_eq!(
            DEFAULT_MAX_HELD_BODY_BYTES,
            4 * DEFAULT_MAX_REQUEST_BODY_BYTES
        );
        assert_eq!(128_000_000 - 2 * DEFAULT_MAX_HELD_BODY_BYTES, 60_891_136);
    }
}
