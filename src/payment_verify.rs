//! BRC-29 payment verification before internalize: the Workers adapter over
//! `bsv_middleware_core`.
//!
//! The rules live in the core: the pays-us-correctly check
//! ([`bsv_middleware_core::brc29`]), the streaming reader's validity and
//! spends, the proof's presence and the SPV decision
//! ([`bsv_middleware_core::payment_verify`], [`bsv_middleware_core::spv`]),
//! and the six-word verdict ([`PaymentVerdict`]). This module keeps what is
//! bound to this runtime and to the 0.3 API:
//!
//! - [`UrlHeaderService`]: the core's [`HeaderService`] over a
//!   ChainTracks-compatible base URL fetched with Workers `fetch`, behind the
//!   0.3.6 configuration gate (below);
//! - [`PaymentVerifyError`], the 0.3 error type, and [`accept_verdict`], the
//!   one visible match that maps the core's words onto it;
//! - the 0.3 functions, name for name and signature for signature, and
//!   [`verify_brc29_payment_verified`] (0.5.0), which hands back the
//!   subject's txid beside the amount.
//!
//! ## The payment's bytes
//!
//! Every verifying door reads at most [`DEFAULT_PAYMENT_BYTES_LIMIT`]
//! bytes of a payment (614,400, measured on the decoded transaction: the
//! BEEF or transaction as bytes, never the length of the header's value or
//! the multipart part that carried them) unless the host names another figure, and
//! refuses a longer one before it parses or verifies any of it (below). A
//! payment within the figure is read ONCE through the streaming reader of
//! bsv-rs 0.5 (0.5.0 at least) (`transaction::verify_stream`), the scripts
//! run: every unproven transaction's inputs are executed against the parent
//! outputs the BEEF carries, and an Atomic subject is held to its rule. A
//! refusal of the bytes names the offset and the reader's kind. This crate
//! carries no count bound.
//!
//! ## What the words map to (0.5.0)
//!
//! | core | adapter | a host answers |
//! |---|---|---|
//! | `Verified { satoshis }` | `Ok(satoshis)` | serve |
//! | `NoHeaderService` | `Err(NoHeaderService)` | 500 `ERR_SERVER_MISCONFIGURED`: a misconfiguration, fix the deployment |
//! | `Unverifiable { reason }`, `reason.is_server_side()` (`HeaderLookupFailed`) | `Err(Unverifiable { reason })`, warning logged | 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept: retry the SAME payment later |
//! | `Unverifiable { reason }`, `reason.is_size_decline()` (`SizeNotJudged`) | `Err(Unverifiable { reason })`, one `payment.not_judged` line logged | 413 `ERR_PAYMENT_SIZE` with [`PaymentVerifyError::size_decline_body`]: NOT JUDGED, longer than the most this host reads of a payment, no verdict on the payment |
//! | `Unverifiable { reason }`, `reason.is_work_decline()` (`WorkNotJudged`) | `Err(Unverifiable { reason })`, one `payment.not_judged` line logged | 422 [`ERR_PAYMENT_WORK`]: NOT JUDGED at this host's work bound, no verdict on the payment |
//! | `Unverifiable { reason }`, `reason.is_memory_decline()` (`MemoryNotJudged`) | `Err(Unverifiable { reason })`, one `payment.not_judged` line logged | 422 `ERR_PAYMENT_MEMORY` with [`PaymentVerifyError::memory_decline_body`]: NOT JUDGED at this host's memory bound, no verdict on the payment |
//! | `Unverifiable { reason }`, `SubjectNotLast` (no Atomic prefix, and an unproven entry spends the transaction written last) | `Err(Unverifiable { reason })` | 400 `ERR_SUBJECT_NOT_LAST` with [`PaymentVerifyError::subject_not_last_body`]: the door's own answer, the quote kept: write the payment last |
//! | `Unverifiable { reason }`, `SubjectNotDetermined` (no Atomic prefix, and the reader cannot tell whether another entry spends the transaction written last: it is also written earlier) | `Err(Unverifiable { reason })` | 400 [`ERR_SUBJECT_NOT_DETERMINED`], the door's own answer, the quote kept: write each transaction once with the payment last, or name the payment with an Atomic prefix |
//! | `Unverifiable { reason }`, the payer's (`InvalidBeef`, `SpendRefused`, `NoProof`, `OutputMissing`, `NoTransaction`, `MalformedTransaction`, `KeyDerivation` of the sender's key) | `Err(Unverifiable { reason })` | 400 `ERR_PAYMENT_INVALID`, the quote kept: send another payment |
//! | `Underpaid { paid, required }` | `Err(Underpaid { satoshis: paid, required })` | 400 `ERR_PAYMENT_INVALID`, the quote kept |
//! | `WrongScript { expected, actual }` | `Err(WrongScript { expected, actual })` | 400 `ERR_PAYMENT_INVALID`, the quote kept |
//! | `RootMismatch { height, root }` | `Err(RootMismatch { height, root })` | 400 `ERR_PAYMENT_INVALID`: a fraud signal |
//! | `PaymentFault::KeyDerivation` (the SERVER's key) | `Err(KeyDerivation)` | 500: the host's own fault |
//!
//! [`PaymentVerifyError::is_server_side`] is the one predicate a host needs
//! for the 503 row: `true` for `Unverifiable` with a server-side reason and
//! for nothing else (`NoHeaderService` is a misconfiguration, 500, not a
//! transient 503).
//!
//! **A header lookup the service cannot answer fails closed (0.4.0).** Once
//! a header service is named, a lookup it cannot answer (unreachable, HTTP
//! error, unparseable body, height not yet indexed) leaves the root
//! unchecked, and an unchecked root is not evidence: the core answers
//! `Unverifiable` with `HeaderLookupFailed { height }` (the lowest such
//! height) and [`accept_verdict`] refuses it. 0.3.x accepted that case with a
//! logged warning; the rule adopted on 2026-10-08 ended that. The refusal is
//! the server's condition, not the client's fault: render it 503-class, keep
//! the quote, and let the client retry the same payment once the service
//! answers.
//!
//! **A missing proof is the payer's (0.5.0, ruled 2026-10-09).** A BEEF that
//! carries no BUMP, a transaction whose input names a parent the BEEF does
//! not carry, a transaction with no input (invalid bytes to the reader since
//! bsv-rs 0.4.1, `InvalidBeef` with the kind `NoInputs` at its leading byte;
//! 0.5.0 on 0.4.0 refused that shape as `NoProof`): the server never
//! fetches a missing proof; the refusal names the transaction whose proof is
//! absent, and the host answers 400 with the quote kept. A spend the script
//! interpreter refuses (`SpendRefused`) is the payer's too. Hosts that want
//! the words themselves call the core (or [`verify_brc29_payment_verdict`])
//! and match them; none of the six may be served on but `Verified`, except
//! the named opt-out's own `Unverifiable` through
//! [`verify_brc29_payment_structural_only`].
//!
//! ## A script this host declines memory for: not judged
//!
//! Every verifying door holds each script it runs to a per-stack memory
//! budget ([`DEFAULT_STACK_MEMORY_LIMIT`] unless the host names another). A
//! script the host declines memory for under it is NOT JUDGED: the bound is
//! this host's, not a rule of the chain, and the answer is no verdict on the
//! payment. The core names it [`UnverifiableReason::MemoryNotJudged`], with
//! the unproven transaction whose script was running (the payment itself or
//! one of its ancestors; bsv-rs runs no script of a transaction that carries
//! its own merkle path) and its input (hashed and read from the payer's own
//! bytes), the resource (`Stack`, `AltStack`, `ElementSize`) and the budget
//! in force. This adapter answers it 422 [`ERR_PAYMENT_MEMORY`] with the
//! JSON body of [`PaymentVerifyError::memory_decline_body`] (`code`,
//! `description`, `resource`, `budget`, `txid`, `input`), whose description
//! is one sentence:
//!
//! > Not judged: this host declined memory for the script of input {input}
//! > of transaction {txid}, an unproven transaction in this payment's BEEF
//! > (the payment itself or one of its ancestors). This host's memory bound
//! > is {budget} bytes per stack: a bound of this host, not a rule of the
//! > chain, and no verdict on the payment. Present this payment again once
//! > transaction {txid} has its proof, or pay with other coins.
//!
//! The two ways out, the free one first: present the same payment again once
//! that transaction has its proof, or pay with other coins. It is never a 5xx
//! and never served. Each door logs one line per such
//! decline (`payment.not_judged code=ERR_PAYMENT_MEMORY resource=... txid=...
//! input=... payer=<the sender's public identity key>`), for a host to count
//! them. The reference verifier runs under no such ceiling and names no
//! budget here. A decline under a WORK bound the host names is not judged
//! as well: `WorkNotJudged`, 422 [`ERR_PAYMENT_WORK`], one `payment.not_judged`
//! line (`code=ERR_PAYMENT_WORK resource=Work`).
//!
//! ## A payment longer than this host reads: not judged
//!
//! Every verifying door reads at most [`DEFAULT_PAYMENT_BYTES_LIMIT`] bytes
//! of a payment, measured on the decoded transaction, unless the host names
//! another figure ([`verify_brc29_payment_budgeted_with_limits`],
//! [`verify_brc29_payment_source_with_limits`]). A door that takes a slice
//! compares its length before any reader is built; a door that takes a
//! source (the multipart transport's [`PaymentTransaction`](crate::middleware::multipart::PaymentTransaction)
//! among them) counts the bytes as it pulls them, stops once it holds one
//! byte past the figure, and hands no reader a byte of a payment past it. A
//! longer payment is NOT JUDGED: the core's
//! [`UnverifiableReason::SizeNotJudged`] (`size`, where the door knows it,
//! and `budget`), answered 413 [`ERR_PAYMENT_SIZE`] with the JSON body of
//! [`PaymentVerifyError::size_decline_body`] (`code`, `description`,
//! `budget`, and `size` where the door knows it), whose description is one
//! sentence:
//!
//! > Not judged: this payment is {size} bytes, and this host reads at most
//! > {budget} bytes of a payment: a bound of this host, not a rule of the
//! > chain, and no verdict on the payment. Pay with other coins. If this
//! > payment's size is unconfirmed ancestry, it will be smaller after the
//! > next block.
//!
//! (With the size not known: "this payment is more than {budget} bytes, the
//! most this host reads of a payment".) A Worker's isolate is
//! memory-limited, and a door bounds what it reads. An ordinary payment is
//! about a kilobyte (in 727 real payments the median was 1.2 KB and the
//! largest 434 KB); a host that must read a larger payment names its figure. It is
//! never a 5xx and never served. Each door logs one
//! line per such decline (`payment.not_judged code=ERR_PAYMENT_SIZE
//! resource=Size size=<bytes or none> budget=<bytes> payer=<the sender's
//! public identity key>`), for a host to count them.
//!
//! The reference's payment middleware (bsv-blockchain/ts-stack 57c5f13,
//! `packages/middleware/payment-express-middleware`) names a figure for a
//! payment carried in the body, 4 MiB of payment JSON by default
//! (`src/index.ts:368`), refuses a larger part with 413 and the code
//! `ERR_MALFORMED_PAYMENT`, and leaves a header-carried payment's size to
//! the HTTP server. The status here matches the reference's (413). The code
//! differs on purpose: [`ERR_PAYMENT_SIZE`], because the payment is not
//! judged, so it is not malformed. The default here is lower than the
//! reference's.
//!
//! The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.
//!
//! ## Header service: required
//!
//! This crate ships **no** header service of its own, and it never skips SPV
//! silently. `header_url` must name your own ChainTracks-compatible service
//! (for example a ChainTracks deployment you run). `None`, an empty string,
//! [`DEFAULT_CHAINTRACKS_URL`], any other `.invalid` host, a value without
//! an `http://` / `https://` scheme, or a value whose host the gate cannot
//! classify as a real hostname is refused with
//! [`PaymentVerifyError::NoHeaderService`] BEFORE anything else is checked, so
//! a misconfigured deployment rejects every payment loudly instead of
//! accepting unverified ones. The host is normalised (lowercased, trailing
//! dot stripped) before the placeholder comparison, and spellings that would
//! need a URL parser to decode or rewrite (percent-encoding, backslashes,
//! userinfo, whitespace, non-ASCII) are refused rather than guessed at, so
//! no spelling of the placeholder reaches DNS and surfaces as a lookup error
//! instead of as the misconfiguration it is. Adopters that
//! truly have no header service opt out *by name* with
//! [`verify_brc29_payment_structural_only`].
//!
//! | `header_url` | outcome |
//! |---|---|
//! | `None`, `Some("")`, whitespace only | `Err(NoHeaderService)` |
//! | the `.invalid` placeholder (trailing slash or dot or not, any case), any `.invalid` host | `Err(NoHeaderService)` |
//! | no `http://` / `https://` scheme, no host | `Err(NoHeaderService)` |
//! | userinfo (`@`), `%`, `\`, whitespace, control or non-ASCII characters, a non-numeric port, a label that is not a hostname | `Err(NoHeaderService)` |
//! | service unreachable, HTTP error, unparseable answer, height not indexed | `Err(Unverifiable { reason: HeaderLookupFailed { height, .. } })`, warning logged (fail-closed; 503-class, the quote kept) |
//! | the header at that height carries a different root | `Err(RootMismatch)` (fail-closed) |
//! | the header carries the proof's root | `Ok(satoshis)` |
//!
//! The configuration gate (`resolve_header_service`) is a pure function,
//! pinned by table tests; the per-root decision is the core's
//! (`bsv_middleware_core::spv::decide_root`), pinned there.
//!
//! ## Relation to the payment middleware
//!
//! [`process_payment_with_storage`](crate::process_payment_with_storage)
//! verifies the derivation-prefix HMAC, runs the core's output check
//! (`bsv_middleware_core::verify_payment_output`: script and amount, 0.3.8)
//! on output 0 and decides its words in one match of its own
//! (`middleware::payment`; a server-side `Unverifiable` there is `503
//! ERR_HEADER_SERVICE_UNAVAILABLE` with the quote kept, a payer-side one
//! `400 ERR_INVALID_PAYMENT` with the quote kept), consumes the prefix
//! once, and hands the transaction to the wallet storage
//! server. The storage server's
//! `internalizeAction` checks neither the script nor the amount (the
//! reference keeps the script check in its signer, which is not on this
//! path), so the middleware's check is the only one on it. The middleware
//! does not run the reader or SPV. The full [`verify_brc29_payment`] is
//! for callers that run their **own** payment flow (a custom 402 handler, a
//! pre-charge + refund model, a non-wallet settlement path) and want, locally
//! and before any remote call, an output that pays this server's derived key,
//! carrying at least the quoted satoshis, inside a valid, spendable, proven
//! BEEF.

use std::future::Future;

use bsv_middleware_core::{
    HeaderService, LookupFn, MerkleRoot, PaymentFault, PaymentVerdict, ServiceError,
    UnverifiableReason, VerifiedPayment,
};
use serde::Deserialize;

/// The per-stack memory budget every verifying function of this adapter
/// holds a payment's scripts to unless the host names another: 1,000,000
/// bytes, well under the 8,000,000 that bsv-rs advisory GHSA-7vx5-cf5p-5c48
/// names as the ceiling for a 128 MB Workers isolate (a sixteenth of its
/// memory), since a Worker holds the request and its own state beside the
/// verifier. The core's constant, re-exported.
pub use bsv_middleware_core::DEFAULT_STACK_MEMORY_LIMIT;

/// The code of the one answer to a script this host declines memory for
/// (HTTP 422): not judged, never a verdict on the payment
/// ([`PaymentVerifyError::response_class`], [`PaymentVerifyError::memory_decline_body`]).
pub const ERR_PAYMENT_MEMORY: &str = "ERR_PAYMENT_MEMORY";

/// The code of a script this host declined work for under its work bound
/// (`WorkNotJudged`): not judged, 422, the host's own answer.
pub const ERR_PAYMENT_WORK: &str = "ERR_PAYMENT_WORK";

/// The most every verifying function of this adapter reads of a payment
/// unless the host names another figure: 614,400 bytes (600 KiB) of the
/// payment itself, measured on the decoded transaction (the BEEF or
/// transaction as bytes, never the length of the header's value or the
/// multipart part that carried them).
/// A longer payment is refused before it is parsed or verified,
/// [`UnverifiableReason::SizeNotJudged`], answered 413 [`ERR_PAYMENT_SIZE`].
/// A Worker's isolate is memory-limited, and a door bounds what it reads.
/// The core's constant, re-exported.
///
/// The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.
pub use bsv_middleware_core::DEFAULT_PAYMENT_BYTES_LIMIT;

/// The code of the one answer to a payment longer than the most this host
/// reads of a payment (HTTP 413): not judged, never a verdict on the payment
/// ([`PaymentVerifyError::response_class`], [`PaymentVerifyError::size_decline_body`]).
pub const ERR_PAYMENT_SIZE: &str = "ERR_PAYMENT_SIZE";

/// The code of the door's own answer to a payment BEEF with no Atomic prefix
/// whose transaction written last is spent by an unproven entry of the same BEEF
/// (HTTP 400, [`UnverifiableReason::SubjectNotLast`]): the door judges the
/// transaction written last, and the payment is one no unproven entry spends
/// ([`PaymentVerifyError::response_class`], [`PaymentVerifyError::subject_not_last_body`]).
pub const ERR_SUBJECT_NOT_LAST: &str = "ERR_SUBJECT_NOT_LAST";

/// The code of the door's own answer to a payment BEEF with no Atomic prefix
/// for which the reader cannot tell whether another entry spends the
/// transaction written last (HTTP 400,
/// [`UnverifiableReason::SubjectNotDetermined`]): never accepted; the payer
/// writes each transaction once with the payment last, or names the payment
/// with an Atomic prefix ([`PaymentVerifyError::response_class`]).
pub const ERR_SUBJECT_NOT_DETERMINED: &str = "ERR_SUBJECT_NOT_DETERMINED";

/// Placeholder header-service base URL: **never a working default.**
///
/// `.invalid` is a reserved top-level domain (RFC 2606) that never resolves.
/// [`verify_brc29_payment`] refuses this value, and every other `.invalid`
/// host, with [`PaymentVerifyError::NoHeaderService`]; the constant exists so
/// a configuration that was never filled in reads as such. Point `header_url`
/// at your own service, one that answers
/// `GET {base}/findHeaderHexForHeight?height={h}` with
/// `{"status":"success","value":{"merkleRoot":"<hex>", ...}}`.
pub const DEFAULT_CHAINTRACKS_URL: &str = "https://chaintracks.invalid";

/// Errors from BRC-29 payment verification.
///
/// Every variant means: reject without internalizing, and no refund is owed
/// (no funds were accepted). Most are the payer's, a 400-class answer with
/// the quote kept. Two are the SERVER's own: [`NoHeaderService`](Self::NoHeaderService)
/// (no usable `header_url`) and a [`KeyDerivation`](Self::KeyDerivation)
/// error naming the server key, which are 500-class (fix the deployment).
/// One is the server's transient condition: [`Unverifiable`](Self::Unverifiable)
/// with a server-side reason ([`is_server_side`](Self::is_server_side)), the
/// header service could not answer, 503-class: nothing charged, the quote
/// kept, the client retries the same payment later.
///
/// Since 0.4.0 this is the adapter's rendering of the core's
/// [`PaymentVerdict`] and [`PaymentFault`] (see the module docs for the
/// mapping). 0.5.0 (breaking): `Unverifiable` carries the core's
/// [`UnverifiableReason`] in place of `{ satoshis, reason: String }`, and the
/// 0.3 variants `BadTransaction`, `MissingOutput` and `BadBeef` are gone: a
/// payer's bytes are an `Unverifiable` reason now (`MalformedTransaction`,
/// `OutputMissing`, `InvalidBeef`, `SpendRefused`, `NoProof`), every one of
/// them payer-side. A host's match: `NoHeaderService` and the server's
/// `KeyDerivation` 500 (the host's own, as is `Source`), `Unverifiable` with
/// `is_server_side()` 503, `Unverifiable` with `is_size_decline()` 413
/// [`ERR_PAYMENT_SIZE`] (not judged: longer than this host reads),
/// `Unverifiable` with `is_memory_decline()` 422
/// [`ERR_PAYMENT_MEMORY`] (not judged at this host's memory bound), everything
/// else 400 (the payer's, quote kept).
#[derive(Debug)]
pub enum PaymentVerifyError {
    /// The output's locking script does not pay the server's derived key.
    WrongScript { expected: String, actual: String },
    /// The output pays the right key but less than the quoted price.
    Underpaid { satoshis: u64, required: u64 },
    /// The SERVER's key does not derive (an invalid server private key, or a
    /// derivation the wallet refused): the host's own fault, 500-class.
    /// Through [`expected_brc29_locking_script`] (the bare helper) either
    /// key's failure is this error; through the verifiers a sender key that
    /// does not derive is `Unverifiable` with
    /// [`UnverifiableReason::KeyDerivation`], the payer's.
    KeyDerivation(String),
    /// A merkle root in the proof does NOT match the block header at that
    /// height: a fraud signal, never an outage.
    RootMismatch { height: u32, root: String },
    /// No usable header service was configured (`header_url` was `None`,
    /// empty, the `.invalid` placeholder, or not an `http(s)://` URL), so SPV
    /// cannot run. Fail-closed: a deployment misconfiguration, never a silent
    /// skip. Pass your own header service, or opt out of SPV by name with
    /// [`verify_brc29_payment_structural_only`].
    NoHeaderService,
    /// Invalid PAYMENT_WORK_LIMIT: the host's own 500 ERR_SERVER_MISCONFIGURED.
    BadWorkLimit { value: String },
    /// The payment cannot be verified; `reason` says what and whose side.
    /// Server-side ([`UnverifiableReason::is_server_side`], the header
    /// service could not answer at `HeaderLookupFailed.height`): fail-closed
    /// since 0.4.0, 503-class (`ERR_HEADER_SERVICE_UNAVAILABLE`), the quote
    /// kept, the client retries the same payment once the service answers.
    /// Payer-side (invalid BEEF bytes, a spend the interpreter refused, no
    /// proof, no such output, no transaction, a sender key that does not
    /// derive): 400-class, the quote kept, the client sends another payment.
    /// Not judged ([`UnverifiableReason::MemoryNotJudged`], a script this
    /// host declined memory for, [`is_memory_decline`](Self::is_memory_decline)):
    /// 422 [`ERR_PAYMENT_MEMORY`], no verdict on the payment. Not judged
    /// ([`UnverifiableReason::SizeNotJudged`], a payment longer than this
    /// host reads, [`is_size_decline`](Self::is_size_decline)): 413
    /// [`ERR_PAYMENT_SIZE`], no verdict on the payment.
    Unverifiable { reason: UnverifiableReason },
    /// The payment's byte source failed while it was being read: never for
    /// bytes in hand (the 0.5.0 functions take a slice); the arm a host that
    /// streams a body will meet.
    Source(String),
}

impl PaymentVerifyError {
    /// HTTP status and public class for a signed refusal; the quote stays intact.
    pub fn response_class(&self) -> (u16, &'static str) {
        match self {
            Self::NoHeaderService
            | Self::BadWorkLimit { .. }
            | Self::KeyDerivation(_)
            | Self::Source(_) => (500, "ERR_SERVER_MISCONFIGURED"),
            Self::Unverifiable { reason } if reason.is_server_side() => {
                (503, "ERR_HEADER_SERVICE_UNAVAILABLE")
            }
            Self::Unverifiable { reason } if reason.is_memory_decline() => {
                (422, ERR_PAYMENT_MEMORY)
            }
            Self::Unverifiable { reason } if reason.is_work_decline() => (422, ERR_PAYMENT_WORK),
            Self::Unverifiable { reason } if reason.is_size_decline() => (413, ERR_PAYMENT_SIZE),
            Self::Unverifiable {
                reason: UnverifiableReason::SubjectNotLast { .. },
            } => (400, ERR_SUBJECT_NOT_LAST),
            Self::Unverifiable {
                reason: UnverifiableReason::SubjectNotDetermined { .. },
            } => (400, ERR_SUBJECT_NOT_DETERMINED),
            Self::Unverifiable { .. }
            | Self::WrongScript { .. }
            | Self::Underpaid { .. }
            | Self::RootMismatch { .. } => (400, "ERR_PAYMENT_INVALID"),
        }
    }

    /// `true` when the server, not the payment, is why the payment was
    /// refused for the moment: [`Unverifiable`](Self::Unverifiable) with a
    /// server-side reason (the header service could not answer). Render it
    /// 503 with the quote kept. `false` for every other variant,
    /// [`NoHeaderService`](Self::NoHeaderService) included: that one is a
    /// misconfiguration, the host's 500, not a transient condition.
    pub fn is_server_side(&self) -> bool {
        matches!(self, PaymentVerifyError::Unverifiable { reason } if reason.is_server_side())
    }

    /// `true` for [`Unverifiable`](Self::Unverifiable) with
    /// [`UnverifiableReason::MemoryNotJudged`]: this host declined memory for
    /// a script, which was not judged. Answered 422 [`ERR_PAYMENT_MEMORY`]
    /// with [`memory_decline_body`](Self::memory_decline_body).
    pub fn is_memory_decline(&self) -> bool {
        matches!(self, PaymentVerifyError::Unverifiable { reason } if reason.is_memory_decline())
    }

    /// The JSON body of the 422 [`ERR_PAYMENT_MEMORY`] answer, for a memory
    /// decline alone (`None` for every other error): `code`, `description`,
    /// `resource`, `budget` (the budget in force at the door, bytes),
    /// `txid` (the unproven transaction whose script was running: the
    /// payment itself or one of its ancestors) and `input` (its input).
    ///
    /// The description is the reason's text, one sentence: "Not judged: this
    /// host declined memory for the script of input {input} of transaction
    /// {txid}, an unproven transaction in this payment's BEEF (the payment
    /// itself or one of its ancestors). This host's memory bound is {budget}
    /// bytes per stack: a bound of this host, not a rule of the chain, and no
    /// verdict on the payment. Present this payment again once transaction
    /// {txid} has its proof, or pay with other coins." (With the input not
    /// known, "for a script of transaction {txid}".) The ways out, the free
    /// one first: the same payment once `txid` has its proof, or other coins.
    ///
    /// A host that maps [`PaymentVerifyError`] to a response itself answers
    /// this body only once it has an arm for it before its catch-all:
    ///
    /// ```rust,ignore
    /// e if e.is_memory_decline() => (422, e.memory_decline_body().unwrap()),
    /// ```
    pub fn memory_decline_body(&self) -> Option<serde_json::Value> {
        let PaymentVerifyError::Unverifiable { reason } = self else {
            return None;
        };
        let UnverifiableReason::MemoryNotJudged {
            txid,
            input,
            resource,
            budget,
            ..
        } = reason
        else {
            return None;
        };
        Some(serde_json::json!({
            "code": ERR_PAYMENT_MEMORY,
            "description": reason.to_string(),
            "resource": resource,
            "budget": budget,
            "txid": txid,
            "input": input,
        }))
    }

    /// `true` for [`Unverifiable`](Self::Unverifiable) with
    /// [`UnverifiableReason::SizeNotJudged`]: the payment is longer than the
    /// most this host reads of a payment, and was not judged. Answered 413
    /// [`ERR_PAYMENT_SIZE`] with [`size_decline_body`](Self::size_decline_body).
    pub fn is_size_decline(&self) -> bool {
        matches!(self, PaymentVerifyError::Unverifiable { reason } if reason.is_size_decline())
    }

    /// The JSON body of the 413 [`ERR_PAYMENT_SIZE`] answer, for a size
    /// decline alone (`None` for every other error): `code`, `description`,
    /// `budget` (the most the door reads of a payment, bytes) and `size`
    /// (the payment's bytes where the door knows them, else absent).
    ///
    /// The description is the reason's text, one sentence: "Not judged: this
    /// payment is {size} bytes, and this host reads at most {budget} bytes of
    /// a payment: a bound of this host, not a rule of the chain, and no
    /// verdict on the payment. Pay with other coins. If this payment's size
    /// is unconfirmed ancestry, it will be smaller after the next block."
    /// (With the size not known: "this payment is more than {budget} bytes,
    /// the most this host reads of a payment".)
    ///
    /// A host that maps [`PaymentVerifyError`] to a response itself answers
    /// this body only once it has an arm for it before its catch-all:
    ///
    /// ```rust,ignore
    /// e if e.is_size_decline() => (413, e.size_decline_body().unwrap()),
    /// ```
    pub fn size_decline_body(&self) -> Option<serde_json::Value> {
        let PaymentVerifyError::Unverifiable { reason } = self else {
            return None;
        };
        size_decline_json(reason)
    }

    /// The JSON body of the 400 [`ERR_SUBJECT_NOT_LAST`] answer, for
    /// [`UnverifiableReason::SubjectNotLast`] alone (`None` for every other
    /// error): `status`, `code`, `description`, `last` (the transaction
    /// written last) and `spentBy` (an entry that spends it), display hex.
    ///
    /// The description is the reason's text: "This door judges the
    /// transaction written last: write the payment last. The transaction
    /// written last is {last}; {spentBy}, written before it, spends it."
    ///
    /// A host that maps [`PaymentVerifyError`] to a response itself answers
    /// this body once it has an arm for it before its catch-all:
    ///
    /// ```rust,ignore
    /// e if e.subject_not_last_body().is_some() => (400, e.subject_not_last_body().unwrap()),
    /// ```
    pub fn subject_not_last_body(&self) -> Option<serde_json::Value> {
        let PaymentVerifyError::Unverifiable { reason } = self else {
            return None;
        };
        subject_not_last_json(reason)
    }
}

/// The 400 body of the door's own answer to a BEEF with no Atomic prefix
/// whose transaction written last an unproven entry spends (`None` for every
/// other reason), the verifier's one shape.
pub(crate) fn subject_not_last_json(reason: &UnverifiableReason) -> Option<serde_json::Value> {
    let UnverifiableReason::SubjectNotLast { last, spent_by } = reason else {
        return None;
    };
    Some(serde_json::json!({
        "status": "error",
        "code": ERR_SUBJECT_NOT_LAST,
        "description": reason.to_string(),
        "last": last,
        "spentBy": spent_by,
    }))
}

/// The 413 body of a size decline (`None` for every other reason), one
/// shape at every door, the middleware's header door included.
pub(crate) fn size_decline_json(reason: &UnverifiableReason) -> Option<serde_json::Value> {
    let UnverifiableReason::SizeNotJudged { size, budget } = reason else {
        return None;
    };
    let mut body = serde_json::json!({
        "code": ERR_PAYMENT_SIZE,
        "description": reason.to_string(),
        "budget": budget,
    });
    if let Some(size) = size {
        body["size"] = serde_json::json!(size);
    }
    Some(body)
}

/// The one line a "not judged" decline leaves at the door, for a host to
/// count: for a memory decline the code, the resource, the transaction and
/// input whose script passed the bound; for a size decline the code, the
/// resource `Size`, the payment's bytes (or `none`) and the budget; and the
/// payer's public identity key. `None` for every other reason.
pub(crate) fn not_judged_line(reason: &UnverifiableReason, payer: &str) -> Option<String> {
    if let UnverifiableReason::SizeNotJudged { size, budget } = reason {
        let size = size.map_or_else(|| "none".to_string(), |s| s.to_string());
        return Some(format!(
            "payment.not_judged code={ERR_PAYMENT_SIZE} resource=Size size={size} budget={budget} payer={payer}"
        ));
    }
    if let UnverifiableReason::WorkNotJudged { txid, input, .. } = reason {
        let input = input.map_or_else(|| "none".to_string(), |i| i.to_string());
        return Some(format!(
            "payment.not_judged code={ERR_PAYMENT_WORK} resource=Work txid={txid} input={input} payer={payer}"
        ));
    }
    let UnverifiableReason::MemoryNotJudged {
        txid,
        input,
        resource,
        ..
    } = reason
    else {
        return None;
    };
    let input = input.map_or_else(|| "none".to_string(), |i| i.to_string());
    Some(format!(
        "payment.not_judged code={ERR_PAYMENT_MEMORY} resource={resource} txid={txid} input={input} payer={payer}"
    ))
}

/// Logs [`not_judged_line`] for a memory or size decline: one line per
/// decline, at the door that holds the payer's identity key.
fn note_not_judged(verdict: &PaymentVerdict, payer: &str) {
    if let PaymentVerdict::Unverifiable { reason } = verdict {
        if let Some(line) = not_judged_line(reason, payer) {
            warn_log(&line);
        }
    }
}

impl std::fmt::Display for PaymentVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PaymentVerifyError::WrongScript { expected, actual } => write!(
                f,
                "Payment output does not pay this server's BRC-29 derived key (expected script {}, got {})",
                expected, actual
            ),
            PaymentVerifyError::Underpaid {
                satoshis,
                required,
            } => write!(
                f,
                "Payment output carries {} satoshis but {} are required",
                satoshis, required
            ),
            PaymentVerifyError::KeyDerivation(msg) => {
                write!(f, "Key derivation failed: {}", msg)
            }
            PaymentVerifyError::RootMismatch { height, root } => write!(
                f,
                "Payment merkle root {} at height {} does not match the block header",
                root, height
            ),
            PaymentVerifyError::BadWorkLimit { value } => write!(f, "Invalid PAYMENT_WORK_LIMIT {value:?}: expected a positive decimal u64"),
            PaymentVerifyError::NoHeaderService => write!(
                f,
                "No header service configured for SPV: pass your own ChainTracks-compatible base URL as header_url, or opt out by name with verify_brc29_payment_structural_only"
            ),
            PaymentVerifyError::Unverifiable { reason } if reason.is_server_side() => write!(
                f,
                "Payment not verified: {}. Refused until the header service answers; nothing was charged and the quote is unchanged, retry the same payment",
                reason
            ),
            PaymentVerifyError::Unverifiable { reason } => {
                write!(f, "Payment not verified: {}", reason)
            }
            PaymentVerifyError::Source(msg) => {
                write!(f, "The payment's byte source failed: {}", msg)
            }
        }
    }
}

impl std::error::Error for PaymentVerifyError {}

/// The core's faults, variant for variant: the host's own.
impl From<PaymentFault> for PaymentVerifyError {
    fn from(fault: PaymentFault) -> Self {
        match fault {
            PaymentFault::KeyDerivation(m) => PaymentVerifyError::KeyDerivation(m),
            PaymentFault::Source(m) => PaymentVerifyError::Source(m),
            // `PaymentFault` is non-exhaustive: a fault the core adds later is
            // still the host's own, rendered by its text.
            other => PaymentVerifyError::KeyDerivation(other.to_string()),
        }
    }
}

/// The one visible match that collapses the core's words to this adapter's
/// 0.3 result: `Verified` is `Ok(satoshis)`, the only `Ok`; every other word
/// is the same-named `Err`. `Unverifiable` is
/// [`PaymentVerifyError::Unverifiable`] with the reason, logged as a warning
/// when it is the server's side (a root that could not be checked is
/// refused, **fail-closed**, 0.4.0; the host renders it 503-class with the
/// quote kept) and as the payer's refusal otherwise (400-class). No path
/// through this function serves with a root unchecked; the named opt-out
/// [`verify_brc29_payment_structural_only`] does not use it for its own
/// `Unverifiable`.
pub fn accept_verdict(verdict: PaymentVerdict) -> std::result::Result<u64, PaymentVerifyError> {
    match verdict {
        PaymentVerdict::Verified { satoshis } => Ok(satoshis),
        PaymentVerdict::Unverifiable { reason } => {
            if reason.is_server_side() {
                warn_log(&format!(
                    "[payment_verify] SPV refused, root unchecked (not served): {}",
                    reason
                ));
            }
            Err(PaymentVerifyError::Unverifiable { reason })
        }
        PaymentVerdict::Underpaid { paid, required } => Err(PaymentVerifyError::Underpaid {
            satoshis: paid,
            required,
        }),
        PaymentVerdict::WrongScript { expected, actual } => {
            Err(PaymentVerifyError::WrongScript { expected, actual })
        }
        PaymentVerdict::NoHeaderService => Err(PaymentVerifyError::NoHeaderService),
        PaymentVerdict::RootMismatch { height, root } => {
            Err(PaymentVerifyError::RootMismatch { height, root })
        }
    }
}

// ─── Header-service configuration (pure) ────────────────────────────

/// The normalised host of an `http://` / `https://` base URL, or `None` when
/// the value cannot be classified as such a URL naming a real host.
///
/// This is deliberately stricter than a WHATWG URL parse. The gate compares
/// the host against the `.invalid` placeholder, so any spelling that a URL
/// parser would decode or rewrite into a different host than this function
/// sees could slip past that comparison and surface at lookup time as a
/// service error (`Unverifiable`, a retryable 503) instead of the
/// misconfiguration it is (`NoHeaderService`, a 500 to fix) (a trailing-dot
/// FQDN, a percent-encoded dot, a backslash before an `@`).
/// The rule is therefore: normalise what can be normalised, refuse what
/// would need decoding, and never guess. After the scheme:
///
/// - the authority is the text up to the first `/`, `?` or `#`;
/// - the whole value must be free of `\`, whitespace and control characters;
/// - the authority must be ASCII and carry no `@` (userinfo: the Fetch
///   standard rejects URL credentials, so an `@` can only be a trick) and
///   no `%` (the gate does not decode, so it accepts nothing that needs it);
/// - the host is either a bracketed IPv6 literal that `Ipv6Addr` parses, or
///   dot-separated labels of ASCII letters, digits and hyphens (no hyphen at
///   a label's ends), with one optional trailing dot (the FQDN marker);
/// - an optional `:port` is a run of decimal digits that fits in 16 bits.
///
/// The host comes back lowercased, without the port, with the trailing dot
/// stripped and an IPv6 literal unbracketed, so the `.invalid` test sees one
/// spelling of each host.
fn header_service_host(base: &str) -> Option<String> {
    if base
        .chars()
        .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (scheme, rest) = base.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || !authority.is_ascii() || authority.contains(['@', '%']) {
        return None;
    }
    let (host, port_suffix) = match authority.strip_prefix('[') {
        Some(after_bracket) => {
            let (literal, after) = after_bracket.split_once(']')?;
            literal.parse::<std::net::Ipv6Addr>().ok()?;
            (literal, after)
        }
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    match port_suffix.strip_prefix(':') {
        Some(port) => {
            if port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().is_err()
            {
                return None;
            }
        }
        None if port_suffix.is_empty() => {}
        None => return None,
    }
    let host = host.to_ascii_lowercase();
    if authority.starts_with('[') {
        return Some(host);
    }
    let name = host.strip_suffix('.').unwrap_or(&host);
    let label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if name.is_empty() || !name.split('.').all(label_ok) {
        return None;
    }
    Some(name.to_string())
}

/// The pure configuration gate: the base URL SPV will query, or
/// [`PaymentVerifyError::NoHeaderService`].
///
/// Trims surrounding whitespace and trailing slashes, then refuses `None`,
/// the empty string, anything [`header_service_host`] cannot classify as an
/// `http://` / `https://` URL naming a real host (no scheme, no host,
/// userinfo, percent-encoding, backslashes, whitespace, a port that is not a
/// number, labels that are not a hostname), and any host that normalises
/// (lowercased, trailing dot stripped) to the reserved `.invalid` TLD, which
/// covers [`DEFAULT_CHAINTRACKS_URL`] in any case, with or without a trailing
/// slash or dot. The normalisation runs BEFORE the placeholder comparison, so
/// no spelling of the placeholder reaches DNS. A real but wrong host is NOT
/// caught here: that surfaces as a service error at lookup time and is
/// refused as `Unverifiable` (see the module docs).
fn resolve_header_service(
    header_url: Option<&str>,
) -> std::result::Result<&str, PaymentVerifyError> {
    let base = header_url
        .map(str::trim)
        .unwrap_or("")
        .trim_end_matches('/');
    if base.is_empty() {
        return Err(PaymentVerifyError::NoHeaderService);
    }
    let host = header_service_host(base).ok_or(PaymentVerifyError::NoHeaderService)?;
    if host == "invalid" || host.ends_with(".invalid") {
        return Err(PaymentVerifyError::NoHeaderService);
    }
    Ok(base)
}

// ─── The URL-configured header service ──────────────────────────────

/// `{"status":"success","value":{...}}`
#[derive(Deserialize)]
struct ChainTracksApiResponse {
    status: String,
    value: Option<ChainTracksHeader>,
}

/// Handles both camelCase (`merkleRoot`) and lowercase (`merkleroot`) forms.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChainTracksHeader {
    merkle_root: Option<String>,
    merkleroot: Option<String>,
}

/// Pure half of the header lookup: the merkle root carried by a
/// `findHeaderHexForHeight` response body, or why it cannot be read.
fn parse_header_response(body: &str, height: u32) -> std::result::Result<String, String> {
    let api: ChainTracksApiResponse =
        serde_json::from_str(body).map_err(|e| format!("parse response: {}", e))?;
    if api.status != "success" {
        return Err(format!(
            "header service status '{}' at height {}",
            api.status, height
        ));
    }
    let header = api
        .value
        .ok_or_else(|| format!("no header at height {}", height))?;
    header
        .merkle_root
        .or(header.merkleroot)
        .ok_or_else(|| "response missing merkleRoot".to_string())
}

/// The network half of the header lookup: the merkle root the header service
/// reports for the block at `height`, or why it could not answer.
async fn fetch_header_root(base_url: &str, height: u32) -> std::result::Result<String, String> {
    let base = base_url.trim_end_matches('/');
    let url = format!("{}/findHeaderHexForHeight?height={}", base, height);
    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Get);
    let request =
        worker::Request::new_with_init(&url, &init).map_err(|e| format!("request build: {}", e))?;
    let mut response = worker::Fetch::Request(request)
        .send()
        .await
        .map_err(|e| format!("fetch height {}: {}", height, e))?;
    let status = response.status_code();
    if status >= 400 {
        return Err(format!(
            "header service HTTP {} at height {}",
            status, height
        ));
    }
    let body = response
        .text()
        .await
        .map_err(|e| format!("read response: {}", e))?;
    parse_header_response(&body, height)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MiningHeader {
    height: u32,
    time: u32,
    hash: String,
    previous_hash: String,
}

async fn fetch_chaintracks(base: &str, route: &str) -> Result<serde_json::Value, ServiceError> {
    let url = format!("{base}/{route}");
    let request = worker::Request::new(&url, worker::Method::Get)
        .map_err(|e| ServiceError::new(e.to_string()))?;
    let mut response = worker::Fetch::Request(request)
        .send()
        .await
        .map_err(|e| ServiceError::new(e.to_string()))?;
    if response.status_code() != 200 {
        return Err(ServiceError::new(format!(
            "header service HTTP {} for {route}",
            response.status_code()
        )));
    }
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|e| ServiceError::new(e.to_string()))?;
    if value["status"] != "success" {
        return Err(ServiceError::new("header service did not answer success"));
    }
    Ok(value["value"].clone())
}

// SV node chainparams.cpp: main/test CSVHeight and GENESIS_ACTIVATION constants.
// https://github.com/bitcoin-sv/bitcoin-sv/blob/master/src/chainparams.cpp
fn network_heights(chain: &str) -> Result<(u32, u32), ServiceError> {
    match chain {
        "main" => Ok((620_538, 419_328)),
        "test" => Ok((1_344_302, 770_112)),
        _ => Err(ServiceError::new(
            "unsupported mining network; supply an explicit HeaderService tip",
        )),
    }
}

fn mining_header(value: serde_json::Value) -> Result<MiningHeader, ServiceError> {
    serde_json::from_value(value).map_err(|e| ServiceError::new(format!("mining header: {e}")))
}

async fn fetch_mining_tip(
    base: &str,
) -> Result<Option<bsv_middleware_core::ChainTip>, ServiceError> {
    mining_tip_from(|route| async move { fetch_chaintracks(base, &route).await }).await
}

async fn mining_tip_from<F, Fut>(
    fetch: F,
) -> Result<Option<bsv_middleware_core::ChainTip>, ServiceError>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value, ServiceError>>,
{
    let tip = mining_header(fetch("findChainTipHeaderHex".into()).await?)?;
    let network = fetch("getChain".into()).await?;
    let (genesis_height, csv_height) = network_heights(
        network
            .as_str()
            .ok_or_else(|| ServiceError::new("missing network"))?,
    )?;
    let mut times = vec![tip.time];
    let mut height = tip.height;
    let mut parent = tip.previous_hash;
    // Follow this tip's actual ancestry, rather than mixing heights across a reorg.
    for _ in 0..10 {
        if height == 0 {
            break;
        }
        if parent.len() != 64 || !parent.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ServiceError::new("invalid parent hash"));
        }
        let header =
            mining_header(fetch(format!("findHeaderHexForBlockHash?hash={parent}")).await?)?;
        if header.height != height - 1 || !header.hash.eq_ignore_ascii_case(&parent) {
            return Err(ServiceError::new("inconsistent tip ancestry"));
        }
        times.push(header.time);
        height = header.height;
        parent = header.previous_hash;
    }
    times.sort_unstable();
    Ok(Some(
        bsv_middleware_core::ChainTip::new(tip.height, times[times.len() / 2])
            .with_genesis_height(genesis_height)
            .with_csv_height(csv_height),
    ))
}
/// The core's [`HeaderService`] over a ChainTracks-compatible base URL,
/// fetched with Workers `fetch`: `GET {base}/findHeaderHexForHeight?height={h}`.
///
/// Built only through [`UrlHeaderService::resolve`], which is the 0.3.6
/// configuration gate: a value the gate refuses (see the module docs) is
/// `Err(NoHeaderService)`, so no unclassifiable URL ever becomes a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlHeaderService {
    base_url: String,
}

impl UrlHeaderService {
    /// The gate: a header service for `header_url`, or
    /// [`PaymentVerifyError::NoHeaderService`] for every shape of "no
    /// service" (`None`, blank, the `.invalid` placeholder in any spelling, no
    /// `http(s)://` scheme, a host the gate cannot classify).
    pub fn resolve(header_url: Option<&str>) -> std::result::Result<Self, PaymentVerifyError> {
        let base = resolve_header_service(header_url)?;
        Ok(Self {
            base_url: base.to_string(),
        })
    }

    /// The base URL SPV queries: trimmed, without trailing slashes.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl HeaderService for UrlHeaderService {
    async fn mining_tip(&self) -> Result<Option<bsv_middleware_core::ChainTip>, ServiceError> {
        fetch_mining_tip(&self.base_url).await
    }

    async fn merkle_root(
        &self,
        height: u32,
    ) -> std::result::Result<Option<MerkleRoot>, ServiceError> {
        fetch_header_root(&self.base_url, height)
            .await
            .map(|root| Some(MerkleRoot::new(root)))
            .map_err(ServiceError::new)
    }
}

/// Logs through the Workers console on wasm32; a no-op under native tests.
fn warn_log(message: &str) {
    #[cfg(target_arch = "wasm32")]
    worker::console_warn!("{}", message);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = message;
}

// ─── The 0.3 functions over the core ────────────────────────────────

/// Compute the P2PKH locking script (hex) the sender must have paid for a
/// BRC-29 payment to (`server_key`, `sender_identity_key`, prefix, suffix)
/// (`bsv_middleware_core::brc29::expected_locking_script`). A bare helper
/// with no verdict to answer in: either key that does not parse is
/// [`PaymentVerifyError::KeyDerivation`] here.
pub fn expected_brc29_locking_script(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
) -> std::result::Result<String, PaymentVerifyError> {
    Ok(bsv_middleware_core::expected_locking_script(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
    )?)
}

/// Verify that output `output_index` of the BEEF-encoded payment transaction
/// pays the server's BRC-29 derived key at least `required_satoshis`
/// (`bsv_middleware_core::brc29::verify_payment_output`, rendered through
/// [`accept_verdict`]): the output check alone, offline, no reader, no proof,
/// no header service. Bytes that are no BEEF, a BEEF without the named
/// output and a sender key that does not derive are payer-side
/// `Unverifiable` errors; a payment longer than [`DEFAULT_PAYMENT_BYTES_LIMIT`]
/// is [`UnverifiableReason::SizeNotJudged`] (413 [`ERR_PAYMENT_SIZE`]) before
/// it is parsed.
///
/// Call this AFTER nonce/quote verification and BEFORE `internalizeAction`.
/// Returns the actual satoshis carried by the output on success.
pub fn verify_brc29_payment_output(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
) -> std::result::Result<u64, PaymentVerifyError> {
    let verdict = bsv_middleware_core::verify_payment_output(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
    )?;
    note_not_judged(&verdict, sender_identity_key);
    accept_verdict(verdict)
}

/// The core's verdict on a payment through `service`
/// (`bsv_middleware_core::verify_brc29_payment`), for hosts that render the
/// words themselves instead of taking this adapter's [`accept_verdict`]
/// rendering. No word is accepted on the host's behalf: `Unverifiable` is
/// always a refusal (503-class when `reason.is_server_side()`, the quote
/// kept; 400-class otherwise). `None` is `NoHeaderService`.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_verdict<H: HeaderService + ?Sized>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
) -> std::result::Result<PaymentVerdict, PaymentVerifyError> {
    let verdict = bsv_middleware_core::verify_brc29_payment(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        service,
        None,
    )
    .await?;
    note_not_judged(&verdict, sender_identity_key);
    Ok(verdict)
}

/// [`verify_brc29_payment`] with the header lookup supplied by the caller
/// instead of a `header_url`: the reader, the output, the proof, then SPV
/// through `lookup`.
///
/// `lookup(height)` is your header service: `Ok(merkle_root_hex)` for the
/// block at `height` (compared case-insensitively; a different root is
/// [`PaymentVerifyError::RootMismatch`], fail-closed) or `Err(reason)` when it
/// cannot answer ([`PaymentVerifyError::Unverifiable`] with
/// `HeaderLookupFailed`, fail-closed as well: the payment is refused with
/// the reason, 503-class at the host, the quote kept). There is no
/// configuration gate here, since there is no URL to check; a lookup that
/// always errors refuses every proven payment, so a host with no header
/// service must opt out by name with
/// [`verify_brc29_payment_structural_only`] instead. For a service binding,
/// a cached header store, or a conformance runner
/// (`conformance/brc29-payment-vectors.json`) that answers from a fixture.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_with_header_lookup<F, Fut>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    lookup: F,
) -> std::result::Result<u64, PaymentVerifyError>
where
    F: Fn(u32) -> Fut,
    Fut: Future<Output = std::result::Result<String, String>>,
{
    let service = LookupFn(|height| {
        let answer = lookup(height);
        async move {
            answer
                .await
                .map(|root| Some(MerkleRoot::new(root)))
                .map_err(ServiceError::new)
        }
    });
    let verdict = verify_brc29_payment_verdict(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        Some(&service),
    )
    .await?;
    accept_verdict(verdict)
}

/// Full pre-service payment verification: pays-us-correctly **and**
/// real-and-confirmable. Call this AFTER nonce/quote verification and BEFORE
/// `internalizeAction`; on `Ok` the payment is safe to internalize and serve,
/// on `Err` reject without serving (no funds accepted, so no refund is owed).
///
/// Runs, in order (the core's
/// [`verify_brc29_payment`](bsv_middleware_core::verify_brc29_payment)):
///   0. configuration gate: `header_url` must name a header service (below).
///   1. the bytes are a valid BEEF by the streaming reader, the scripts run
///      (every unproven transaction spends the parent outputs the BEEF
///      carries; an Atomic subject is the tip of its ancestry);
///   2. the subject's output `output_index` pays the server's derived key at
///      least `required_satoshis` (script before amount);
///   3. a proof is present (no BUMP, or an unproven transaction with no
///      input, is `NoProof`: the payer's);
///   4. each merkle root, lowest height first, matches the block header the
///      service answers.
///
/// **`header_url` is required.** Pass the base URL of your own
/// ChainTracks-compatible header service (for example a ChainTracks deployment
/// you run). `None`, `Some("")`, [`DEFAULT_CHAINTRACKS_URL`], any `.invalid`
/// host (in any case, with or without a trailing dot), a value without an
/// `http(s)://` scheme, or a value whose host cannot be classified as a real
/// hostname (userinfo, percent-encoding, backslashes, whitespace) returns
/// [`PaymentVerifyError::NoHeaderService`] before any other check: fail-closed,
/// never a silent skip. Once a service is named, a lookup it cannot answer
/// (unreachable, HTTP error, unparseable answer, height not indexed) is
/// [`PaymentVerifyError::Unverifiable`] with a server-side reason:
/// fail-closed since 0.4.0, refused with the reason, for the host to answer
/// 503-class with the quote kept so the client retries once the service
/// answers; a root that differs from the header is
/// [`PaymentVerifyError::RootMismatch`]. Adopters with no header service opt
/// out of SPV by name with [`verify_brc29_payment_structural_only`].
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
) -> std::result::Result<u64, PaymentVerifyError> {
    verify_brc29_payment_verified(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        header_url,
    )
    .await
    .map(|verified| verified.satoshis)
}

/// [`verify_brc29_payment`] with the subject's txid beside the amount
/// ([`VerifiedPayment`]): the txid the reader hashed while the bytes passed,
/// so a host records and internalizes without parsing the BEEF a second
/// time. Same arguments, same gate, same refusals.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_verified(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    // 0. No header service, no verdict: the gate classifies the URL, and the
    //    core refuses `None` before any other work, so a misconfigured
    //    deployment never looks like one that verifies.
    let service = UrlHeaderService::resolve(header_url).ok();
    match bsv_middleware_core::verify_brc29_payment_verified(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        service.as_ref(),
        None,
    )
    .await?
    {
        Ok(verified) => Ok(verified),
        // The core's refusal side never carries `Verified`; `accept_verdict`
        // renders the five refusal words.
        Err(word) => {
            note_not_judged(&word, sender_identity_key);
            Err(accept_verdict(word).expect_err("the core's refusal side never carries Verified"))
        }
    }
}

/// Full slice verification with an optional work limit per unproven input.
/// Read the host var once with [`crate::env::payment_work_limit`] and pass it here.
/// Every script is held to [`DEFAULT_STACK_MEMORY_LIMIT`] bytes per stack;
/// a host names another with [`verify_brc29_payment_budgeted_with_memory_limit`].
/// A payment longer than [`DEFAULT_PAYMENT_BYTES_LIMIT`] is refused before
/// any reader is built ([`verify_brc29_payment_budgeted_with_limits`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_budgeted(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_budgeted_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        None,
        None,
    )
    .await
}

/// Full source verification, including multipart base64 decoded in bounded chunks.
/// Every script is held to [`DEFAULT_STACK_MEMORY_LIMIT`] bytes per stack,
/// and the source is read no further than [`DEFAULT_PAYMENT_BYTES_LIMIT`]
/// plus one byte ([`verify_brc29_payment_source_with_limits`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_source<S: bsv_middleware_core::AsyncByteSource>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_source_with_memory_limit(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_budgeted`] with the per-stack memory budget named
/// by the host, for a host that needs another figure: `Some(n)` holds every script to `n` bytes per stack; `None`
/// means [`DEFAULT_STACK_MEMORY_LIMIT`], never bsv-rs's own default (no
/// budget). A spend declined under the budget is
/// [`PaymentVerifyError::Unverifiable`] with
/// [`UnverifiableReason::MemoryNotJudged`]: not judged at this host's bound,
/// answered 422 [`ERR_PAYMENT_MEMORY`]
/// ([`PaymentVerifyError::memory_decline_body`]). A work-limit decline is
/// [`UnverifiableReason::WorkNotJudged`]: not judged at this host's bound,
/// answered 422 [`ERR_PAYMENT_WORK`] ([`PaymentVerifyError::response_class`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_budgeted_with_memory_limit(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_budgeted_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        memory_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_budgeted_with_memory_limit`] with the most this
/// door reads of a payment named by the host as well, for a host that
/// needs another figure: `Some(n)` reads at most `n` bytes of the payment;
/// `None` means [`DEFAULT_PAYMENT_BYTES_LIMIT`]. The slice's length is
/// known: a longer payment is [`PaymentVerifyError::Unverifiable`] with
/// [`UnverifiableReason::SizeNotJudged`] (its `size` the slice's length)
/// before any reader is built, answered 413 [`ERR_PAYMENT_SIZE`]
/// ([`PaymentVerifyError::size_decline_body`]), one `payment.not_judged`
/// line logged. A misconfigured `header_url` is still `NoHeaderService`
/// first. `memory_limit` is the per-stack budget, as in
/// [`verify_brc29_payment_budgeted_with_memory_limit`].
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_budgeted_with_limits(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
    payment_bytes_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    let budget = payment_bytes_limit.unwrap_or(DEFAULT_PAYMENT_BYTES_LIMIT);
    if tx_bytes.len() > budget && UrlHeaderService::resolve(header_url).is_ok() {
        let word = PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SizeNotJudged {
                size: Some(tx_bytes.len() as u64),
                budget: budget as u64,
            },
        };
        note_not_judged(&word, sender_identity_key);
        return Err(accept_verdict(word).expect_err("a size decline is a refusal"));
    }
    verify_brc29_payment_source_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        &mut bsv_middleware_core::SliceSource::new(tx_bytes),
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        memory_limit,
        Some(budget),
    )
    .await
}

/// [`verify_brc29_payment_source`] with the per-stack memory budget named by
/// the host; `None` means [`DEFAULT_STACK_MEMORY_LIMIT`] (see
/// [`verify_brc29_payment_budgeted_with_memory_limit`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_source_with_memory_limit<
    S: bsv_middleware_core::AsyncByteSource,
>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_source_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        memory_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_source_with_memory_limit`] with the most this door
/// reads of a payment named by the host as well: `Some(n)` reads at most `n`
/// bytes of the payment; `None` means [`DEFAULT_PAYMENT_BYTES_LIMIT`]. The
/// source is read no further than the figure plus one byte, counted as the
/// bytes are pulled; a longer payment is
/// [`PaymentVerifyError::Unverifiable`] with
/// [`UnverifiableReason::SizeNotJudged`] (`size` absent: the door read no
/// further) before any transaction is parsed, answered 413
/// [`ERR_PAYMENT_SIZE`] ([`PaymentVerifyError::size_decline_body`]), one
/// `payment.not_judged` line logged. For the multipart transport the source
/// is the payment part alone ([`PaymentPart::transaction`](crate::middleware::multipart::PaymentPart::transaction)):
/// the request's other parts keep whatever the host allows.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_source_with_limits<S: bsv_middleware_core::AsyncByteSource>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
    payment_bytes_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    let service = UrlHeaderService::resolve(header_url).ok();
    match bsv_middleware_core::verify_brc29_payment_stream_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        service.as_ref(),
        work_limit,
        memory_limit,
        payment_bytes_limit,
    )
    .await?
    {
        Ok(verified) => Ok(verified),
        Err(word) => {
            note_not_judged(&word, sender_identity_key);
            Err(accept_verdict(word).expect_err("refusal never carries Verified"))
        }
    }
}

/// [`verify_brc29_payment`] **without SPV**: the BEEF's structure by the
/// streaming reader (no script is run), the output, the proof's presence;
/// the merkle roots in the proof are NOT checked against block headers.
///
/// **Opt-in, by name, for adopters that have no header service.** Prefer
/// [`verify_brc29_payment`] with your own header service: a structurally
/// valid BEEF only proves its merkle paths compute *some* root, so a forged
/// parent transaction with a made-up proof passes this function and is caught
/// only by whatever your broadcast or internalize step does later. Callers
/// that serve before those steps are exposed to that forgery.
///
/// This is the ONE function in this crate that answers `Ok` with merkle
/// roots unchecked, and only because the caller named it: the core answers
/// the skip as `Unverifiable` with
/// [`UnverifiableReason::RootsUnchecked`] so it stays visible in the word,
/// and this function (not [`accept_verdict`], which refuses that word) serves
/// it with a warning logged. Every other word is [`accept_verdict`]'s
/// same-named `Err`: invalid bytes, a wrong or short output and a missing
/// proof are refused here as well, and a payment longer than
/// [`DEFAULT_PAYMENT_BYTES_LIMIT`] is [`UnverifiableReason::SizeNotJudged`]
/// (413 [`ERR_PAYMENT_SIZE`]) before any reader is built.
pub fn verify_brc29_payment_structural_only(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
) -> std::result::Result<u64, PaymentVerifyError> {
    match bsv_middleware_core::verify_brc29_payment_structural_only(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
    )? {
        verdict if verdict.is_size_decline() => {
            note_not_judged(&verdict, sender_identity_key);
            accept_verdict(verdict)
        }
        // The skip the caller asked for by name: served, and said so.
        PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::RootsUnchecked { satoshis, roots },
        } => {
            warn_log(&format!(
                "[payment_verify] structural-only (named opt-out): serving {} satoshis with {} merkle root(s) unchecked",
                satoshis, roots
            ));
            Ok(satoshis)
        }
        verdict => accept_verdict(verdict),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_middleware_core::BRC29_PROTOCOL_ID;
    use bsv_sdk::primitives::hash::hash160;
    use bsv_sdk::primitives::{PrivateKey, PublicKey};
    use bsv_sdk::script::{LockingScript, UnlockingScript};
    use bsv_sdk::transaction::{
        Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
    };
    use bsv_sdk::wallet::{Counterparty, GetPublicKeyArgs, ProtoWallet, Protocol, SecurityLevel};
    use std::cell::RefCell;

    const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";

    /// A real-looking (non-`.invalid`) base URL for tests that must never
    /// reach the network: they fail before SPV, or inject their lookup.
    const HEADERS_URL: &str = "https://headers.example";

    /// Block height of the one-leaf proof in [`beef_with_proven_payment`].
    const PROOF_HEIGHT: u32 = 850_000;
    const OP_TRUE: &[u8] = &[0x51];

    fn sender_identity() -> String {
        let sender_priv = PrivateKey::from_hex(SENDER_KEY).unwrap();
        ProtoWallet::new(Some(sender_priv)).identity_key().to_hex()
    }

    fn payment_tx(script_hex: &str, satoshis: u64) -> Transaction {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            source_txid: Some(bsv_sdk::Txid::from_hex(&"11".repeat(32)).unwrap()),
            source_output_index: 0,
            ..Default::default()
        })
        .unwrap();
        tx.add_output(TransactionOutput {
            satoshis: Some(satoshis),
            locking_script: LockingScript::from_hex(script_hex).unwrap(),
            change: false,
        })
        .unwrap();
        tx
    }

    /// A BEEF holding ONE transaction that spends an output this BEEF does not
    /// carry and pays `satoshis` to `script_hex`. `from_beef` resolves it (the
    /// output is readable), while the reader refuses it (its input names an
    /// element the BEEF does not carry).
    fn beef_with_unproven_payment(script_hex: &str, satoshis: u64) -> Vec<u8> {
        let mut beef = Beef::new();
        beef.merge_transaction(payment_tx(script_hex, satoshis));
        beef.to_binary().unwrap()
    }

    /// A BEEF holding ONE transaction proven by a one-leaf BUMP at
    /// `PROOF_HEIGHT` (a block of one transaction, whose merkle root IS the
    /// txid), paying `satoshis` to `script_hex`. The reader accepts it and
    /// reports exactly one root, so SPV can be driven by an injected lookup.
    /// Returns the bytes and the txid (= the root the lookup must answer).
    fn beef_with_proven_payment(script_hex: &str, satoshis: u64) -> (Vec<u8>, String) {
        let tx = payment_tx(script_hex, satoshis);
        let txid = tx.txid();
        let bump =
            MerklePath::new(PROOF_HEIGHT, vec![vec![MerklePathLeaf::new_txid(0, txid)]]).unwrap();
        let mut beef = Beef::new();
        beef.merge_bump(bump);
        beef.merge_transaction(tx);
        (beef.to_binary().unwrap(), txid.to_string())
    }

    /// A transaction with no input paying `outputs` (satoshis, script bytes).
    fn rootless(outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = Transaction::new();
        for (satoshis, script) in outputs {
            tx.add_output(TransactionOutput::new(
                *satoshis,
                LockingScript::from_binary(script).unwrap(),
            ))
            .unwrap();
        }
        tx
    }

    /// A transaction spending `parent:0` with an EMPTY unlocking script.
    fn spending(parent: &Transaction, outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = rootless(outputs);
        let mut input = TransactionInput::new(parent.txid(), 0);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.inputs_mut().push(input);
        tx
    }

    /// A BEEF of `txs` in order, the first proven at `PROOF_HEIGHT` when
    /// `proven`; the bytes and the first txid (the root).
    fn beef_of(txs: &[&Transaction], proven: bool) -> (Vec<u8>, String) {
        let mut beef = Beef::new();
        let root = txs[0].txid();
        let bump = proven.then(|| {
            beef.merge_bump(
                MerklePath::new(PROOF_HEIGHT, vec![vec![MerklePathLeaf::new_txid(0, root)]])
                    .unwrap(),
            )
        });
        for (i, tx) in txs.iter().enumerate() {
            beef.merge_raw_tx(tx.to_binary(), bump.filter(|_| i == 0))
                .unwrap();
        }
        (beef.to_binary().unwrap(), root.to_string())
    }

    fn p2pkh(hash: &[u8; 20]) -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(hash);
        s.extend_from_slice(&[0x88, 0xac]);
        s
    }

    fn our_script() -> String {
        expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefix", "suffix").unwrap()
    }

    /// The full verification of `beef` with the header service replaced by
    /// `answer` (the same answer at every height); also returns the heights
    /// the lookup was asked for.
    async fn verify_with(
        beef: &[u8],
        answer: std::result::Result<String, String>,
    ) -> (std::result::Result<u64, PaymentVerifyError>, Vec<u32>) {
        let asked = RefCell::new(Vec::new());
        let result = verify_brc29_payment_with_header_lookup(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            beef,
            0,
            1000,
            |height| {
                asked.borrow_mut().push(height);
                let answer = answer.clone();
                async move { answer }
            },
        )
        .await;
        (result, asked.into_inner())
    }

    /// The full verification of a correct, proven 1000-sat payment.
    async fn verify_proven_with(
        answer: std::result::Result<String, String>,
    ) -> (std::result::Result<u64, PaymentVerifyError>, Vec<u32>) {
        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        verify_with(&beef, answer).await
    }

    fn reason_of(err: &PaymentVerifyError) -> &UnverifiableReason {
        match err {
            PaymentVerifyError::Unverifiable { reason } => reason,
            other => panic!("expected Unverifiable, got {other:?}"),
        }
    }

    /// The script the SENDER computes (their wallet, for_self=false toward the
    /// server) must equal the script the SERVER expects (for_self=true).
    #[test]
    fn test_sender_and_server_derive_same_script() {
        let server_priv = PrivateKey::from_hex(SERVER_KEY).unwrap();
        let server_identity = ProtoWallet::new(Some(server_priv)).identity_key().to_hex();

        let prefix = "dGVzdC1wcmVmaXg=";
        let suffix = "dGVzdC1zdWZmaXg=";

        // Sender-side derivation of the server's receiving key
        let sender_wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SENDER_KEY).unwrap()));
        let derived = sender_wallet
            .get_public_key(GetPublicKeyArgs {
                identity_key: false,
                protocol_id: Some(Protocol::new(
                    SecurityLevel::Counterparty,
                    BRC29_PROTOCOL_ID,
                )),
                key_id: Some(format!("{} {}", prefix, suffix)),
                counterparty: Some(Counterparty::Other(
                    PublicKey::from_hex(&server_identity).unwrap(),
                )),
                for_self: Some(false),
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .unwrap();
        let pkh = hash160(&hex::decode(&derived.public_key).unwrap());
        let sender_script = format!("76a914{}88ac", hex::encode(pkh));

        // Server-side expectation
        let server_script =
            expected_brc29_locking_script(SERVER_KEY, &sender_identity(), prefix, suffix).unwrap();

        assert_eq!(sender_script, server_script);
    }

    #[test]
    fn test_different_nonce_changes_script() {
        let a = expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefixA", "suffix")
            .unwrap();
        let b = expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefixB", "suffix")
            .unwrap();
        assert_ne!(
            a, b,
            "different derivation prefixes must produce different scripts"
        );
    }

    #[test]
    fn test_different_server_changes_script() {
        let a = expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefix", "suffix")
            .unwrap();
        let b = expected_brc29_locking_script(SENDER_KEY, &sender_identity(), "prefix", "suffix")
            .unwrap();
        assert_ne!(a, b, "different server keys must produce different scripts");
    }

    /// The bare helper reports either key as `KeyDerivation`; through the
    /// verifiers the server's key stays `KeyDerivation` (the host's 500) and
    /// the sender's is a payer-side `Unverifiable` (400).
    #[test]
    fn test_invalid_keys_are_key_derivation_errors_and_the_verifier_splits_the_sides() {
        let bad_server =
            expected_brc29_locking_script("zz", &sender_identity(), "prefix", "suffix")
                .unwrap_err();
        assert!(matches!(bad_server, PaymentVerifyError::KeyDerivation(_)));
        let bad_sender =
            expected_brc29_locking_script(SERVER_KEY, "not-a-pubkey", "prefix", "suffix")
                .unwrap_err();
        assert!(matches!(bad_sender, PaymentVerifyError::KeyDerivation(_)));

        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_output(
            "zz",
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::KeyDerivation(_)), "{err}");
        assert!(
            !err.is_server_side(),
            "a misconfiguration, not a transient 503"
        );
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            "not-a-pubkey",
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::KeyDerivation(_)),
            "{err}"
        );
        assert!(!err.is_server_side());
    }

    /// Bytes that are no BEEF are the payer's `MalformedTransaction` through
    /// the output check: never a fault, never server-side.
    #[test]
    fn test_bad_tx_bytes_are_a_payer_side_refusal() {
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::MalformedTransaction(_)),
            "{err}"
        );
        assert!(!err.is_server_side());
    }

    #[test]
    fn test_output_check_accepts_exact_and_over_payment() {
        let script = our_script();
        for paid in [1000u64, 1001, 50_000] {
            let beef = beef_with_unproven_payment(&script, paid);
            let sats = verify_brc29_payment_output(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &beef,
                0,
                1000,
            )
            .unwrap();
            assert_eq!(sats, paid);
        }
    }

    #[test]
    fn test_underpaid_output_rejected() {
        let beef = beef_with_unproven_payment(&our_script(), 999);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            PaymentVerifyError::Underpaid {
                satoshis: 999,
                required: 1000
            }
        ));
    }

    #[test]
    fn test_output_for_another_nonce_or_server_rejected() {
        let other_nonce =
            expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "stale", "suffix")
                .unwrap();
        let beef = beef_with_unproven_payment(&other_nonce, 5000);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::WrongScript { .. }));

        let other_server =
            expected_brc29_locking_script(SENDER_KEY, &sender_identity(), "prefix", "suffix")
                .unwrap();
        let beef = beef_with_unproven_payment(&other_server, 5000);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::WrongScript { .. }));
    }

    /// No output at the named index is the payer's `OutputMissing`.
    #[test]
    fn test_missing_output_index_is_payer_side() {
        let beef = beef_with_unproven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            3,
            1000,
        )
        .unwrap_err();
        assert_eq!(
            *reason_of(&err),
            UnverifiableReason::OutputMissing {
                output_index: 3,
                output_count: 1
            }
        );
    }

    /// The full check: a transaction that pays us correctly but whose BEEF
    /// does not carry the parent its input names is refused by the reader
    /// as invalid bytes (`InputNamesNoElement`, naming the absent
    /// transaction), never reaching the header service, so a bare,
    /// unconfirmable payment cannot buy service. The payer's side.
    #[tokio::test]
    async fn test_unproven_beef_fails_full_verification() {
        let beef = beef_with_unproven_payment(&our_script(), 1000);
        let (err, asked) = verify_with(&beef, Ok("00".repeat(32))).await;
        let err = err.unwrap_err();
        match reason_of(&err) {
            UnverifiableReason::InvalidBeef { kind, reason, .. } => {
                assert_eq!(kind, "InputNamesNoElement");
                assert!(reason.contains(&"11".repeat(32)), "{reason}");
            }
            other => panic!("expected InvalidBeef, got {other:?}"),
        }
        assert!(!err.is_server_side());
        assert!(err.to_string().contains(&"11".repeat(32)), "{err}");
        assert!(asked.is_empty());
    }

    /// Garbage bytes are refused by the reader at offset 0 without a lookup.
    #[tokio::test]
    async fn test_full_verification_bad_bytes_rejected_offline() {
        let err = verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
            Some(HEADERS_URL),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                reason_of(&err),
                UnverifiableReason::InvalidBeef { offset: 0, kind, .. } if kind == "BadVersion"
            ),
            "{err}"
        );
    }

    /// Canonical 0.6.0 reading refuses a non-canonical BUMP count as the
    /// payer's signed 400 and preserves the reason's Display, with no lookup.
    #[tokio::test]
    async fn test_non_canonical_varint_is_payer_side_400_with_reason_display() {
        let parent = spending(&rootless(&[(1, vec![0x52])]), &[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (mut beef, root) = beef_of(&[&parent, &subject], true);
        let (ok, _) = verify_with(&beef, Ok(root.clone())).await;
        assert_eq!(ok.unwrap(), 1000);
        assert_eq!(beef[4], 1);
        beef.splice(4..5, [0xfd, 1, 0]);
        let (err, asked) = verify_with(&beef, Ok(root)).await;
        let err = err.unwrap_err();
        let reason = reason_of(&err);
        assert_eq!(
            *reason,
            UnverifiableReason::InvalidBeef {
                offset: 4,
                kind: "BadVarint".into(),
                reason: "invalid BEEF at byte 4: BadVarint".into(),
            }
        );
        assert!(!err.is_server_side());
        assert_eq!(err.response_class(), (400, "ERR_PAYMENT_INVALID"));
        assert!(err.to_string().contains(&reason.to_string()));
        assert!(asked.is_empty());
    }

    /// The scripts run (0.5.0): a payment spending a proven parent locked to
    /// a key, with no signature, is `SpendRefused`; the lookup is not asked.
    /// 0.4.x checked the structure alone and served it.
    #[tokio::test]
    async fn test_unsigned_spend_is_refused_by_the_reader() {
        let parent = spending(&rootless(&[(1, vec![0x52])]), &[(1000, p2pkh(&[7u8; 20]))]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let (err, asked) = verify_with(&beef, Ok(root)).await;
        let err = err.unwrap_err();
        assert!(
            matches!(
                reason_of(&err),
                UnverifiableReason::SpendRefused { txid, input: Some(0), .. } if *txid == subject.id()
            ),
            "{err}"
        );
        assert!(!err.is_server_side());
        assert!(asked.is_empty());

        // Spendable (the parent is OP_TRUE): verified, one lookup.
        let parent = spending(&rootless(&[(1, vec![0x52])]), &[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let (ok, asked) = verify_with(&beef, Ok(root)).await;
        assert_eq!(ok.unwrap(), 1000);
        assert_eq!(asked, vec![PROOF_HEIGHT]);
    }

    /// No proof is the payer's (ruled 2026-10-09). An unproven transaction
    /// with no input is invalid bytes to the reader since bsv-rs 0.4.1
    /// (bsv-stack-lean #58): `InvalidBeef { kind: "NoInputs" }` at the
    /// transaction's leading byte (7: the version, the two counts, the
    /// has-BUMP byte), the offset in the words, no lookup. 0.5.0 on 0.4.0
    /// refused the same bytes as the door's own `NoProof { txid: parent }`;
    /// that rule stays beneath the reader's in the core, and the word's
    /// class (the payer's, the txid in its words) is pinned in the
    /// `accept_verdict` table below.
    #[tokio::test]
    async fn test_no_proof_is_the_payers_side() {
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, _) = beef_of(&[&parent, &subject], false);
        let (err, asked) = verify_with(&beef, Ok("00".repeat(32))).await;
        let err = err.unwrap_err();
        assert_eq!(
            *reason_of(&err),
            UnverifiableReason::InvalidBeef {
                offset: 7,
                kind: "NoInputs".into(),
                reason: "invalid BEEF at byte 7: NoInputs".into()
            }
        );
        assert!(!err.is_server_side());
        let shown = err.to_string();
        assert!(
            shown.contains("offset 7") && shown.contains("NoInputs"),
            "{shown}"
        );
        assert!(asked.is_empty());
    }

    /// The witness of bsv-stack-lean #58 (the captain ran it on 0.4.0 and
    /// 0.4.1, 2026-10-09): a parent with no input beside a proven stranger
    /// whose BUMP is the only proof in the BEEF, the subject paying us out
    /// of that parent, the stranger's root the header's. Refused, never
    /// served, the payer's side, and the stranger's root is never asked of
    /// the header service. On 0.4.0 the core's tap refused it as `NoProof`
    /// naming the parent; on 0.4.1 the reader refuses it as `NoInputs` at
    /// the parent's leading byte, which is what this asserts.
    #[tokio::test]
    async fn witness_no_input_parent_beside_a_proven_stranger_is_refused() {
        let stranger = spending(&rootless(&[(1, vec![0x52])]), &[(1, vec![0x51])]);
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, root) = beef_of(&[&stranger, &parent, &subject], true);
        let (result, asked) = verify_with(&beef, Ok(root)).await;
        let err = result.unwrap_err();
        println!("witness (adapter): {err}");
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { kind, .. } if kind == "NoInputs"),
            "{err:?}"
        );
        assert!(!err.is_server_side(), "the payer's side");
        assert!(asked.is_empty(), "the stranger's root is never asked");
    }

    #[test]
    fn test_default_header_url_is_a_reserved_placeholder_and_is_refused() {
        assert!(DEFAULT_CHAINTRACKS_URL.ends_with(".invalid"));
        assert!(matches!(
            resolve_header_service(Some(DEFAULT_CHAINTRACKS_URL)),
            Err(PaymentVerifyError::NoHeaderService)
        ));
    }

    /// The configuration gate, as a table: every shape of "no header service"
    /// is `NoHeaderService` (never a lookup error, never a skip), including the
    /// placeholder spellings a URL parser would have decoded or rewritten
    /// into the placeholder after our comparison (the re-review's R1: a
    /// trailing-dot FQDN, a percent-encoded dot, a backslash before an `@`)
    /// and every host form the gate declines to classify; a real base URL
    /// comes back trimmed, without trailing slashes.
    #[test]
    fn test_resolve_header_service_table() {
        let refused: &[Option<&str>] = &[
            // nothing
            None,
            Some(""),
            Some("   "),
            Some("/"),
            // the placeholder, in every spelling
            Some(DEFAULT_CHAINTRACKS_URL),
            Some("https://chaintracks.invalid/"),
            Some("HTTPS://CHAINTRACKS.INVALID"),
            Some("http://CHAINTRACKS.INVALID:443/"),
            Some("HTTPS://Chaintracks.Invalid///"),
            Some("https://invalid"),
            Some("https://invalid."),
            // R1: trailing-dot FQDN, with and without a path
            Some("https://chaintracks.invalid."),
            Some("https://chaintracks.invalid./"),
            Some("https://chaintracks.invalid./v1"),
            Some("HTTPS://CHAINTRACKS.INVALID.:8443/"),
            Some("https://chaintracks.invalid.."),
            // R1: percent-encoding (a URL parser decodes it to the placeholder)
            Some("https://chaintracks%2Einvalid"),
            Some("https://chaintracks%2einvalid/"),
            Some("https://chaintracks.invalid%2F"),
            Some("https://%63haintracks.invalid"),
            // R1: backslash parser differential (WHATWG reads `\` as `/`,
            // so the fetch would have gone to the placeholder)
            Some("https://chaintracks.invalid\\@real.example"),
            Some("https://real.example\\@chaintracks.invalid"),
            Some("https://chaintracks.invalid\\real.example"),
            Some("https:\\\\chaintracks.invalid"),
            Some("https://headers.example\\v1"),
            // userinfo, on the placeholder and on a real host alike
            Some("https://user@chaintracks.invalid"),
            Some("https://user:pw@headers.invalid:8443/v1/"),
            Some("https://user:pw@CHAINTRACKS.invalid:8443/x"),
            Some("https://chaintracks.invalid@real.example"),
            Some("https://user:pw@headers.example"),
            Some("https://@headers.example"),
            Some("https://@"),
            // whitespace and control characters inside the value
            Some("https://chain tracks.invalid"),
            Some("https://chaintracks.invalid\t"),
            Some("https://chaintracks.invalid\n/"),
            Some("https://headers.example/v1 /x"),
            Some("https://headers.example\u{0}"),
            Some("https://headers\u{a0}.example"),
            Some("\0\u{ff}garbage"),
            // non-ASCII (an IDNA mapping could fold it onto the placeholder)
            Some("https://chaintracks\u{ff0e}invalid"),
            Some("https://h\u{e9}aders.example"),
            // no scheme, the wrong scheme, no host
            Some("headers.example"),
            Some("ftp://headers.example"),
            Some("https:/headers.example"),
            Some("https:///headers.example"),
            Some("https://"),
            Some("https://:443"),
            Some("https://[]"),
            Some("https://[::1"),
            Some("https://[::1]x"),
            Some("https://[zz::1]"),
            Some("https://[fe80::1%25eth0]"),
            // a port that is not a port
            Some("https://headers.example:"),
            Some("https://headers.example:abc"),
            Some("https://headers.example:+80"),
            Some("https://headers.example:99999"),
            Some("https://chaintracks.invalid:"),
            // labels that are not a hostname
            Some("https://-headers.example"),
            Some("https://headers-.example"),
            Some("https://headers..example"),
            Some("https://.headers.example"),
            Some("https://headers_svc.example"),
            Some("https://."),
        ];
        for url in refused {
            assert!(
                matches!(
                    resolve_header_service(*url),
                    Err(PaymentVerifyError::NoHeaderService)
                ),
                "{url:?} must be refused as NoHeaderService"
            );
        }

        let accepted = [
            ("https://headers.example", "https://headers.example"),
            ("https://headers.example/", "https://headers.example"),
            (
                "  https://headers.example/v1//  ",
                "https://headers.example/v1",
            ),
            ("HTTPS://Headers.Example", "HTTPS://Headers.Example"),
            ("https://headers.example.", "https://headers.example."),
            (
                "https://headers.example.:8443/v1",
                "https://headers.example.:8443/v1",
            ),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://localhost:3000/", "http://localhost:3000"),
            ("https://[::1]:8080/", "https://[::1]:8080"),
            ("https://[::ffff:10.0.0.1]", "https://[::ffff:10.0.0.1]"),
            ("https://invalid.example", "https://invalid.example"),
            (
                "https://chaintracks.invalid.example.com",
                "https://chaintracks.invalid.example.com",
            ),
            (
                "https://xn--hders-kva.example",
                "https://xn--hders-kva.example",
            ),
            (
                "https://headers.example/v1?x=1",
                "https://headers.example/v1?x=1",
            ),
        ];
        for (url, base) in accepted {
            assert_eq!(resolve_header_service(Some(url)).unwrap(), base, "{url:?}");
        }
    }

    /// The host classifier normalises BEFORE the gate compares: case,
    /// port, trailing dot, brackets and path all fold away, so every spelling
    /// of one host is one string, and the forms it will not classify are
    /// `None` rather than a guess.
    #[test]
    fn test_header_service_host_normalises_before_comparison() {
        let normalised = [
            ("https://chaintracks.invalid", "chaintracks.invalid"),
            ("HTTPS://CHAINTRACKS.INVALID.:8443/x", "chaintracks.invalid"),
            ("http://chaintracks.invalid./", "chaintracks.invalid"),
            ("https://Headers.Example.", "headers.example"),
            ("https://headers.example:443/v1", "headers.example"),
            ("https://[::1]:8080", "::1"),
            ("https://[FE80::1]", "fe80::1"),
            ("http://127.0.0.1", "127.0.0.1"),
            ("https://invalid.", "invalid"),
        ];
        for (url, host) in normalised {
            assert_eq!(header_service_host(url).as_deref(), Some(host), "{url:?}");
        }
        for url in [
            "https://chaintracks%2Einvalid",
            "https://chaintracks.invalid\\@real.example",
            "https://user@headers.example",
            "https://headers.example:",
            "https://headers..example",
            "https://headers.example..",
            "ftp://headers.example",
            "https://",
        ] {
            assert_eq!(header_service_host(url), None, "{url:?}");
        }
    }

    #[test]
    fn test_resource_decline_stays_payer_side_in_the_adapter() {
        for bound in ["work", "memory"] {
            let error = accept_verdict(PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::SpendRefused {
                    offset: 42,
                    txid: "ab".into(),
                    input: Some(3),
                    why: format!("script declined under a {bound} resource bound"),
                },
            })
            .unwrap_err();
            assert!(matches!(error, PaymentVerifyError::Unverifiable { .. }));
            assert!(!error.is_server_side());
            let text = error.to_string();
            assert!(
                text.contains("input 3") && text.contains(bound) && text.contains("declined"),
                "{text}"
            );
            assert!(!text.contains("retry the same payment"), "{text}");
        }
    }

    /// A script this host declines work for under its work bound: the
    /// host's own "not judged", 422 `ERR_PAYMENT_WORK`, one `not_judged`
    /// line; never the payer's 400 `ERR_PAYMENT_INVALID`, never 5xx.
    #[test]
    fn test_a_work_decline_is_the_hosts_not_judged_never_invalid() {
        let reason = UnverifiableReason::WorkNotJudged {
            offset: 42,
            txid: "ab".repeat(32),
            input: Some(3),
            cause: "WorkBudgetExceeded { input: 3, budget: 10, work_done: 4 }".into(),
        };
        let error = accept_verdict(PaymentVerdict::Unverifiable {
            reason: reason.clone(),
        })
        .unwrap_err();
        assert_eq!(error.response_class(), (422, ERR_PAYMENT_WORK));
        assert_eq!(ERR_PAYMENT_WORK, "ERR_PAYMENT_WORK");
        assert!(!error.is_server_side() && !error.is_memory_decline());
        assert_eq!(
            not_judged_line(&reason, "02abc").unwrap(),
            format!(
                "payment.not_judged code=ERR_PAYMENT_WORK resource=Work txid={} input=3 payer=02abc",
                "ab".repeat(32)
            )
        );
        assert!(!error.to_string().to_lowercase().contains("invalid"));
    }

    fn memory_decline(resource: &str, input: Option<u32>) -> PaymentVerifyError {
        accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::MemoryNotJudged {
                offset: 42,
                txid: "ab".repeat(32),
                input,
                resource: resource.into(),
                budget: 1_000_000,
                attempted: 1_000_002,
            },
        })
        .unwrap_err()
    }

    /// A script this host declines memory for: 422 `ERR_PAYMENT_MEMORY`, the
    /// body's six fields, a description with the way out and none of a bad
    /// transaction's words; never 5xx, never served.
    #[test]
    fn test_a_memory_decline_is_422_not_judged_with_its_body() {
        for resource in ["Stack", "AltStack", "ElementSize"] {
            let error = memory_decline(resource, Some(1));
            assert!(error.is_memory_decline() && !error.is_server_side());
            assert_eq!(error.response_class(), (422, "ERR_PAYMENT_MEMORY"));
            let body = error.memory_decline_body().unwrap();
            let description = body["description"].as_str().unwrap().to_string();
            assert_eq!(
                body,
                serde_json::json!({
                    "code": "ERR_PAYMENT_MEMORY",
                    "description": description,
                    "resource": resource,
                    "budget": 1_000_000,
                    "txid": "ab".repeat(32),
                    "input": 1,
                })
            );
            assert_eq!(
                description,
                format!(
                    "Not judged: this host declined memory for the script of input 1 of transaction {t}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 1000000 bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {t} has its proof, or pay with other coins.",
                    t = "ab".repeat(32)
                )
            );
            let lower = format!("{description} {error}").to_lowercase();
            for word in [
                "invalid",
                "bad",
                "malformed",
                "rejected",
                "err_payment_invalid",
            ] {
                assert!(!lower.contains(word), "{word}: {lower}");
            }
        }
        // Every other refusal keeps no body and its answer.
        let refused = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SpendRefused {
                offset: 42,
                txid: "ab".into(),
                input: Some(3),
                why: "Script(\"false\")".into(),
            },
        })
        .unwrap_err();
        // The input not known: "a script of transaction", nothing else moves.
        assert_eq!(
            memory_decline("Stack", None).memory_decline_body().unwrap()["description"],
            format!(
                "Not judged: this host declined memory for a script of transaction {t}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 1000000 bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {t} has its proof, or pay with other coins.",
                t = "ab".repeat(32)
            )
        );
        assert!(!refused.is_memory_decline());
        assert_eq!(refused.memory_decline_body(), None);
        assert_eq!(refused.response_class(), (400, "ERR_PAYMENT_INVALID"));
    }

    /// The count: one line a decline, built here alone.
    #[test]
    fn test_the_not_judged_line_names_code_resource_txid_input_and_payer() {
        let PaymentVerifyError::Unverifiable { reason } = memory_decline("AltStack", Some(1))
        else {
            unreachable!()
        };
        assert_eq!(
            not_judged_line(&reason, "02abc").unwrap(),
            format!(
                "payment.not_judged code=ERR_PAYMENT_MEMORY resource=AltStack txid={} input=1 payer=02abc",
                "ab".repeat(32)
            )
        );
        assert_eq!(
            not_judged_line(&UnverifiableReason::NoProof { txid: "ab".into() }, "02abc"),
            None
        );
    }

    fn size_decline(size: Option<u64>) -> PaymentVerifyError {
        accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SizeNotJudged {
                size,
                budget: DEFAULT_PAYMENT_BYTES_LIMIT as u64,
            },
        })
        .unwrap_err()
    }

    /// The door's own answer to a BEEF with no Atomic prefix whose
    /// transaction written last another entry spends: 400
    /// `ERR_SUBJECT_NOT_LAST`, its body, payer-side, never served.
    #[test]
    fn test_a_last_transaction_another_entry_spends_is_400_err_subject_not_last() {
        let error = PaymentVerifyError::Unverifiable {
            reason: UnverifiableReason::SubjectNotLast {
                last: "ab".into(),
                spent_by: "cd".into(),
            },
        };
        assert!(!error.is_server_side() && !error.is_size_decline() && !error.is_memory_decline());
        assert_eq!(error.response_class(), (400, ERR_SUBJECT_NOT_LAST));
        assert_eq!(error.size_decline_body(), None);
        assert_eq!(
            error.subject_not_last_body().unwrap(),
            serde_json::json!({
                "status": "error",
                "code": "ERR_SUBJECT_NOT_LAST",
                "description": "This door judges the transaction written last: write the payment last. The transaction written last is ab; cd, written before it, spends it.",
                "last": "ab",
                "spentBy": "cd",
            })
        );
        assert_eq!(size_decline(Some(614_401)).subject_not_last_body(), None);
    }

    /// The door's own answer to a BEEF with no Atomic prefix for which the
    /// reader cannot tell whether another entry spends the transaction
    /// written last: 400 `ERR_SUBJECT_NOT_DETERMINED`, its body, payer-side,
    /// never served.
    #[test]
    fn test_a_last_transaction_the_reader_cannot_judge_is_400_err_subject_not_determined() {
        let reason = UnverifiableReason::SubjectNotDetermined {
            last: "ab".into(),
            reason: "RepeatedLastEntry".into(),
        };
        let error = PaymentVerifyError::Unverifiable {
            reason: reason.clone(),
        };
        assert!(!error.is_server_side() && !error.is_size_decline() && !error.is_memory_decline());
        assert_eq!(error.response_class(), (400, ERR_SUBJECT_NOT_DETERMINED));
        assert_eq!(error.subject_not_last_body(), None);
        assert_eq!(
            reason.to_string(),
            "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: ab, written last, is also written before it. Write each transaction once with the payment last, or name the payment with an Atomic prefix."
        );
    }

    /// A payment longer than this host reads: 413 `ERR_PAYMENT_SIZE`, the
    /// body's fields, the pinned sentence; never 5xx, never served; its log
    /// line; and a host's own match answers it with one arm before its
    /// catch-all, beside the memory arm.
    #[test]
    fn test_a_size_decline_is_413_not_judged_with_its_body() {
        let error = size_decline(Some(614_401));
        assert!(error.is_size_decline() && !error.is_memory_decline() && !error.is_server_side());
        assert_eq!(error.response_class(), (413, "ERR_PAYMENT_SIZE"));
        assert_eq!(error.memory_decline_body(), None);
        assert_eq!(
            error.size_decline_body().unwrap(),
            serde_json::json!({
                "code": "ERR_PAYMENT_SIZE",
                "description": "Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.",
                "budget": 614_400,
                "size": 614_401,
            })
        );
        assert_eq!(
            size_decline(None).size_decline_body().unwrap(),
            serde_json::json!({
                "code": "ERR_PAYMENT_SIZE",
                "description": "Not judged: this payment is more than 614400 bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.",
                "budget": 614_400,
            })
        );
        let PaymentVerifyError::Unverifiable { reason } = &error else {
            unreachable!()
        };
        assert_eq!(
            not_judged_line(reason, "02abc").unwrap(),
            "payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=614401 budget=614400 payer=02abc"
        );
        let PaymentVerifyError::Unverifiable { reason } = size_decline(None) else {
            unreachable!()
        };
        assert_eq!(
            not_judged_line(&reason, "02abc").unwrap(),
            "payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=none budget=614400 payer=02abc"
        );
        // The host's own match: the size arm beside the memory arm, before
        // the catch-all.
        let host = |e: &PaymentVerifyError| match e {
            e if e.is_server_side() => (503, serde_json::Value::Null),
            e if e.is_memory_decline() => (422, e.memory_decline_body().unwrap()),
            e if e.is_size_decline() => (413, e.size_decline_body().unwrap()),
            _ => (400, serde_json::Value::Null),
        };
        assert_eq!(host(&error), (413, error.size_decline_body().unwrap()));
        assert_eq!(host(&memory_decline("Stack", Some(1))).0, 422);
        assert!(!memory_decline("Stack", Some(1)).is_size_decline());
        assert_eq!(memory_decline("Stack", Some(1)).size_decline_body(), None);
    }

    /// The one visible match, as a table: every core word lands on its 0.3
    /// result; `Verified` is the only `Ok`, and every `Unverifiable` is
    /// refused (fail-closed) as the same-named `Err` carrying the reason, so
    /// no host serves on a root that was not checked or a proof that is
    /// absent. `is_server_side` is true for the header lookup alone.
    #[test]
    fn test_accept_verdict_table() {
        assert_eq!(
            accept_verdict(PaymentVerdict::Verified { satoshis: 7 }).unwrap(),
            7
        );
        let refused = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::HeaderLookupFailed {
                height: 9,
                reason: "HTTP 503".into(),
            },
        })
        .unwrap_err();
        assert!(
            refused.is_server_side(),
            "fail-closed, the server's side: {refused:?}"
        );
        let text = refused.to_string();
        assert!(
            text.contains("not verified")
                && text.contains("height 9")
                && text.contains("HTTP 503")
                && text.contains("retry the same payment"),
            "{text}"
        );
        let payer = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::NoProof { txid: "ab".into() },
        })
        .unwrap_err();
        assert!(!payer.is_server_side(), "{payer:?}");
        assert!(payer.to_string().contains("ab"), "{payer}");
        let opted = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::RootsUnchecked {
                satoshis: 5,
                roots: 1,
            },
        });
        assert!(
            opted.is_err(),
            "accept_verdict never serves the opt-out's word; only the named function does"
        );
        assert!(matches!(
            accept_verdict(PaymentVerdict::Underpaid {
                paid: 5,
                required: 10
            }),
            Err(PaymentVerifyError::Underpaid {
                satoshis: 5,
                required: 10
            })
        ));
        assert!(matches!(
            accept_verdict(PaymentVerdict::WrongScript {
                expected: "a".into(),
                actual: "b".into()
            }),
            Err(PaymentVerifyError::WrongScript { expected, actual }) if expected == "a" && actual == "b"
        ));
        assert!(matches!(
            accept_verdict(PaymentVerdict::NoHeaderService),
            Err(PaymentVerifyError::NoHeaderService)
        ));
        assert!(
            !PaymentVerifyError::NoHeaderService.is_server_side(),
            "a misconfiguration is the host's 500, not a 503"
        );
        assert!(matches!(
            accept_verdict(PaymentVerdict::RootMismatch {
                height: 4,
                root: "r".into()
            }),
            Err(PaymentVerifyError::RootMismatch { height: 4, root }) if root == "r"
        ));
    }

    /// The core's faults land on the same-named errors, message intact.
    #[test]
    fn test_fault_mapping_table() {
        let faults = [
            PaymentFault::KeyDerivation("k".into()),
            PaymentFault::Source("s".into()),
        ];
        for fault in faults {
            let text = fault.to_string();
            let err = PaymentVerifyError::from(fault.clone());
            let same_variant = match (&fault, &err) {
                (PaymentFault::KeyDerivation(a), PaymentVerifyError::KeyDerivation(b)) => a == b,
                (PaymentFault::Source(a), PaymentVerifyError::Source(b)) => a == b,
                _ => false,
            };
            assert!(same_variant, "{fault:?} -> {err:?}");
            assert!(!err.is_server_side());
            let _ = text;
        }
    }

    /// The URL service is built only through the gate, and keeps the trimmed
    /// base the gate resolved.
    #[test]
    fn test_url_header_service_is_gated() {
        let service = UrlHeaderService::resolve(Some("  https://headers.example/v1/ ")).unwrap();
        assert_eq!(service.base_url(), "https://headers.example/v1");
        assert!(matches!(
            UrlHeaderService::resolve(Some(DEFAULT_CHAINTRACKS_URL)),
            Err(PaymentVerifyError::NoHeaderService)
        ));
        assert!(matches!(
            UrlHeaderService::resolve(None),
            Err(PaymentVerifyError::NoHeaderService)
        ));
    }

    /// End to end on a correct, proven payment with the header service
    /// injected: the lookup is asked exactly once, at the proof's height; a
    /// matching header accepts, a different one is `RootMismatch` naming the
    /// height and root, and a service error is refused as `Unverifiable`
    /// with `HeaderLookupFailed` at that height (fail-closed, server-side).
    #[tokio::test]
    async fn test_full_verification_spv_outcomes_table() {
        let (_, txid) = beef_with_proven_payment(&our_script(), 1000);

        let (ok, asked) = verify_proven_with(Ok(txid.clone())).await;
        assert_eq!(ok.unwrap(), 1000);
        assert_eq!(asked, vec![PROOF_HEIGHT]);

        let (ok, _) = verify_proven_with(Ok(txid.to_ascii_uppercase())).await;
        assert_eq!(ok.unwrap(), 1000, "root compare is case-insensitive");

        let (err, asked) = verify_proven_with(Ok("00".repeat(32))).await;
        let err = err.unwrap_err();
        assert!(
            matches!(&err, PaymentVerifyError::RootMismatch { height, root }
                if *height == PROOF_HEIGHT && *root == txid),
            "{err}"
        );
        assert_eq!(asked, vec![PROOF_HEIGHT]);

        let (refused, asked) = verify_proven_with(Err("fetch height: timeout".to_string())).await;
        let refused = refused.unwrap_err();
        assert_eq!(
            *reason_of(&refused),
            UnverifiableReason::HeaderLookupFailed {
                height: PROOF_HEIGHT,
                reason: "fetch height: timeout".into()
            },
            "a service error fails closed on the server's side"
        );
        assert!(refused.is_server_side());
        assert_eq!(asked, vec![PROOF_HEIGHT]);
    }

    /// The txid form refuses through the same gate; the txid itself is the
    /// core's (pinned there), carried through unchanged.
    #[tokio::test]
    async fn test_verified_form_shares_the_gate() {
        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_verified(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::NoHeaderService));
        let _: fn(VerifiedPayment) -> (u64, String) = |v| (v.satoshis, v.txid);
    }

    /// The named opt-out is the one function that serves with roots
    /// unchecked, and it says so in its log, not in its result. Every other
    /// refusal still refuses through it: a short output, invalid bytes (a
    /// parent the BEEF does not carry, a transaction with no input, garbage).
    #[test]
    fn test_structural_only_is_the_named_opt_out_and_serves_by_name() {
        let (proven, _) = beef_with_proven_payment(&our_script(), 1000);
        let served = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &proven,
            0,
            1000,
        )
        .unwrap();
        assert_eq!(served, 1000, "opted out of SPV by name");

        let (short, _) = beef_with_proven_payment(&our_script(), 999);
        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &short,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::Underpaid { .. }), "{err}");

        let unproven = beef_with_unproven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &unproven,
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { kind, .. } if kind == "InputNamesNoElement"),
            "{err}"
        );

        // A parent with no input: invalid bytes to the reader (bsv-rs 0.4.1,
        // `NoInputs` at its leading byte), refused even by name. 0.4.0's
        // reader read it as valid with no root and the door's `NoProof`
        // refused it.
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (no_input, _) = beef_of(&[&parent, &subject], false);
        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &no_input,
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { offset: 7, kind, .. } if kind == "NoInputs"),
            "a transaction with no input is invalid bytes, even by name: {err}"
        );

        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { kind, .. } if kind == "BadVersion"),
            "{err}"
        );
    }

    /// `verify_brc29_payment` with no usable header service is
    /// `NoHeaderService` for a payment that would otherwise pass: never `Ok`,
    /// never a skipped root check. The gate runs before the bytes are read,
    /// so garbage bytes under a missing service are also `NoHeaderService`.
    #[tokio::test]
    async fn test_full_verification_without_header_service_fails_closed() {
        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        let no_service: [Option<&str>; 7] = [
            None,
            Some(""),
            Some("  "),
            Some(DEFAULT_CHAINTRACKS_URL),
            Some("https://chaintracks.invalid/"),
            Some("https://headers.invalid"),
            Some("headers.example"),
        ];
        for header_url in no_service {
            let err = verify_brc29_payment(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &beef,
                0,
                1000,
                header_url,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, PaymentVerifyError::NoHeaderService),
                "{header_url:?}: {err}"
            );
        }

        let err = verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, PaymentVerifyError::NoHeaderService),
            "the gate runs first: {err}"
        );
    }

    #[test]
    fn test_parse_header_response_accepts_both_root_spellings() {
        let camel = r#"{"status":"success","value":{"merkleRoot":"AbCd"}}"#;
        assert_eq!(parse_header_response(camel, 7).unwrap(), "AbCd");
        let lower = r#"{"status":"success","value":{"merkleroot":"ef01"}}"#;
        assert_eq!(parse_header_response(lower, 7).unwrap(), "ef01");
    }

    #[test]
    fn test_parse_header_response_errors_are_service_errors() {
        let not_success = r#"{"status":"error","value":null}"#;
        assert!(parse_header_response(not_success, 7)
            .unwrap_err()
            .contains("status 'error'"));
        let no_value = r#"{"status":"success"}"#;
        assert!(parse_header_response(no_value, 7)
            .unwrap_err()
            .contains("no header at height 7"));
        let no_root = r#"{"status":"success","value":{"height":7}}"#;
        assert!(parse_header_response(no_root, 7)
            .unwrap_err()
            .contains("missing merkleRoot"));
        assert!(parse_header_response("not json", 7)
            .unwrap_err()
            .contains("parse response"));
    }

    #[test]
    fn test_error_display_names_the_fault() {
        let s = PaymentVerifyError::Underpaid {
            satoshis: 5,
            required: 10,
        }
        .to_string();
        assert!(
            s.contains("5 satoshis") && s.contains("10 are required"),
            "{s}"
        );
        let s = PaymentVerifyError::RootMismatch {
            height: 42,
            root: "ab".into(),
        }
        .to_string();
        assert!(s.contains("height 42"), "{s}");
        let s = PaymentVerifyError::NoHeaderService.to_string();
        assert!(
            s.contains("header service") && s.contains("structural_only"),
            "{s}"
        );
        let s = PaymentVerifyError::Unverifiable {
            reason: UnverifiableReason::SpendRefused {
                offset: 40,
                txid: "cd".into(),
                input: Some(0),
                why: "Script(\"x\")".into(),
            },
        }
        .to_string();
        assert!(
            s.contains("transaction cd") && !s.contains("retry the same payment"),
            "a payer-side refusal does not invite the same payment again: {s}"
        );
        let boxed: Box<dyn std::error::Error> = Box::new(PaymentVerifyError::Source("x".into()));
        assert!(boxed.to_string().contains("source"));
    }
    #[test]
    fn mining_tip_response_requires_context_and_known_network() {
        let header = mining_header(serde_json::json!({"height":800000,"time":1700000000,"hash":"aa".repeat(32),"previousHash":"bb".repeat(32)})).unwrap();
        assert_eq!(header.height, 800000);
        assert_eq!(header.time, 1700000000);
        assert!(mining_header(serde_json::json!({"height":800000})).is_err());
        assert_eq!(network_heights("main").unwrap(), (620538, 419328));
        assert_eq!(network_heights("test").unwrap(), (1344302, 770112));
        assert!(network_heights("unknown").is_err());
    }
}

#[cfg(test)]
mod mining_call_tests {
    use super::*;
    #[tokio::test]
    async fn tip_ancestry_fetched_once_per_distinct_header() {
        let calls = std::cell::RefCell::new(std::collections::HashMap::<String, usize>::new());
        let tip = mining_tip_from(|route| {
            *calls.borrow_mut().entry(route.clone()).or_default() += 1;
            async move {
                if route == "getChain" { return Ok(serde_json::json!("main")); }
                let height = if route == "findChainTipHeaderHex" { 800_100 } else {
                    u32::from_str_radix(route.split("hash=").nth(1).unwrap(), 16).unwrap()
                };
                Ok(serde_json::json!({"height": height, "time": height + 900_000_000,
                    "hash": format!("{height:064x}"), "previousHash": format!("{:064x}", height - 1)}))
            }
        }).await.unwrap().unwrap();
        assert_eq!(tip.median_time_past, 900_800_095);
        let calls = calls.borrow();
        assert_eq!(calls.len(), 12);
        assert!(calls.values().all(|count| *count == 1));
        assert_eq!(calls["findChainTipHeaderHex"], 1);
        println!("mining context GETs: tip=1, network=1, distinct parent headers=10 (each once)");
    }
}
