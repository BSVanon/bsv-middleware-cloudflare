//! BRC-29 payment verification before internalize: pays-us-correctly
//! **and** real-and-confirmable, answered in the six words.
//!
//! # The payment's bytes
//!
//! Every door reads at most [`DEFAULT_PAYMENT_BYTES_LIMIT`] bytes of a
//! payment, measured on the decoded transaction (the BEEF or transaction
//! bytes, never an encoding that carried them), unless the host names
//! another figure
//! ([`verify_brc29_payment_stream_with_limits`]), and refuses a longer one
//! before it parses or verifies any of it:
//! [`SizeNotJudged`](UnverifiableReason::SizeNotJudged), not judged. A
//! door that takes a slice compares its length; a door that takes a source
//! counts the bytes as it pulls them and pulls no further once it holds one
//! byte past the figure. No reader and no tap sees a byte of a payment past
//! the figure. A payment within it is read ONCE through the streaming reader
//! of bsv-rs 0.5 (0.5.0 at least) ([`bsv_sdk::transaction::verify_stream`]):
//! the reader holds one element of the BEEF and its index; a tap beside it
//! notes the subject's output as the bytes pass. A refusal of the bytes
//! names the offset and one of the reader's twenty-four kinds
//! ([`UnverifiableReason::InvalidBeef`]), none of which is a count. The
//! caller may set a local work bound per input. Every script run
//! is held to a per-stack memory budget, [`DEFAULT_STACK_MEMORY_LIMIT`]
//! unless the host names another
//! ([`verify_brc29_payment_stream_with_memory_limit`]). The primary API takes
//! an asynchronous byte source; slice APIs read the slice in bounded chunks.
//!
//! # Order of checks ([`verify_brc29_payment`])
//!
//! 0. a header service is configured, else
//!    [`NoHeaderService`](PaymentVerdict::NoHeaderService), before the bytes
//!    are read, so a deployment with no header service never looks like one
//!    that verifies; the payment is at most the door's figure of bytes,
//!    else [`Unverifiable`](PaymentVerdict::Unverifiable)
//!    ([`SizeNotJudged`](UnverifiableReason::SizeNotJudged), not judged),
//!    before any of it is parsed; the server's key derives, else
//!    `Err(PaymentFault)` (the host's own fault); the sender's key derives, else
//!    [`Unverifiable`](PaymentVerdict::Unverifiable)
//!    ([`KeyDerivation`](UnverifiableReason::KeyDerivation), the payer's);
//! 1. the bytes are a valid BEEF (V1, V2 or Atomic) by the streaming
//!    reader, with the scripts run: the frame, every BUMP's own root, every
//!    unproven transaction's inputs naming earlier transactions and
//!    SPENDING them (the interpreter executes each unlocking script against
//!    the parent output the BEEF carries, and no transaction creates
//!    value), the Atomic subject the tip of its ancestry; else
//!    `Unverifiable` at the soonest fault in stream order
//!    ([`InvalidBeef`](UnverifiableReason::InvalidBeef),
//!    [`SpendRefused`](UnverifiableReason::SpendRefused), or
//!    [`MemoryNotJudged`](UnverifiableReason::MemoryNotJudged) for a script
//!    the host declined memory for under its memory bound: not judged);
//! 2. the subject (the Atomic BEEF's named transaction, else the last raw
//!    transaction, which no unproven entry of the BEEF may spend, else
//!    `Unverifiable` ([`SubjectNotLast`](UnverifiableReason::SubjectNotLast),
//!    the door's own answer; where the reader cannot tell,
//!    [`SubjectNotDetermined`](UnverifiableReason::SubjectNotDetermined))) has output `output_index`, else `Unverifiable`
//!    ([`OutputMissing`](UnverifiableReason::OutputMissing)); the output's
//!    script equals the expected BRC-29 script, else
//!    [`WrongScript`](PaymentVerdict::WrongScript); its satoshis are at
//!    least the price, else [`Underpaid`](PaymentVerdict::Underpaid);
//! 3. the BEEF carries a proof (so every ancestry ends at a proven
//!    transaction: the reader holds every unproven transaction to an input,
//!    a transaction with no input being invalid bytes since bsv-rs 0.4.1,
//!    `InvalidBeef` with the kind `NoInputs`), else `Unverifiable`
//!    ([`NoProof`](UnverifiableReason::NoProof), naming the transaction
//!    whose proof is absent: the payer's side, ruled 2026-10-09; the server
//!    never fetches a missing proof);
//! 4. every merkle root the BUMPs compute, lowest height first, each
//!    distinct root once, is the [`HeaderService`]'s root at that height
//!    (case-insensitive hex): a different root is
//!    [`RootMismatch`](PaymentVerdict::RootMismatch); a lookup that cannot
//!    answer is `Unverifiable`
//!    ([`HeaderLookupFailed`](UnverifiableReason::HeaderLookupFailed) at the
//!    lowest such height: the server's side, fail closed, the quote kept;
//!    a mismatch at any height still wins over an outage at another);
//! 5. [`Verified`](PaymentVerdict::Verified), the amount read from the
//!    output ([`verify_brc29_payment_verified`] also hands back the subject's
//!    txid as the reader hashed it).
//!
//! The roots are asked AFTER the output is judged (no header is asked for a
//! payment the output already refuses), so the reader runs with every root
//! granted (`RootsAskedAfter`) and step 4 is where a root is held to a
//! header: nothing is `Verified` with a root unchecked.
//!
//! [`verify_brc29_payment_structural_only`] is the named opt-out: the
//! reader's structure alone (no script is run), the output, the proof's
//! presence; the roots are NOT asked, and the answer is `Unverifiable`
//! ([`RootsUnchecked`](UnverifiableReason::RootsUnchecked), carrying the
//! amount) so the skip stays visible in the word. That is the one
//! `Unverifiable` a host may serve on, and only because its caller named
//! the opt-out; through [`verify_brc29_payment`] the word is always a
//! refusal.

pub use bsv_sdk::transaction::beef_stream::AsyncByteSource;
use bsv_sdk::transaction::beef_stream::{AsyncStreamVerifier, ChainTip, MiningCheck};
use bsv_sdk::transaction::{ChainTracker, ChainTrackerError};
use std::io::Read;

use bsv_sdk::transaction::beef_stream::{display_hex, Hash32, SpendRefusal, Step};
use bsv_sdk::transaction::{
    BeefDecoder, Element, Headers, LastEntrySpend, Progress, Reason, Refusal, StreamVerifier,
    Verdict,
};

use crate::brc29::{derive_expected_script, judge_output};
use crate::header_service::HeaderService;
use crate::spv::{check_roots, RootsOutcome};
use crate::verdict::{PaymentFault, PaymentVerdict, UnverifiableReason, VerifiedPayment};

/// The reader's headers while the BEEF streams: every root is granted here
/// and held to the [`HeaderService`] afterwards, lowest height first, once
/// the output is judged. The reader's verdict hands the roots back; none is
/// accepted unasked.
struct RootsAskedAfter;

struct MiningContext(std::sync::Mutex<Option<ChainTip>>);

#[async_trait::async_trait]
impl ChainTracker for MiningContext {
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, ChainTrackerError> {
        Ok(true)
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Err(ChainTrackerError::Other(
            "height alone is not mining context".into(),
        ))
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(*self.0.lock().expect("mining context lock"))
    }
}

/// A borrowed byte slice, read in bounded chunks without copying the whole BEEF.
pub struct SliceSource<'a> {
    bytes: &'a [u8],
}
impl<'a> SliceSource<'a> {
    /// Read this slice as a source.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}
impl AsyncByteSource for SliceSource<'_> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if self.bytes.is_empty() {
            return Ok(None);
        }
        let n = self.bytes.len().min(64 * 1024);
        let chunk = self.bytes[..n].to_vec();
        self.bytes = &self.bytes[n..];
        Ok(Some(chunk))
    }
}

impl Headers for RootsAskedAfter {
    fn carries(&self, _height: u64, _root: &Hash32) -> bool {
        true
    }
}

/// Full pre-service payment verification: pays-us-correctly **and**
/// real-and-confirmable, through `service`. See the module docs for the
/// order of checks. `None` is `NoHeaderService` (fail closed); a service
/// that cannot answer for a root is `Unverifiable` (fail closed as well:
/// the host refuses and keeps the quote). `Err` is the host's own fault
/// (its key does not derive); a payer's bytes never produce one.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment<H: HeaderService + ?Sized>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
    work_limit: Option<u64>,
) -> Result<PaymentVerdict, PaymentFault> {
    Ok(
        match verify_brc29_payment_verified(
            server_key,
            sender_identity_key,
            derivation_prefix,
            derivation_suffix,
            tx_bytes,
            output_index,
            required_satoshis,
            service,
            work_limit,
        )
        .await?
        {
            Ok(VerifiedPayment { satoshis, .. }) => PaymentVerdict::Verified { satoshis },
            Err(word) => word,
        },
    )
}

/// [`verify_brc29_payment`] with the subject's txid beside the amount:
/// `Ok(Ok(verified))` serves (the one `Verified`, with the txid the reader
/// hashed, so a host records and internalizes without parsing the BEEF a
/// second time); `Ok(Err(word))` is a refusal in the core's words (never
/// `Verified`); `Err(fault)` is the host's own fault.
/// `work_limit` bounds each unproven input; `None` imposes no local budget.
/// Every script is held to [`DEFAULT_STACK_MEMORY_LIMIT`] bytes per stack,
/// and a slice longer than [`DEFAULT_PAYMENT_BYTES_LIMIT`] is
/// [`SizeNotJudged`](UnverifiableReason::SizeNotJudged) with its length,
/// before any reader is built.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_verified<H: HeaderService + ?Sized>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
    work_limit: Option<u64>,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    let Some(service) = service else {
        return Ok(Err(PaymentVerdict::NoHeaderService));
    };
    // The slice's length is known: a payment past the figure is refused
    // before any reader is built.
    if let Some(word) = size_decline_of_slice(tx_bytes, DEFAULT_PAYMENT_BYTES_LIMIT) {
        return Ok(Err(word));
    }
    read_and_judge(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        service,
        work_limit,
        DEFAULT_STACK_MEMORY_LIMIT,
    )
    .await
}

/// The most a door reads of a payment, in bytes, unless the host names
/// another figure: 614,400 (600 KiB) of the payment itself, measured on the
/// decoded transaction: the BEEF or transaction as bytes, never the length of
/// an encoding (base64, JSON, a header's value or a multipart part) that
/// carried them.
///
/// A door that takes a payment's bytes from outside reads at most this many
/// of them, and refuses a longer payment BEFORE it parses or verifies any of
/// it: [`UnverifiableReason::SizeNotJudged`], not judged, with this figure
/// as its `budget` and the payment's length as its `size` where the door
/// knows it. A door that takes a slice compares the slice's length before
/// any reader is built; a door that takes a source counts the bytes as it
/// pulls them, stops pulling once it holds one byte past the figure, and
/// hands no reader and no tap a byte of a payment past it. A Worker's
/// isolate is memory-limited, and a door bounds what it reads. An ordinary
/// payment is about a kilobyte (in 727 real payments the median was 1.2 KB
/// and the largest 434 KB); a host that must read a larger payment names
/// its figure. The bound is this host's, not a rule of the
/// chain, and the answer is no verdict on the payment.
///
/// The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.
///
/// Every verifying function of this crate applies it; a host that needs
/// another figure names it with [`verify_brc29_payment_stream_with_limits`].
pub const DEFAULT_PAYMENT_BYTES_LIMIT: usize = 614_400;

/// `Some(word)` when a slice is longer than `budget`: the size decline, the
/// slice's length named.
fn size_decline_of_slice(tx_bytes: &[u8], budget: usize) -> Option<PaymentVerdict> {
    if tx_bytes.len() <= budget {
        return None;
    }
    Some(PaymentVerdict::Unverifiable {
        reason: UnverifiableReason::SizeNotJudged {
            size: Some(tx_bytes.len() as u64),
            budget: budget as u64,
        },
    })
}

/// The payment's bytes from `source`, at most `budget` of them: `Ok(None)`
/// once the source gives one byte past `budget`, without pulling again and
/// without keeping that chunk. The bytes are counted as they are pulled; no
/// reader or tap sees any of them here. The buffer grows by doubling and is
/// never reserved past `budget + 1` bytes.
async fn read_at_most<S: AsyncByteSource>(
    source: &mut S,
    budget: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = source.next_chunk().await? {
        if chunk.len() > budget - bytes.len() {
            return Ok(None);
        }
        reserve_within(&mut bytes, chunk.len(), budget.saturating_add(1));
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

/// Room in `bytes` for `extra` more, growing by doubling as `Vec` does but
/// never reserving past `ceiling` bytes in all. The caller keeps
/// `bytes.len() + extra` at or below `ceiling`.
fn reserve_within(bytes: &mut Vec<u8>, extra: usize, ceiling: usize) {
    let need = bytes.len() + extra;
    if need <= bytes.capacity() {
        return;
    }
    let target = need.max(bytes.capacity().saturating_mul(2)).min(ceiling);
    bytes.reserve_exact(target - bytes.len());
}

/// The per-stack memory budget, in bytes, every script this door runs is held
/// to unless the host names another: 1,000,000 bytes.
///
/// bsv-rs advisory GHSA-7vx5-cf5p-5c48 asks a host for a budget at or below a
/// sixteenth of its memory ceiling (8,000,000 bytes for a 128 MB Workers
/// isolate), because a script's heaviest arithmetic step momentarily holds
/// about 13 times the bytes on its stack. A Worker holds the request and its
/// own state beside the verifier, so this door names a figure well under that
/// ceiling. An ordinary payment's scripts hold well under a kilobyte of
/// stack, so no ordinary payment is near it. bsv-rs's own default sets no
/// budget, so this door never leaves the budget to it. The budget bounds a
/// script step's working memory as it bounds an element's storage. An input whose script the interpreter declines
/// memory for under the budget is not judged:
/// [`UnverifiableReason::MemoryNotJudged`], naming the unproven transaction
/// (the payment itself or one of its ancestors), the input and this budget. The bound
/// is this host's, not a rule of the chain, and the answer is no verdict on
/// the script or the payment; the reference verifier runs under no such
/// ceiling and names no budget here.
///
/// Every verifying function of this crate applies it; a host that needs
/// another figure names it with
/// [`verify_brc29_payment_stream_with_memory_limit`].
pub const DEFAULT_STACK_MEMORY_LIMIT: usize = 1_000_000;

/// Verify a source with an optional local work bound per unproven input.
/// Source failures are host faults. Missing mining context is server-side,
/// never evidence that a payer's time lock or coinbase spend is invalid.
/// Every script is held to [`DEFAULT_STACK_MEMORY_LIMIT`] bytes per stack,
/// and the source is read no further than [`DEFAULT_PAYMENT_BYTES_LIMIT`]
/// plus one byte ([`verify_brc29_payment_stream_with_limits`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_stream<S: AsyncByteSource, H: HeaderService + ?Sized>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
    work_limit: Option<u64>,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    verify_brc29_payment_stream_with_memory_limit(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        service,
        work_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_stream`] with the per-stack memory budget named by
/// the host, for a host that needs another figure: `Some(n)` holds every
/// script to `n` bytes per stack (the advisory asks for a figure at or below
/// a sixteenth of the host's memory ceiling; `n` is passed to bsv-rs as
/// given); `None` means [`DEFAULT_STACK_MEMORY_LIMIT`], never bsv-rs's
/// own default (no budget). A decline under the budget is
/// [`Unverifiable`](PaymentVerdict::Unverifiable) with
/// [`MemoryNotJudged`](UnverifiableReason::MemoryNotJudged)
/// ([`PaymentVerdict::is_memory_decline`]): not judged at this host's bound,
/// with the transaction, the input, the resource and the budget; a refusal,
/// never served, never server-side. A decline under the work bound stays
/// [`SpendRefused`](UnverifiableReason::SpendRefused).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_stream_with_memory_limit<
    S: AsyncByteSource,
    H: HeaderService + ?Sized,
>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    verify_brc29_payment_stream_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        service,
        work_limit,
        memory_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_stream_with_memory_limit`] with the most this door
/// reads of a payment named by the host as well, for a host that needs
/// another figure: `Some(n)` reads at most `n` bytes of the payment;
/// `None` means [`DEFAULT_PAYMENT_BYTES_LIMIT`]. The source is read no
/// further than the figure plus one byte, counted as the bytes are pulled,
/// and a longer payment is [`Unverifiable`](PaymentVerdict::Unverifiable)
/// with [`SizeNotJudged`](UnverifiableReason::SizeNotJudged)
/// ([`PaymentVerdict::is_size_decline`]; `size` is `None`, the door having
/// read no further), before any transaction is parsed: no reader is built
/// and no tap sees a byte of it. A payment within the figure is held in
/// hand (at most the figure's bytes) and read through the streaming reader.
/// `memory_limit` is the per-stack budget, as in
/// [`verify_brc29_payment_stream_with_memory_limit`].
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_stream_with_limits<
    S: AsyncByteSource,
    H: HeaderService + ?Sized,
>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
    payment_bytes_limit: Option<usize>,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    // 0. No header service, no verdict: refuse before the bytes are read.
    let Some(service) = service else {
        return Ok(Err(PaymentVerdict::NoHeaderService));
    };
    // The payment's bytes, no further than the figure plus one byte, before
    // any of them is parsed.
    let budget = payment_bytes_limit.unwrap_or(DEFAULT_PAYMENT_BYTES_LIMIT);
    let Some(bytes) = read_at_most(source, budget)
        .await
        .map_err(|e| PaymentFault::Source(e.to_string()))?
    else {
        return Ok(Err(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SizeNotJudged {
                size: None,
                budget: budget as u64,
            },
        }));
    };
    read_and_judge(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        &bytes,
        output_index,
        required_satoshis,
        service,
        work_limit,
        memory_limit.unwrap_or(DEFAULT_STACK_MEMORY_LIMIT),
    )
    .await
}

/// Steps 1 to 5 over a payment within the door's figure: the reader over
/// the bytes in bounded chunks, the tap, then the roots.
#[allow(clippy::too_many_arguments)]
async fn read_and_judge<H: HeaderService + ?Sized>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    service: &H,
    work_limit: Option<u64>,
    memory_limit: usize,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    let expected = match derive_expected_script(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
    )? {
        Ok(script) => script,
        Err(reason) => return Ok(Err(PaymentVerdict::Unverifiable { reason })),
    };

    // 1 + 2. One pass over the bytes: the reader's validity (scripts run,
    //        every root granted for now) and the tap's output check.
    let mut tap = Tap::new(&expected, output_index, required_satoshis);
    tap.memory_budget = memory_limit as u64;
    let context = MiningContext(std::sync::Mutex::new(None));
    let mut reader = AsyncStreamVerifier::new(None);
    reader.set_work_limit(work_limit);
    reader.set_memory_limit(Some(memory_limit));
    let verdict = reader
        .run(
            &mut TeeSource {
                source: &mut SliceSource::new(tx_bytes),
                tap: &mut tap,
                service,
                context: &context,
                tip_read: false,
            },
            &context,
        )
        .await
        .map_err(|e| PaymentFault::Source(e.to_string()))?;
    let last_entry = reader.last_entry_spend();
    let Settled {
        satoshis,
        txid,
        roots,
    } = match tap.settle(verdict, last_entry) {
        Ok(settled) => settled,
        Err(word) => return Ok(Err(word)),
    };

    // 4. Each distinct root, lowest height first, held to a header.
    Ok(match check_roots(&roots, service).await {
        RootsOutcome::AllMatched => Ok(VerifiedPayment { satoshis, txid }),
        RootsOutcome::Mismatch { height, root } => {
            Err(PaymentVerdict::RootMismatch { height, root })
        }
        RootsOutcome::Unanswered { height, reason } => Err(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::HeaderLookupFailed { height, reason },
        }),
    })
}

/// [`verify_brc29_payment`] **without SPV**: the BEEF's structure by the
/// streaming reader (no script is run), the output, and that a proof is
/// present; the merkle roots are NOT checked against block headers.
///
/// **Opt-in, by name, for hosts that have no header service.** A
/// structurally valid BEEF only proves its merkle paths compute *some* root,
/// so a forged parent transaction with a made-up proof passes this function
/// and is caught only by whatever the host's broadcast or internalize step
/// does later. A payment that passes is therefore answered
/// [`Unverifiable`](PaymentVerdict::Unverifiable) with
/// [`RootsUnchecked`](UnverifiableReason::RootsUnchecked) (carrying the
/// amount and how many roots went unasked), never
/// [`Verified`](PaymentVerdict::Verified), so the skip is visible in the
/// word; a host that serves on this answer does so because its caller named
/// this function. Every other answer is the full check's own: invalid bytes,
/// a wrong or short output, a missing proof
/// ([`NoProof`](UnverifiableReason::NoProof): no BUMP at all is no payment
/// here either). A payment longer than [`DEFAULT_PAYMENT_BYTES_LIMIT`] is
/// [`SizeNotJudged`](UnverifiableReason::SizeNotJudged) before any reader is
/// built. `Err` is the host's own fault.
pub fn verify_brc29_payment_structural_only(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
) -> Result<PaymentVerdict, PaymentFault> {
    if let Some(word) = size_decline_of_slice(tx_bytes, DEFAULT_PAYMENT_BYTES_LIMIT) {
        return Ok(word);
    }
    let expected = match derive_expected_script(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
    )? {
        Ok(script) => script,
        Err(reason) => return Ok(PaymentVerdict::Unverifiable { reason }),
    };
    let mut tap = Tap::new(&expected, output_index, required_satoshis);
    let mut reader = StreamVerifier::structure_only(
        Tee {
            source: tx_bytes,
            tap: &mut tap,
        },
        RootsAskedAfter,
        None,
    );
    let verdict = loop {
        match reader
            .step()
            .map_err(|e| PaymentFault::Source(e.to_string()))?
        {
            Progress::Verdict(verdict) => break verdict,
            Progress::Stepped => {}
        }
    };
    let last_entry = reader.last_entry_spend();
    drop(reader);
    Ok(match tap.settle(verdict, last_entry) {
        Ok(Settled {
            satoshis, roots, ..
        }) => PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::RootsUnchecked {
                satoshis,
                roots: roots.len(),
            },
        },
        Err(word) => word,
    })
}

/// What the reader and the tap settled on before any header is asked: the
/// output pays `satoshis`, the subject is `txid`, and `roots` are the
/// distinct `(height, root)` pairs to hold to headers, lowest height first.
struct Settled {
    satoshis: u64,
    txid: String,
    roots: Vec<(u32, String)>,
}

/// What the door notes of the bytes as they pass to the reader: the
/// subject's output, judged. One element in hand, nothing kept of the
/// others.
struct Tap<'p> {
    expected_script_hex: &'p str,
    output_index: usize,
    required_satoshis: u64,
    decoder: BeefDecoder,
    /// The frame's own fault, where the cutting stopped.
    refusal: Option<Refusal>,
    /// The output check of the subject: the Atomic BEEF's named transaction,
    /// else the last raw transaction read so far.
    paid: Option<Result<u64, PaymentVerdict>>,
    /// The subject whose output `paid` judged.
    subject: Option<Hash32>,
    /// The first unproven transaction with no input: nothing beneath it is
    /// proven. Defense in depth since bsv-rs 0.4.1, whose decoder refuses
    /// such a transaction as invalid bytes (`NoInputs`, at its leading byte)
    /// before this tap could note it; 0.4.0's reader read it as valid with
    /// no root, and this field was the refusal (`NoProof`, naming it).
    unanchored: Option<Hash32>,
    /// A BUMP claims a height no header service can be asked for.
    beyond_headers: Option<Refusal>,
    needs_context: bool,
    /// A proven coinbase has been noted, and an unproven transaction: a
    /// spend of the coinbase may need the tip, whichever is written first.
    proven_coinbase: bool,
    unproven: bool,
    /// The per-stack memory budget in force at this door, in bytes: the
    /// figure a memory decline names as its `budget`.
    memory_budget: u64,
}

impl<'p> Tap<'p> {
    fn new(expected_script_hex: &'p str, output_index: usize, required_satoshis: u64) -> Self {
        Self {
            expected_script_hex,
            output_index,
            required_satoshis,
            decoder: BeefDecoder::new(),
            refusal: None,
            paid: None,
            subject: None,
            unanchored: None,
            beyond_headers: None,
            needs_context: false,
            proven_coinbase: false,
            unproven: false,
            memory_budget: DEFAULT_STACK_MEMORY_LIMIT as u64,
        }
    }

    /// The next bytes of the source.
    fn feed(&mut self, mut input: &[u8]) {
        if self.refusal.is_some() {
            return;
        }
        loop {
            match self.decoder.next(&mut input) {
                Ok(Step::Element(element)) => self.note(&element),
                Ok(Step::NeedMore | Step::Done) => return,
                Err(refusal) => {
                    self.refusal = Some(refusal);
                    return;
                }
            }
        }
    }

    fn note(&mut self, element: &Element) {
        match element {
            Element::Bump(bump) => {
                if bump.block_height > u64::from(u32::MAX) && self.beyond_headers.is_none() {
                    self.beyond_headers = Some(Refusal::new(
                        bump.offset,
                        Reason::RootNotCarried {
                            height: bump.block_height,
                            root: bump.root,
                        },
                    ));
                }
            }
            Element::Tx {
                txid,
                bump_index,
                body,
                ..
            } => {
                if bump_index.is_some()
                    && body.inputs.len() == 1
                    && body.inputs[0].prev == [0; 32]
                    && body.inputs[0].vout == u32::MAX
                {
                    self.proven_coinbase = true;
                }
                self.unproven |= bump_index.is_none();
                // The tip is asked once, before the reader takes the chunk
                // that needs it: for an unproven time lock, and for a proven
                // coinbase beside an unproven transaction in either order
                // (a spend of the coinbase is judged for its maturity).
                self.needs_context |= (bump_index.is_none()
                    && body.lock_time != 0
                    && body.inputs.iter().any(|i| i.sequence != u32::MAX))
                    || (self.proven_coinbase && self.unproven);
                if bump_index.is_none() && body.inputs.is_empty() && self.unanchored.is_none() {
                    self.unanchored = Some(*txid);
                }
                let subject = match self.decoder.subject() {
                    Some(named) => named == *txid && self.paid.is_none(),
                    None => true,
                };
                if subject {
                    let output = body
                        .outputs
                        .get(self.output_index)
                        .map(|o| (o.satoshis, &body.raw[o.script.clone()]));
                    self.paid = Some(judge_output(
                        self.expected_script_hex,
                        self.output_index,
                        body.outputs.len(),
                        output,
                        self.required_satoshis,
                    ));
                    self.subject = Some(*txid);
                }
            }
            Element::TxidOnly { .. } => {}
        }
    }

    /// Steps 1 to 3 over the reader's verdict and its answer on the
    /// transaction written last (`last_entry`, the reader's
    /// `last_entry_spend`): the words that need no header, or what to hold
    /// to headers.
    fn settle(
        self,
        verdict: Verdict,
        last_entry: LastEntrySpend,
    ) -> Result<Settled, PaymentVerdict> {
        let last_spent = match self.decoder.subject() {
            Some(_) => None,
            None => last_written_refusal(
                self.subject
                    .map(|last| display_hex(&last))
                    .unwrap_or_default(),
                last_entry,
            ),
        };
        let Tap {
            paid,
            subject,
            unanchored,
            beyond_headers,
            memory_budget,
            ..
        } = self;
        let unverifiable = |reason| PaymentVerdict::Unverifiable { reason };
        let roots = match verdict {
            Verdict::Valid { roots, .. } => roots,
            Verdict::Unverifiable {
                offset,
                txid,
                input,
                check,
            } => {
                let check = match check {
                    MiningCheck::Finality => "Finality".to_string(),
                    MiningCheck::CoinbaseMaturity => "CoinbaseMaturity".to_string(),
                    other => format!("{other:?}"),
                };
                return Err(unverifiable(UnverifiableReason::MiningContextUnavailable {
                    offset,
                    txid: display_hex(&txid),
                    input,
                    check,
                }));
            }
            Verdict::Invalid {
                offset,
                kind,
                reason,
            } => {
                return Err(unverifiable(UnverifiableReason::InvalidBeef {
                    offset,
                    kind: format!("{kind:?}"),
                    reason: describe_refusal(&Refusal::new(offset, reason)),
                }))
            }
            Verdict::SpendRefused {
                offset,
                txid,
                input,
                why: SpendRefusal::Resource(limit),
            } if limit.resource != bsv_sdk::script::ScriptResource::Work => {
                // A memory bound of this host, not a rule of the chain: the
                // script was not judged. The txid and input are the reader's,
                // from the payer's own bytes; the budget is the one in force
                // at this door, whatever figure the limit reports.
                return Err(unverifiable(UnverifiableReason::MemoryNotJudged {
                    offset,
                    txid: display_hex(&txid),
                    input,
                    resource: format!("{:?}", limit.resource),
                    budget: memory_budget,
                    attempted: limit.attempted,
                }));
            }
            // An input not judged, carried in a spend refusal: read by its
            // cause, as `Verdict::NotJudged` below.
            Verdict::SpendRefused {
                offset,
                txid,
                input,
                why: SpendRefusal::NotJudged { input: at, cause },
            } => {
                return Err(unverifiable(not_judged(
                    offset,
                    &txid,
                    input.unwrap_or(at),
                    cause,
                )))
            }
            Verdict::SpendRefused {
                offset,
                txid,
                input,
                why,
            } => {
                return Err(unverifiable(UnverifiableReason::SpendRefused {
                    offset,
                    txid: display_hex(&txid),
                    input,
                    why: match why {
                        SpendRefusal::Resource(limit) => {
                            let bound = match limit.resource {
                                bsv_sdk::script::ScriptResource::Work => "work",
                                bsv_sdk::script::ScriptResource::Stack
                                | bsv_sdk::script::ScriptResource::AltStack
                                | bsv_sdk::script::ScriptResource::ElementSize => "memory",
                                _ => "memory",
                            };
                            format!("script declined under a {bound} resource bound: {limit:?}")
                        }
                        why @ (SpendRefusal::ParentIsTxidOnly
                        | SpendRefusal::OutputNotAvailable { .. }
                        | SpendRefusal::Script(_)
                        | SpendRefusal::CreatesValue
                        | SpendRefusal::InputValueOutOfRange
                        | SpendRefusal::P2shOutput { .. }
                        | SpendRefusal::NonFinal { .. }
                        | SpendRefusal::PrematureCoinbase { .. }) => format!("{why:?}"),
                        why => format!("{why:?}"),
                    },
                }))
            }
            // An input not judged, read by its cause.
            Verdict::NotJudged {
                offset,
                txid,
                input,
                cause,
            } => return Err(unverifiable(not_judged(offset, &txid, input, cause))),
            // An answer of a later release this version does not read: never
            // accepted.
            other => {
                return Err(unverifiable(UnverifiableReason::MalformedTransaction(
                    format!("the reader's answer is not one this version reads: {other:?}"),
                )))
            }
        };
        // The BEEF was read whole: with no Atomic prefix, the transaction
        // written last is the payment only when the reader finds no entry
        // that spends it.
        if let Some(reason) = last_spent {
            return Err(unverifiable(reason));
        }
        let satoshis = match paid {
            None => return Err(unverifiable(UnverifiableReason::NoTransaction)),
            Some(Err(word)) => return Err(word),
            Some(Ok(satoshis)) => satoshis,
        };
        let txid = display_hex(&subject.expect("a judged output has its subject"));
        if let Some(unanchored) = unanchored {
            return Err(unverifiable(UnverifiableReason::NoProof {
                txid: display_hex(&unanchored),
            }));
        }
        if roots.is_empty() {
            return Err(unverifiable(UnverifiableReason::NoProof { txid }));
        }
        if let Some(refusal) = beyond_headers {
            return Err(unverifiable(invalid(refusal)));
        }
        // Each distinct root once, lowest height first. Two BUMPs that claim
        // one height with two roots are two questions, and one is a mismatch.
        // Every height fits a u32 here: a BUMP beyond that was refused above.
        let mut roots: Vec<(u32, String)> = roots
            .iter()
            .map(|(height, root)| (*height as u32, display_hex(root)))
            .collect();
        roots.sort_unstable();
        roots.dedup();
        Ok(Settled {
            satoshis,
            txid,
            roots,
        })
    }
}

/// An input the reader did not judge, by its cause (bsv-rs's
/// `NotJudgedCause`, a decline: never an accept), each answered on the side
/// it belongs to:
///
/// | cause | the door's answer |
/// |---|---|
/// | `WorkBudgetExceeded`, `TransactionWorkBudgetExceeded` (the host's work bound) | the host's `WorkNotJudged`, `cause` naming it: not judged |
/// | `PreGenesisCoin`, `SourceHeightOverflow` (the payer's coin: its era, its proven height) | the payer's `SpendRefused`, "not judged at this host: {cause}" |
/// | `PreGenesisSpend`, `TipHeightOverflow`, `ZeroActivationHeight` (the host's tip and chain figures) | the host's `MiningContextUnavailable`, `check` naming the cause: server-side |
/// | a cause of a later release | the payer's `SpendRefused`, "not judged at this host: {cause}" |
///
/// At this door's settings (a per-input work limit, no chain parameters)
/// the reader reaches `WorkBudgetExceeded` alone.
fn not_judged(
    offset: u64,
    txid: &Hash32,
    input: u32,
    cause: bsv_sdk::script::NotJudgedCause,
) -> UnverifiableReason {
    use bsv_sdk::script::NotJudgedCause;
    let payers = |why: String| UnverifiableReason::SpendRefused {
        offset,
        txid: display_hex(txid),
        input: Some(input),
        why,
    };
    match cause {
        NotJudgedCause::WorkBudgetExceeded { .. }
        | NotJudgedCause::TransactionWorkBudgetExceeded { .. } => {
            UnverifiableReason::WorkNotJudged {
                offset,
                txid: display_hex(txid),
                input: Some(input),
                cause: format!("{cause:?}"),
            }
        }
        NotJudgedCause::PreGenesisCoin { .. } | NotJudgedCause::SourceHeightOverflow { .. } => {
            payers(format!("not judged at this host: {cause}"))
        }
        NotJudgedCause::PreGenesisSpend { .. }
        | NotJudgedCause::TipHeightOverflow { .. }
        | NotJudgedCause::ZeroActivationHeight(_) => UnverifiableReason::MiningContextUnavailable {
            offset,
            txid: display_hex(txid),
            input: Some(input),
            check: format!("{cause:?}"),
        },
        other => payers(format!("not judged at this host: {other}")),
    }
}

/// With no Atomic prefix the payment is the transaction written last
/// (`last`), and the reader's answer on it decides (bsv-rs's
/// `LastEntrySpend`, read after a `Valid` reading): no unproven entry spends
/// it, or the BEEF carries no transaction, and the door goes on; an unproven
/// entry spends it, and the door answers
/// [`SubjectNotLast`](UnverifiableReason::SubjectNotLast); the reader cannot
/// tell, or answers in a way this version does not read, and the door
/// answers [`SubjectNotDetermined`](UnverifiableReason::SubjectNotDetermined).
/// On the first two the door goes on (a BEEF with no transaction in full is
/// then refused as paying nothing); on every other answer it refuses. Never
/// an accept here.
pub(crate) fn last_written_refusal(
    last: String,
    last_entry: LastEntrySpend,
) -> Option<UnverifiableReason> {
    match last_entry {
        LastEntrySpend::NoUnprovenSpender | LastEntrySpend::NoTransaction => None,
        LastEntrySpend::UnprovenSpender { by } => Some(UnverifiableReason::SubjectNotLast {
            last,
            spent_by: by.to_string(),
        }),
        LastEntrySpend::NotDetermined { reason } => {
            Some(UnverifiableReason::SubjectNotDetermined {
                last,
                reason: format!("{reason:?}"),
            })
        }
        other => Some(UnverifiableReason::SubjectNotDetermined {
            last,
            reason: format!("{other:?}"),
        }),
    }
}

/// The source, with each chunk the reader takes shown to the tap.
struct Tee<'t, 'p, R> {
    source: R,
    tap: &'t mut Tap<'p>,
}

impl<R: Read> Read for Tee<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.source.read(buf)?;
        self.tap.feed(&buf[..n]);
        Ok(n)
    }
}

struct TeeSource<'t, 'p, S, H: ?Sized> {
    source: &'t mut S,
    tap: &'t mut Tap<'p>,
    service: &'t H,
    context: &'t MiningContext,
    tip_read: bool,
}
impl<S: AsyncByteSource, H: HeaderService + ?Sized> AsyncByteSource for TeeSource<'_, '_, S, H> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let chunk = self.source.next_chunk().await?;
        if let Some(bytes) = &chunk {
            self.tap.feed(bytes);
        }
        // The tap and reader cut the same elements. Acquire context once, only
        // when finality or a coinbase spend needs it. The cached tip includes
        // its median-time-past ancestry, so no parent is fetched again.
        if self.tap.needs_context && !self.tip_read {
            let tip = self.service.mining_tip().await.unwrap_or(None);
            *self.context.0.lock().expect("mining context lock") = tip;
            self.tip_read = true;
        }
        Ok(chunk)
    }
}

/// The reader's refusal as an [`UnverifiableReason::InvalidBeef`].
fn invalid(refusal: Refusal) -> UnverifiableReason {
    UnverifiableReason::InvalidBeef {
        offset: refusal.offset,
        kind: format!("{:?}", refusal.kind()),
        reason: describe_refusal(&refusal),
    }
}

/// The reader's refusal in words, its hashes in display hex (the reader's
/// own `Display` prints them as byte arrays).
fn describe_refusal(refusal: &Refusal) -> String {
    let data = match &refusal.reason {
        Reason::RootNotCarried { height, root } => {
            format!(
                "RootNotCarried {{ height: {height}, root: {} }}",
                display_hex(root)
            )
        }
        Reason::TxidNotInBump { index, txid } => {
            format!(
                "TxidNotInBump {{ index: {index}, txid: {} }}",
                display_hex(txid)
            )
        }
        Reason::InputNamesNoElement { txid } => {
            format!("InputNamesNoElement {{ txid: {} }}", display_hex(txid))
        }
        Reason::StubNotProven { txid } => {
            format!("StubNotProven {{ txid: {} }}", display_hex(txid))
        }
        Reason::SubjectMissing { subject } => {
            format!("SubjectMissing {{ subject: {} }}", display_hex(subject))
        }
        Reason::UnrelatedTransaction { txid } => {
            format!("UnrelatedTransaction {{ txid: {} }}", display_hex(txid))
        }
        reason @ (Reason::BadVersion { .. }
        | Reason::BadVarint
        | Reason::Truncated { .. }
        | Reason::BadFlag { .. }
        | Reason::TreeHeightOver64 { .. }
        | Reason::TreeHeightZero
        | Reason::OffsetOutsideTree { .. }
        | Reason::NoTxidAtLevelZero
        | Reason::MissingSibling { .. }
        | Reason::MismatchedNode { .. }
        | Reason::BumpIndexNamesNoBump { .. }
        | Reason::TrailingBytes
        | Reason::NoInputs
        | Reason::NoOutputs
        | Reason::UnprovenCoinbase
        | Reason::NullOutpoint
        | Reason::DuplicateInput
        | Reason::ValueOutOfRange) => format!("{reason:?}"),
        reason => format!("{reason:?}"),
    };
    format!("invalid BEEF at byte {}: {data}", refusal.offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A source giving `total` bytes in chunks of `chunk` bytes.
    struct Chunks {
        left: usize,
        chunk: usize,
    }
    impl AsyncByteSource for Chunks {
        async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            if self.left == 0 {
                return Ok(None);
            }
            let n = self.left.min(self.chunk);
            self.left -= n;
            Ok(Some(vec![0u8; n]))
        }
    }

    #[tokio::test]
    async fn the_payment_buffer_never_reserves_past_the_figure_plus_one() {
        let limit = DEFAULT_PAYMENT_BYTES_LIMIT;
        for budget in [1, 3_072, 100_000, limit - 1, limit, limit + 1, 921_600] {
            for chunk in [1, 3_072, 64 * 1024, budget] {
                // Every step of the growth, at and over the figure.
                let mut bytes = Vec::new();
                while bytes.len() < budget {
                    let extra = chunk.min(budget - bytes.len());
                    reserve_within(&mut bytes, extra, budget + 1);
                    assert!(bytes.capacity() >= bytes.len() + extra);
                    assert!(bytes.capacity() <= budget + 1, "{budget} {chunk}");
                    bytes.resize(bytes.len() + extra, 0);
                }
                if chunk <= 64 * 1024 {
                    // A payment of exactly the figure is held whole.
                    let held = read_at_most(
                        &mut Chunks {
                            left: budget,
                            chunk,
                        },
                        budget,
                    )
                    .await
                    .unwrap()
                    .expect("within the figure");
                    assert_eq!(held.len(), budget);
                    assert!(held.capacity() <= budget + 1, "{budget} {chunk}");
                    // One byte past it is refused.
                    let over = read_at_most(
                        &mut Chunks {
                            left: budget + 1,
                            chunk,
                        },
                        budget,
                    )
                    .await
                    .unwrap();
                    assert!(over.is_none());
                }
            }
        }
    }
    use crate::brc29::test_support::*;
    use crate::header_service::{MerkleRoot, NoService, ServiceError};
    use bsv_sdk::transaction::beef_stream::{InputRef, OutputRef, TxBody};
    use bsv_sdk::transaction::{verify_stream, Beef, Kind, Transaction};
    use std::cell::RefCell;

    /// A header service answering `answer` at every height, recording the
    /// heights asked.
    struct Stub {
        answer: Result<Option<MerkleRoot>, ServiceError>,
        asked: RefCell<Vec<u32>>,
    }

    impl Stub {
        fn answering(answer: Result<Option<MerkleRoot>, ServiceError>) -> Self {
            Self {
                answer,
                asked: RefCell::new(Vec::new()),
            }
        }
        fn root(hex: &str) -> Self {
            Self::answering(Ok(Some(MerkleRoot::new(hex))))
        }
        fn asked(&self) -> Vec<u32> {
            self.asked.borrow().clone()
        }
    }

    impl HeaderService for Stub {
        async fn merkle_root(&self, height: u32) -> Result<Option<MerkleRoot>, ServiceError> {
            self.asked.borrow_mut().push(height);
            self.answer.clone()
        }
    }

    async fn full(beef: &[u8], service: &Stub) -> PaymentVerdict {
        verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            beef,
            0,
            1000,
            Some(service),
            None,
        )
        .await
        .unwrap()
    }

    fn structural(beef: &[u8]) -> PaymentVerdict {
        verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            beef,
            0,
            1000,
        )
        .unwrap()
    }

    fn reason_of(verdict: &PaymentVerdict) -> &UnverifiableReason {
        match verdict {
            PaymentVerdict::Unverifiable { reason } => reason,
            other => panic!("expected Unverifiable, got {other:?}"),
        }
    }

    /// A parent proven at `PROOF_HEIGHT`, locked to `lock`, paying `amount`;
    /// its root (= its txid).
    fn proven_parent(lock: Vec<u8>, amount: u64) -> Transaction {
        spending(&rootless(&[(1, vec![0x52])]), &[(amount, lock)])
    }

    /// `tx` as the decoder hands a raw transaction to the tap, built by
    /// hand (bsv-rs 0.4.1's decoder refuses one with no input before the
    /// tap sees it): the txid in wire order, the one output's `script`
    /// located in the raw bytes (the last field before the lock time). The
    /// tap counts the inputs and reads nothing of them.
    fn element_of(tx: &Transaction, script: &[u8], offset: u64) -> Element {
        let raw = tx.to_binary();
        let mut txid: Hash32 = hex::decode(tx.id()).unwrap().try_into().unwrap();
        txid.reverse();
        let end = raw.len() - 4;
        let located = end - script.len()..end;
        assert_eq!(
            &raw[located.clone()],
            script,
            "the script's place in the raw bytes"
        );
        let inputs = tx
            .inputs()
            .iter()
            .map(|_| InputRef {
                at: 0,
                prev: [0u8; 32],
                vout: 0,
                script: 0..0,
                sequence: 0,
            })
            .collect();
        Element::Tx {
            offset,
            txid,
            bump_index: None,
            body: TxBody {
                raw,
                version: 1,
                inputs,
                outputs: vec![OutputRef {
                    at: 0,
                    satoshis: tx.outputs()[0].satoshis.unwrap(),
                    script: located,
                }],
                lock_time: 0,
            },
        }
    }

    #[test]
    fn resource_declines_name_the_input_and_are_the_payers_side() {
        use bsv_sdk::script::{ScriptResource, ScriptResourceLimit};
        for resource in [
            ScriptResource::Work,
            ScriptResource::Stack,
            ScriptResource::AltStack,
            ScriptResource::ElementSize,
        ] {
            let mut limit = ScriptResourceLimit::new(resource, 10, 11);
            if resource == ScriptResource::Work {
                limit = limit.with_work_spent(10);
            }
            let mut tap = Tap::new("", 0, 0);
            tap.memory_budget = 10;
            let verdict = tap
                .settle(
                    Verdict::SpendRefused {
                        offset: 42,
                        txid: [7; 32],
                        input: Some(3),
                        why: SpendRefusal::Resource(limit),
                    },
                    LastEntrySpend::NoUnprovenSpender,
                )
                .err()
                .unwrap();
            let reason = reason_of(&verdict);
            assert!(!reason.is_server_side());
            let text = reason.to_string();
            assert!(text.contains("input 3"), "{text}");
            assert!(!text.contains("invalid"), "{text}");
            if resource == ScriptResource::Work {
                assert!(text.contains(&format!("{resource:?}")), "{text}");
                assert!(!verdict.is_memory_decline());
                assert!(matches!(
                    reason,
                    UnverifiableReason::SpendRefused {
                        offset: 42,
                        input: Some(3),
                        ..
                    }
                ));
                assert!(text.contains("script declined under a work"), "{text}");
                continue;
            }
            assert!(verdict.is_memory_decline() && reason.is_memory_decline());
            assert_eq!(
                reason,
                &UnverifiableReason::MemoryNotJudged {
                    offset: 42,
                    txid: "07".repeat(32),
                    input: Some(3),
                    resource: format!("{resource:?}"),
                    budget: 10,
                    attempted: 11,
                }
            );
            let txid = "07".repeat(32);
            assert_eq!(
                text,
                format!(
                    "Not judged: this host declined memory for the script of input 3 of transaction {txid}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 10 bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins."
                )
            );
            for word in ["invalid", "bad", "malformed", "rejected"] {
                assert!(!text.to_lowercase().contains(word), "{word}: {text}");
            }
        }
    }

    /// Each of bsv-rs's seven causes of an input not judged, read by type:
    /// a work bound is the host's `WorkNotJudged`; a coin of the payer's (its
    /// era, its height) is the payer's 400 naming the cause; a tip or chain
    /// figure of the host's is the host's mining context, server-side. The same whether the reader
    /// answers `Verdict::NotJudged` or a `SpendRefusal::NotJudged`.
    #[test]
    fn every_cause_of_an_input_not_judged_names_itself_and_its_side() {
        use bsv_sdk::block::ActivationHeightsError;
        use bsv_sdk::script::NotJudgedCause;
        let txid = "07".repeat(32);
        let payers = |why: &str| UnverifiableReason::SpendRefused {
            offset: 42,
            txid: txid.clone(),
            input: Some(3),
            why: why.to_string(),
        };
        let hosts = |cause: &NotJudgedCause| UnverifiableReason::MiningContextUnavailable {
            offset: 42,
            txid: txid.clone(),
            input: Some(3),
            check: format!("{cause:?}"),
        };
        let work = |cause: &NotJudgedCause| UnverifiableReason::WorkNotJudged {
            offset: 42,
            txid: txid.clone(),
            input: Some(3),
            cause: format!("{cause:?}"),
        };
        let coin = |cause: &NotJudgedCause| payers(&format!("not judged at this host: {cause}"));
        type Expected<'a> = &'a dyn Fn(&NotJudgedCause) -> UnverifiableReason;
        let cases: [(NotJudgedCause, Expected); 7] = [
            (
                NotJudgedCause::WorkBudgetExceeded {
                    input: 3,
                    budget: 10,
                    work_done: 4,
                },
                &work,
            ),
            (
                NotJudgedCause::TransactionWorkBudgetExceeded {
                    input: 3,
                    limit: 10,
                    total: 11,
                },
                &work,
            ),
            (
                NotJudgedCause::PreGenesisCoin {
                    height: 600_000,
                    genesis_height: 620_538,
                },
                &coin,
            ),
            (
                NotJudgedCause::SourceHeightOverflow {
                    height: u64::from(u32::MAX) + 1,
                },
                &coin,
            ),
            (
                NotJudgedCause::PreGenesisSpend {
                    height: 600_001,
                    genesis_height: 620_538,
                },
                &hosts,
            ),
            (NotJudgedCause::TipHeightOverflow { tip: u32::MAX }, &hosts),
            (
                NotJudgedCause::ZeroActivationHeight(ActivationHeightsError::ZeroGenesis),
                &hosts,
            ),
        ];
        for (cause, expected) in cases {
            for verdict in [
                Verdict::NotJudged {
                    offset: 42,
                    txid: [7; 32],
                    input: 3,
                    cause,
                },
                Verdict::SpendRefused {
                    offset: 42,
                    txid: [7; 32],
                    input: Some(3),
                    why: SpendRefusal::NotJudged { input: 3, cause },
                },
            ] {
                let word = Tap::new("", 0, 0)
                    .settle(verdict, LastEntrySpend::NoUnprovenSpender)
                    .err()
                    .unwrap();
                let reason = reason_of(&word);
                assert_eq!(reason, &expected(&cause), "{cause:?}");
                let hosts_side = matches!(
                    cause,
                    NotJudgedCause::PreGenesisSpend { .. }
                        | NotJudgedCause::TipHeightOverflow { .. }
                        | NotJudgedCause::ZeroActivationHeight(_)
                );
                assert_eq!(reason.is_server_side(), hosts_side, "{cause:?}");
                assert!(!reason.is_memory_decline());
            }
        }
    }

    #[test]
    fn a_work_decline_is_the_hosts_not_judged_never_the_payers_refusal() {
        use bsv_sdk::script::NotJudgedCause;
        for cause in [
            NotJudgedCause::WorkBudgetExceeded {
                input: 3,
                budget: 10,
                work_done: 4,
            },
            NotJudgedCause::TransactionWorkBudgetExceeded {
                input: 3,
                limit: 10,
                total: 11,
            },
        ] {
            let verdict = Tap::new("", 0, 0)
                .settle(
                    Verdict::NotJudged {
                        offset: 42,
                        txid: [7; 32],
                        input: 3,
                        cause,
                    },
                    LastEntrySpend::NoUnprovenSpender,
                )
                .err()
                .unwrap();
            let reason = reason_of(&verdict);
            assert_eq!(
                reason,
                &UnverifiableReason::WorkNotJudged {
                    offset: 42,
                    txid: "07".repeat(32),
                    input: Some(3),
                    cause: format!("{cause:?}"),
                }
            );
            assert!(reason.is_work_decline() && !reason.is_server_side());
            assert!(!reason.is_memory_decline() && !reason.is_size_decline());
            let text = reason.to_string();
            assert!(text.starts_with("Not judged: "), "{text}");
            assert!(text.contains("work resource bound"), "{text}");
            assert!(!text.to_lowercase().contains("invalid"), "{text}");
        }
    }

    #[test]
    fn a_memory_decline_names_the_budget_in_force_whatever_the_limit_reports() {
        use bsv_sdk::script::{ScriptResource, ScriptResourceLimit};
        let txid = "07".repeat(32);
        for budget in [DEFAULT_STACK_MEMORY_LIMIT as u64, 8_000_000] {
            for resource in [
                ScriptResource::Stack,
                ScriptResource::AltStack,
                ScriptResource::ElementSize,
            ] {
                for reported in [budget, 4_096] {
                    let mut tap = Tap::new("", 0, 0);
                    tap.memory_budget = budget;
                    let verdict = tap
                        .settle(
                            Verdict::SpendRefused {
                                offset: 42,
                                txid: [7; 32],
                                input: Some(1),
                                why: SpendRefusal::Resource(ScriptResourceLimit::new(
                                    resource,
                                    reported,
                                    reported + 1,
                                )),
                            },
                            LastEntrySpend::NoUnprovenSpender,
                        )
                        .err()
                        .unwrap();
                    let reason = reason_of(&verdict);
                    assert_eq!(
                        reason,
                        &UnverifiableReason::MemoryNotJudged {
                            offset: 42,
                            txid: txid.clone(),
                            input: Some(1),
                            resource: format!("{resource:?}"),
                            budget,
                            attempted: reported + 1,
                        }
                    );
                    assert_eq!(
                        reason.to_string(),
                        format!(
                            "Not judged: this host declined memory for the script of input 1 of transaction {txid}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is {budget} bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins."
                        )
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn lone_leaf_at_nonzero_offset_is_a_named_payer_refusal() {
        use bsv_sdk::transaction::{MerklePath, MerklePathLeaf};
        let parent = proven_parent(vec![0x51], 1000);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (bytes, root) = beef_of(&[&parent, &subject], true);
        let mut beef = Beef::from_binary(&bytes).unwrap();
        let path = MerklePath {
            block_height: PROOF_HEIGHT,
            path: vec![vec![MerklePathLeaf::new_txid(
                1,
                bsv_sdk::Txid::from_hex(&root).unwrap(),
            )]],
        };
        let sdk_reason = path.compute_root(None).unwrap_err().to_string();
        assert!(sdk_reason.contains("0"), "{sdk_reason}");
        assert!(MerklePath::from_binary(&path.to_binary().unwrap()).is_err());
        beef.edit_bump(0, |bump| *bump = path).unwrap();
        let headers = Stub::root(&root);
        let verdict = full(&beef.to_binary().unwrap(), &headers).await;
        let reason = reason_of(&verdict);
        assert!(!reason.is_server_side());
        assert!(matches!(reason, UnverifiableReason::InvalidBeef { .. }));
        let text = reason.to_string();
        assert!(
            text.contains("offset") && text.contains("MissingSibling"),
            "{text}"
        );
        assert!(headers.asked().is_empty());
    }

    // ---- the stack-lean question: are the scripts run? ----

    /// The answer to the stack-lean question of 2026-10-09: an unproven
    /// transaction's inputs ARE executed against the parent outputs the
    /// BEEF carries. The parent is proven and locked to a key; the subject
    /// pays us correctly but offers no signature: `SpendRefused` naming the
    /// subject and its input, and no header is asked. 0.1.0 checked the
    /// structure alone (`Beef::verify_valid`) and answered `Verified` here.
    #[tokio::test]
    async fn an_unsigned_spend_of_a_proven_parent_is_spend_refused_and_asks_no_header() {
        let parent = proven_parent(p2pkh(&[7u8; 20]), 1000);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let headers = Stub::root(&root);
        let verdict = full(&beef, &headers).await;
        match reason_of(&verdict) {
            UnverifiableReason::SpendRefused {
                txid, input, why, ..
            } => {
                assert_eq!(*txid, subject.id());
                assert_eq!(*input, Some(0));
                assert!(why.starts_with("Script("), "{why}");
                assert!(!reason_of(&verdict).is_server_side());
            }
            other => panic!("expected SpendRefused, got {other:?}"),
        }
        assert!(
            headers.asked().is_empty(),
            "no header asked for a refused spend"
        );
        let shown = verdict.to_string();
        assert!(
            shown.contains(&subject.id()) && shown.contains("input 0"),
            "{shown}"
        );
        // The structure alone (the named opt-out) does not run the script
        // and reads the output: that is why it is opt-in by name.
        assert!(
            matches!(
                reason_of(&structural(&beef)),
                UnverifiableReason::RootsUnchecked {
                    satoshis: 1000,
                    roots: 1
                }
            ),
            "{:?}",
            structural(&beef)
        );
    }

    /// The same chain, spendable: the parent is locked to `OP_TRUE`, the
    /// subject's empty unlock satisfies it, the root is the header's. The
    /// honest proven payment of an unproven subject under a proven parent is
    /// `Verified`, and the service is asked once, at the proof's height.
    #[tokio::test]
    async fn an_unproven_subject_under_a_proven_parent_is_verified_when_it_spends() {
        let parent = proven_parent(OP_TRUE.to_vec(), 1000);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let headers = Stub::root(&root);
        assert_eq!(
            full(&beef, &headers).await,
            PaymentVerdict::Verified { satoshis: 1000 }
        );
        assert_eq!(headers.asked(), vec![PROOF_HEIGHT]);
        let verified = verify_brc29_payment_verified(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
            Some(&headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            verified,
            VerifiedPayment {
                satoshis: 1000,
                txid: subject.id()
            },
            "the subject's txid as the reader hashed it"
        );
    }

    /// A transaction that creates value is refused by the reader's value
    /// rule: `SpendRefused` with no input named.
    #[tokio::test]
    async fn a_transaction_that_creates_value_is_spend_refused() {
        let parent = proven_parent(OP_TRUE.to_vec(), 999);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let verdict = full(&beef, &Stub::root(&root)).await;
        assert!(
            matches!(
                reason_of(&verdict),
                UnverifiableReason::SpendRefused {
                    input: None,
                    why,
                    ..
                } if why == "CreatesValue"
            ),
            "{verdict:?}"
        );
    }

    /// A non-canonical BUMP count in an otherwise valid payment is the
    /// reader's BadVarint, before any header lookup, including the opt-out.
    #[tokio::test]
    async fn non_canonical_varint_is_bad_varint_at_the_payment_door() {
        let parent = proven_parent(OP_TRUE.to_vec(), 1000);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (mut beef, root) = beef_of(&[&parent, &subject], true);
        assert_eq!(
            full(&beef, &Stub::root(&root)).await,
            PaymentVerdict::Verified { satoshis: 1000 }
        );
        assert_eq!(beef[4], 1);
        beef.splice(4..5, [0xfd, 1, 0]);
        assert_eq!(
            verify_stream(&beef[..], RootsAskedAfter, None).unwrap(),
            Verdict::Invalid {
                offset: 4,
                kind: Kind::BadVarint,
                reason: Reason::BadVarint
            }
        );
        let headers = Stub::root(&root);
        for verdict in [full(&beef, &headers).await, structural(&beef)] {
            let reason = reason_of(&verdict);
            assert_eq!(
                *reason,
                UnverifiableReason::InvalidBeef {
                    offset: 4,
                    kind: "BadVarint".into(),
                    reason: "invalid BEEF at byte 4: BadVarint".into(),
                }
            );
            assert!(!reason.is_server_side());
            assert!(reason.to_string().contains("BadVarint"));
            assert!(reason.to_string().contains("offset 4"));
        }
        assert!(headers.asked().is_empty());
    }

    // ---- the no-root class (ruled 2026-10-09): the payer's side ----

    /// What the reader itself says of an unproven transaction with no
    /// input: invalid bytes at the transaction's leading byte,
    /// `Kind::NoInputs` (bsv-rs 0.4.1, bsv-stack-lean #58; the rule is the
    /// node's). Red at 0.4.0, whose reader read it as `Valid` with no root
    /// and left the refusal to the core's `NoProof`: the witness of the
    /// bump. The leading byte is at 7: the version (4), the BUMP count (1),
    /// the transaction count (1), the transaction's has-BUMP byte (1).
    #[test]
    fn what_the_reader_says_of_a_no_input_unproven_transaction() {
        let (alone, _) = beef_of(&[&rootless(&[(1000, OP_TRUE.to_vec())])], false);
        let verdict = verify_stream(&alone[..], RootsAskedAfter, None).unwrap();
        assert_eq!(
            verdict,
            Verdict::Invalid {
                offset: 7,
                kind: Kind::NoInputs,
                reason: Reason::NoInputs
            },
            "bsv-rs 0.4.1: a transaction with no input is invalid bytes"
        );
    }

    /// An unproven transaction with no input is invalid bytes to the reader
    /// (bsv-rs 0.4.1): alone or under a paying subject, the payment is
    /// `Unverifiable` with `InvalidBeef { kind: "NoInputs" }` at the
    /// transaction's leading byte, the offset in the words, the payer's
    /// side, and no header is asked. 0.4.0's reader read the bytes as valid
    /// with no root and the core's own `NoProof` refused them; that rule
    /// stays beneath the reader's
    /// (`the_doors_no_proof_stands_beneath_the_reader`).
    #[tokio::test]
    async fn a_transaction_with_no_input_and_no_proof_anchors_nothing() {
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (alone, _) = beef_of(&[&rootless(&[(1000, our_script_bytes())])], false);
        let (under, _) = beef_of(&[&parent, &subject], false);

        let headers = Stub::root("00".repeat(32).as_str());
        for (shape, beef) in [("alone", &alone), ("under a subject", &under)] {
            let verdict = full(beef, &headers).await;
            assert_eq!(
                *reason_of(&verdict),
                UnverifiableReason::InvalidBeef {
                    offset: 7,
                    kind: "NoInputs".into(),
                    reason: "invalid BEEF at byte 7: NoInputs".into()
                },
                "{shape}: the transaction with no input, at its leading byte"
            );
            assert!(!reason_of(&verdict).is_server_side(), "the payer's side");
            let shown = verdict.to_string();
            assert!(
                shown.contains("offset 7") && shown.contains("NoInputs"),
                "{shown}"
            );
        }
        assert!(headers.asked().is_empty());

        // The named opt-out reads the same bytes: invalid, even by name.
        assert!(matches!(
            reason_of(&structural(&under)),
            UnverifiableReason::InvalidBeef { offset: 7, kind, .. } if kind == "NoInputs"
        ));
    }

    /// The witness of bsv-stack-lean #58 (the captain ran it on 0.4.0 and
    /// 0.4.1, 2026-10-09): a parent with no input beside a proven stranger
    /// whose BUMP is the only proof in the BEEF, the subject paying us out
    /// of that parent, the stranger's root the header's. Refused, never
    /// `Verified`, the payer's side, and the stranger's root is never asked
    /// of the header service. On 0.4.0 the core's tap refused it as
    /// `NoProof` naming the parent; on 0.4.1 the reader refuses it as
    /// `NoInputs` at the parent's leading byte, which is what this asserts.
    #[tokio::test]
    async fn witness_no_input_parent_beside_a_proven_stranger_is_refused() {
        let stranger = spending(&rootless(&[(1, vec![0x52])]), &[(1, vec![0x51])]);
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (beef, root) = beef_of(&[&stranger, &parent, &subject], true);
        let headers = Stub::root(&root);
        let verdict = full(&beef, &headers).await;
        println!("witness (core): {verdict}");
        assert_ne!(verdict, PaymentVerdict::Verified { satoshis: 1000 });
        assert!(
            matches!(reason_of(&verdict), UnverifiableReason::InvalidBeef { kind, .. } if kind == "NoInputs"),
            "{verdict:?}"
        );
        assert!(!reason_of(&verdict).is_server_side(), "the payer's side");
        assert!(
            headers.asked().is_empty(),
            "the stranger's root is never asked"
        );
        // The same bytes through the named opt-out: refused the same way.
        assert!(matches!(
            reason_of(&structural(&beef)),
            UnverifiableReason::InvalidBeef { kind, .. } if kind == "NoInputs"
        ));
    }

    /// The door's own rule, beneath the reader's. Were the reader to read a
    /// transaction with no input as valid with no root (bsv-rs 0.4.0's
    /// word), the tap refuses the payment `NoProof` naming that
    /// transaction; and a valid reading of a BEEF with no BUMP is `NoProof`
    /// naming the subject. Unreachable through bsv-rs 0.4.1's reader, which
    /// refuses the first shape as `NoInputs` (its decoder, before the tap
    /// sees the element) and the second as `InputNamesNoElement` or
    /// `StubNotProven` (every ancestry ends at a proven transaction or a
    /// proven txid-only entry, so a valid BEEF that pays carries a BUMP):
    /// kept as defense in depth and exercised here on the tap, the reader's
    /// word supplied.
    #[test]
    fn the_doors_no_proof_stands_beneath_the_reader() {
        let expected = our_script();
        let valid_no_root = || Verdict::Valid {
            subject: None,
            roots: vec![],
        };
        let refused = |settled: Result<Settled, PaymentVerdict>| settled.err().expect("refused");

        // A parent with no input under the subject, the elements built by
        // hand: the parent is named.
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let mut tap = Tap::new(&expected, 0, 1000);
        tap.note(&element_of(&parent, OP_TRUE, 7));
        tap.note(&element_of(&subject, &our_script_bytes(), 40));
        assert_eq!(
            refused(tap.settle(valid_no_root(), LastEntrySpend::NoUnprovenSpender)),
            PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::NoProof { txid: parent.id() }
            }
        );

        // No BUMP at all, every transaction with an input, the bytes fed
        // through the tee as the reader's source: the subject is named.
        let parent = spending(&rootless(&[(1, vec![0x52])]), &[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (no_bump, _) = beef_of(&[&parent, &subject], false);
        let mut tap = Tap::new(&expected, 0, 1000);
        let mut tee = Tee {
            source: &no_bump[..],
            tap: &mut tap,
        };
        std::io::copy(&mut tee, &mut std::io::sink()).unwrap();
        assert_eq!(
            refused(tap.settle(valid_no_root(), LastEntrySpend::NoUnprovenSpender)),
            PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::NoProof { txid: subject.id() }
            }
        );
        // The reader's own word for those bytes: the parent's input names a
        // transaction the BEEF does not carry.
        assert!(matches!(
            verify_stream(&no_bump[..], RootsAskedAfter, None).unwrap(),
            Verdict::Invalid {
                kind: Kind::InputNamesNoElement,
                ..
            }
        ));
    }

    /// The owned vector shapes of 2026-10-09. `spv-incomplete-beef`: the
    /// subject alone, its input naming a parent the BEEF does not carry.
    /// `spv-no-root`: the subject and its parent, neither proven, the
    /// parent's input naming a transaction the BEEF does not carry. The
    /// reader refuses both as invalid bytes (`InputNamesNoElement`), naming
    /// the transaction that is absent; the payer's side, no header asked.
    #[tokio::test]
    async fn the_no_root_vector_shapes_are_payer_side_and_name_the_absent_transaction() {
        let headers = Stub::root("00".repeat(32).as_str());
        // spv-incomplete-beef: `payment_tx` spends 11..11, which is not carried.
        let incomplete = beef_with_unproven_payment(&our_script(), 1000);
        let verdict = full(&incomplete, &headers).await;
        match reason_of(&verdict) {
            UnverifiableReason::InvalidBeef {
                offset,
                kind,
                reason,
            } => {
                assert_eq!(kind, "InputNamesNoElement");
                assert_eq!(
                    *offset, 12,
                    "the input's previous txid: 4 + 1 + 1 + 1 + 4 + 1"
                );
                assert!(reason.contains(&"11".repeat(32)), "{reason}");
            }
            other => panic!("expected InvalidBeef, got {other:?}"),
        }
        assert!(!reason_of(&verdict).is_server_side());
        assert!(verdict.to_string().contains(&"11".repeat(32)), "{verdict}");

        // spv-no-root: parent (spends 11..11) + subject (spends parent:0).
        let parent = payment_tx(&hex::encode(OP_TRUE), 1000);
        let subject = spending(&parent, &[(1000, our_script_bytes())]);
        let (no_root, _) = beef_of(&[&parent, &subject], false);
        let verdict = full(&no_root, &headers).await;
        assert!(
            matches!(
                reason_of(&verdict),
                UnverifiableReason::InvalidBeef { kind, reason, .. }
                    if kind == "InputNamesNoElement" && reason.contains(&"11".repeat(32))
            ),
            "{verdict:?}"
        );
        assert!(headers.asked().is_empty());
    }

    // ---- the service and the roots ----

    /// `verify_brc29_payment` with no service is `NoHeaderService` for a
    /// payment that would otherwise pass: never `Verified`, never a skipped
    /// root check. The gate runs before the bytes are read, so garbage
    /// bytes under a missing service are also `NoHeaderService` (the 0.3.x
    /// regression stays refused).
    #[tokio::test]
    async fn no_header_service_is_refused_before_the_bytes_are_read() {
        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        for bytes in [&beef[..], &[0u8; 16][..], &b"garbage"[..]] {
            let verdict = verify_brc29_payment(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                bytes,
                0,
                1000,
                None::<&NoService>,
                None,
            )
            .await
            .unwrap();
            assert_eq!(verdict, PaymentVerdict::NoHeaderService);
        }
        // `Some(&NoService)` by mistake: every lookup errors, so the root
        // goes unchecked and the verdict is a server-side `Unverifiable`,
        // never `Verified`.
        let verdict = verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
            Some(&NoService),
            None,
        )
        .await
        .unwrap();
        assert!(verdict.is_server_side_unverifiable(), "{verdict:?}");
    }

    /// End to end on a correct, proven payment (T1: an honest BEEF parses)
    /// with the header service stubbed: asked exactly once, at the proof's
    /// height; a matching header in either case is `Verified`, a different
    /// one is `RootMismatch` naming the height and root, and a service that
    /// cannot answer is `HeaderLookupFailed` at that height with the
    /// service's words: the server's side.
    #[tokio::test]
    async fn spv_outcomes_table() {
        let (beef, txid) = beef_with_proven_payment(&our_script(), 1000);

        let headers = Stub::root(&txid);
        assert_eq!(
            full(&beef, &headers).await,
            PaymentVerdict::Verified { satoshis: 1000 }
        );
        assert_eq!(headers.asked(), vec![PROOF_HEIGHT]);

        assert_eq!(
            full(&beef, &Stub::root(&txid.to_ascii_uppercase())).await,
            PaymentVerdict::Verified { satoshis: 1000 },
            "root compare is case-insensitive"
        );

        let headers = Stub::root("00".repeat(32).as_str());
        assert_eq!(
            full(&beef, &headers).await,
            PaymentVerdict::RootMismatch {
                height: PROOF_HEIGHT,
                root: txid.clone()
            }
        );
        assert_eq!(headers.asked(), vec![PROOF_HEIGHT]);

        let headers = Stub::answering(Err(ServiceError::new("fetch height: timeout")));
        let verdict = full(&beef, &headers).await;
        assert_eq!(
            verdict,
            PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::HeaderLookupFailed {
                    height: PROOF_HEIGHT,
                    reason: "fetch height: timeout".into()
                }
            }
        );
        assert!(verdict.is_server_side_unverifiable());
        assert_eq!(headers.asked(), vec![PROOF_HEIGHT]);

        let verdict = full(&beef, &Stub::answering(Ok(None))).await;
        assert!(
            matches!(
                reason_of(&verdict),
                UnverifiableReason::HeaderLookupFailed {
                    height: PROOF_HEIGHT,
                    ..
                }
            ),
            "a height the service has not indexed is unanswered: {verdict:?}"
        );
    }

    /// A refusal of the output is answered before any header is asked, and
    /// the BEEF's own fault before the output is judged.
    #[tokio::test]
    async fn the_output_is_judged_before_any_lookup_and_the_bytes_before_the_output() {
        let (underpaid, root) = beef_with_proven_payment(&our_script(), 999);
        let headers = Stub::root(&root);
        assert_eq!(
            full(&underpaid, &headers).await,
            PaymentVerdict::Underpaid {
                paid: 999,
                required: 1000
            }
        );
        assert!(headers.asked().is_empty());

        let other = crate::brc29::expected_locking_script(
            SERVER_KEY,
            &sender_identity(),
            "stale",
            "suffix",
        )
        .unwrap();
        let (wrong, root) = beef_with_proven_payment(&other, 5000);
        let headers = Stub::root(&root);
        assert!(matches!(
            full(&wrong, &headers).await,
            PaymentVerdict::WrongScript { .. }
        ));
        assert!(headers.asked().is_empty());

        // The subject pays the wrong script AND names a parent the BEEF does
        // not carry: the reading stops at the invalid bytes.
        let orphan = spending(&rootless(&[(1, vec![0x52])]), &[(1000, vec![0x53])]);
        let (beef, _) = beef_of(&[&orphan], false);
        assert!(matches!(
            reason_of(&full(&beef, &headers).await),
            UnverifiableReason::InvalidBeef { kind, .. } if kind == "InputNamesNoElement"
        ));

        // Garbage leads with no BEEF version word.
        let verdict = full(&[0u8; 16], &headers).await;
        assert!(
            matches!(
                reason_of(&verdict),
                UnverifiableReason::InvalidBeef { offset: 0, kind, .. } if kind == "BadVersion"
            ),
            "{verdict:?}"
        );
        // A raw transaction is no BEEF either.
        let raw = payment_tx(&our_script(), 1000).to_binary();
        assert!(matches!(
            reason_of(&full(&raw, &headers).await),
            UnverifiableReason::InvalidBeef { offset: 0, kind, .. } if kind == "BadVersion"
        ));
        assert!(headers.asked().is_empty());
    }

    /// A BEEF with no transaction pays nothing; a subject without the named
    /// output is `OutputMissing`.
    #[tokio::test]
    async fn no_transaction_and_no_output_are_the_payers_side() {
        let headers = Stub::root("00".repeat(32).as_str());
        let empty = Beef::new().to_binary().unwrap();
        assert_eq!(
            *reason_of(&full(&empty, &headers).await),
            UnverifiableReason::NoTransaction
        );
        let (beef, root) = beef_with_proven_payment(&our_script(), 1000);
        let verdict = verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            2,
            1000,
            Some(&Stub::root(&root)),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            *reason_of(&verdict),
            UnverifiableReason::OutputMissing {
                output_index: 2,
                output_count: 1
            }
        );
    }

    /// The sender's key not deriving is the payer's; the server's is the
    /// host's own fault, before the bytes are read.
    #[tokio::test]
    async fn key_derivation_sides() {
        let (beef, root) = beef_with_proven_payment(&our_script(), 1000);
        let headers = Stub::root(&root);
        let verdict = verify_brc29_payment(
            SERVER_KEY,
            "not-a-key",
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
            Some(&headers),
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            reason_of(&verdict),
            UnverifiableReason::KeyDerivation(_)
        ));
        let fault = verify_brc29_payment(
            "zz",
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
            Some(&headers),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(fault, PaymentFault::KeyDerivation(_)), "{fault}");
        assert!(headers.asked().is_empty());
    }

    /// A BUMP at a height no header service can be asked for is the
    /// reader's own `RootNotCarried`, never asked at the height's low bits.
    #[tokio::test]
    async fn a_height_beyond_u32_is_a_root_not_carried() {
        let tx = payment_tx(&our_script(), 1000);
        let raw = tx.to_binary();
        let txid = bsv_sdk::primitives::sha256d(&raw);
        let height = u64::from(u32::MAX) + 1 + u64::from(PROOF_HEIGHT);
        let mut v = bsv_sdk::transaction::BEEF_V2.to_le_bytes().to_vec();
        v.push(1);
        v.push(0xFF);
        v.extend_from_slice(&height.to_le_bytes());
        v.extend_from_slice(&[1, 1, 0, 2]);
        v.extend_from_slice(&txid);
        v.extend_from_slice(&[1, 1, 0]);
        v.extend_from_slice(&raw);
        let headers = Stub::root(&tx.id());
        let verdict = full(&v, &headers).await;
        assert!(
            matches!(
                reason_of(&verdict),
                UnverifiableReason::InvalidBeef { offset: 5, kind, reason }
                    if *kind == format!("{:?}", Kind::RootNotCarried) && reason.contains(&height.to_string())
            ),
            "{verdict:?}"
        );
        assert!(headers.asked().is_empty());
    }

    // ---- with no Atomic prefix: the payment is the transaction written last ----

    /// A transaction spending `parent:vout` with an empty unlock.
    fn spending_output(parent: &Transaction, vout: u32, outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = rootless(outputs);
        let mut input = bsv_sdk::transaction::TransactionInput::new(parent.txid(), vout);
        input.unlocking_script = Some(bsv_sdk::script::UnlockingScript::new());
        tx.inputs_mut().push(input);
        tx
    }

    /// A V2 BEEF of `txs` in the order given (written by hand: the writer
    /// sorts), `txs[proven]` proven by a one-leaf BUMP at `PROOF_HEIGHT`.
    /// Returns the BEEF and the root (the proven txid).
    fn beef_written(txs: &[&Transaction], proven: usize) -> (Vec<u8>, String) {
        use bsv_sdk::primitives::{sha256d, to_var_int};
        let mut v = bsv_sdk::transaction::BEEF_V2.to_le_bytes().to_vec();
        v.push(1);
        v.extend(to_var_int(u64::from(PROOF_HEIGHT)));
        v.extend_from_slice(&[1, 1, 0, 2]);
        v.extend_from_slice(&sha256d(&txs[proven].to_binary()));
        v.extend(to_var_int(txs.len() as u64));
        for (i, tx) in txs.iter().enumerate() {
            v.extend_from_slice(if i == proven { &[1, 0][..] } else { &[0][..] });
            v.extend_from_slice(&tx.to_binary());
        }
        (v, txs[proven].id())
    }

    /// `beef` under an Atomic prefix naming `subject`.
    fn atomic(subject: &Transaction, beef: &[u8]) -> Vec<u8> {
        let mut v = bsv_sdk::transaction::ATOMIC_BEEF.to_le_bytes().to_vec();
        v.extend_from_slice(&bsv_sdk::primitives::sha256d(&subject.to_binary()));
        v.extend_from_slice(beef);
        v
    }

    /// `bytes`, `chunk` bytes at a time.
    struct Chunked<'a> {
        bytes: &'a [u8],
        chunk: usize,
    }
    impl AsyncByteSource for Chunked<'_> {
        async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            if self.bytes.is_empty() {
                return Ok(None);
            }
            let (head, rest) = self.bytes.split_at(self.chunk.min(self.bytes.len()));
            self.bytes = rest;
            Ok(Some(head.to_vec()))
        }
    }

    /// Every door that takes a subject from a BEEF: the full check (slice
    /// and stream, in chunks), the structural-only check and the output-only
    /// check, in that order.
    async fn every_door(beef: &[u8], service: &Stub) -> Vec<PaymentVerdict> {
        let mut verdicts = vec![full(beef, service).await];
        for chunk in [1, 7, 4096] {
            let streamed = verify_brc29_payment_stream(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &mut Chunked { bytes: beef, chunk },
                0,
                1000,
                Some(service),
                None,
            )
            .await
            .unwrap();
            verdicts.push(match streamed {
                Ok(paid) => PaymentVerdict::Verified {
                    satoshis: paid.satoshis,
                },
                Err(word) => word,
            });
        }
        verdicts.push(structural(beef));
        verdicts.push(
            crate::verify_payment_output(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                beef,
                0,
                1000,
            )
            .unwrap(),
        );
        verdicts
    }

    #[tokio::test]
    async fn with_no_prefix_a_last_transaction_another_entry_spends_is_the_doors_own_refusal() {
        // The proven parent pays the price to the server's key at 0 and
        // OP_TRUE at 1; the child, written first, spends output 1. Every door
        // that takes a subject from the BEEF answers its own word, asks no
        // header and reads no output verdict.
        let parent = spending(
            &rootless(&[(1, vec![0x52])]),
            &[(1000, our_script_bytes()), (1000, OP_TRUE.to_vec())],
        );
        let child = spending_output(&parent, 1, &[(1000, vec![0x52])]);
        let (beef, root) = beef_written(&[&child, &parent], 1);
        let service = Stub::root(&root);
        let refusal = UnverifiableReason::SubjectNotLast {
            last: parent.id(),
            spent_by: child.id(),
        };
        for verdict in every_door(&beef, &service).await {
            assert_eq!(
                verdict,
                PaymentVerdict::Unverifiable {
                    reason: refusal.clone()
                }
            );
        }
        assert_eq!(crate::payment_subject_txid(&beef), Err(refusal.clone()));
        assert!(service.asked().is_empty());
        assert_eq!(
            refusal.to_string(),
            format!(
                "This door judges the transaction written last: write the payment last. The transaction written last is {}; {}, written before it, spends it.",
                parent.id(),
                child.id()
            )
        );
        // The child spends the server's output itself (no signature): the
        // full check's reader refuses the spend as it reads; every door that
        // reads no script answers the door's own word.
        let child = spending_output(&parent, 0, &[(1000, vec![0x52])]);
        let (beef, _) = beef_written(&[&child, &parent], 1);
        assert!(matches!(
            reason_of(&full(&beef, &service).await),
            UnverifiableReason::SpendRefused { .. }
        ));
        let refusal = UnverifiableReason::SubjectNotLast {
            last: parent.id(),
            spent_by: child.id(),
        };
        assert_eq!(reason_of(&structural(&beef)), &refusal);
        assert_eq!(
            crate::verify_payment_output(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &beef,
                0,
                1000
            )
            .unwrap(),
            PaymentVerdict::Unverifiable {
                reason: refusal.clone()
            }
        );
        assert_eq!(crate::payment_subject_txid(&beef), Err(refusal));
    }

    #[tokio::test]
    async fn the_same_transactions_written_in_order_or_named_by_a_prefix_are_judged_by_their_output(
    ) {
        let parent = spending(
            &rootless(&[(1, vec![0x52])]),
            &[(1000, vec![0x52]), (1000, OP_TRUE.to_vec())],
        );
        let child = spending_output(&parent, 1, &[(1000, our_script_bytes())]);
        let (plain, root) = beef_written(&[&parent, &child], 0);
        let atomic = atomic(&child, &plain);
        let service = Stub::root(&root);
        for beef in [&plain, &atomic] {
            let mut doors = every_door(beef, &service).await;
            let structural_only = doors.remove(doors.len() - 2);
            for verdict in doors {
                assert_eq!(verdict, PaymentVerdict::Verified { satoshis: 1000 });
            }
            assert_eq!(
                *reason_of(&structural_only),
                UnverifiableReason::RootsUnchecked {
                    satoshis: 1000,
                    roots: 1
                }
            );
            assert_eq!(crate::payment_subject_txid(beef), Ok(child.id()));
        }
    }

    /// A V2 BEEF of `entries` in the order given (written by hand: the
    /// writer sorts), each a raw transaction or, for `(tx, false)`, its txid
    /// alone; the transactions at `proven` are the leaves, in that order, of
    /// one BUMP of one level at `PROOF_HEIGHT`. Returns the BEEF and the
    /// root (display hex).
    fn beef_entries(
        entries: &[(&Transaction, bool)],
        proven: &[&Transaction],
    ) -> (Vec<u8>, String) {
        use bsv_sdk::primitives::{sha256d, to_var_int};
        let leaf = |tx: &Transaction| sha256d(&tx.to_binary());
        let mut v = bsv_sdk::transaction::BEEF_V2.to_le_bytes().to_vec();
        v.push(1);
        v.extend(to_var_int(u64::from(PROOF_HEIGHT)));
        v.push(1);
        v.extend(to_var_int(proven.len() as u64));
        for (offset, tx) in proven.iter().enumerate() {
            v.extend(to_var_int(offset as u64));
            v.push(2);
            v.extend_from_slice(&leaf(tx));
        }
        let mut root = match proven {
            [one] => leaf(one).to_vec(),
            [left, right] => sha256d(&[leaf(left), leaf(right)].concat()).to_vec(),
            _ => unreachable!("one or two leaves"),
        };
        root.reverse();
        v.extend(to_var_int(entries.len() as u64));
        for (tx, raw) in entries {
            if !raw {
                v.push(2);
                v.extend_from_slice(&leaf(tx));
            } else if proven.iter().any(|p| p.id() == tx.id()) {
                v.extend_from_slice(&[1, 0]);
                v.extend_from_slice(&tx.to_binary());
            } else {
                v.push(0);
                v.extend_from_slice(&tx.to_binary());
            }
        }
        (v, hex::encode(root))
    }

    #[tokio::test]
    async fn with_no_prefix_a_last_transaction_also_written_before_it_is_not_determined() {
        // P proven pays OP_TRUE; T spends P:0 and pays the price to the
        // server's key at 0 and OP_TRUE at 1; E spends T:1. T is written
        // last and also written before E: the reader cannot tell whether an
        // entry spends the transaction written last, and every door refuses
        // with its own word, asks no header and judges no output.
        let p = spending(&rootless(&[(1, vec![0x52])]), &[(5000, OP_TRUE.to_vec())]);
        let t = spending(&p, &[(1000, our_script_bytes()), (1000, OP_TRUE.to_vec())]);
        let e = spending_output(&t, 1, &[(1000, vec![0x52])]);
        let (beef, root) = beef_written(&[&p, &t, &e, &t], 0);
        let service = Stub::root(&root);
        let refusal = UnverifiableReason::SubjectNotDetermined {
            last: t.id(),
            reason: "RepeatedLastEntry".into(),
        };
        for verdict in every_door(&beef, &service).await {
            assert_eq!(
                verdict,
                PaymentVerdict::Unverifiable {
                    reason: refusal.clone()
                }
            );
        }
        assert_eq!(crate::payment_subject_txid(&beef), Err(refusal.clone()));
        assert!(service.asked().is_empty());
        assert!(!refusal.is_server_side());
        assert_eq!(
            refusal.to_string(),
            format!(
                "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: {}, written last, is also written before it. Write each transaction once with the payment last, or name the payment with an Atomic prefix.",
                t.id()
            )
        );
        // The payment's txid alone written first, a child spending it, then
        // the payment in full: the full check's reader refuses the child's
        // spend of a txid-only parent as it reads; every door that reads no
        // script answers the door's own word.
        let paying = spending(
            &rootless(&[(1, vec![0x52])]),
            &[(1000, our_script_bytes()), (1000, OP_TRUE.to_vec())],
        );
        let child = spending_output(&paying, 1, &[(1000, vec![0x52])]);
        let (beef, root) = beef_entries(
            &[(&paying, false), (&child, true), (&paying, true)],
            &[&paying],
        );
        let service = Stub::root(&root);
        assert!(matches!(
            reason_of(&full(&beef, &service).await),
            UnverifiableReason::SpendRefused { .. }
        ));
        let refusal = UnverifiableReason::SubjectNotDetermined {
            last: paying.id(),
            reason: "RepeatedLastEntry".into(),
        };
        assert_eq!(reason_of(&structural(&beef)), &refusal);
        assert_eq!(
            crate::verify_payment_output(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &beef,
                0,
                1000
            )
            .unwrap(),
            PaymentVerdict::Unverifiable {
                reason: refusal.clone()
            }
        );
        assert_eq!(crate::payment_subject_txid(&beef), Err(refusal));
    }

    #[tokio::test]
    async fn with_no_prefix_a_proven_entry_that_spends_the_last_transaction_leaves_it_the_payment()
    {
        // G proven pays OP_TRUE; L spends G:0 and pays the price to the
        // server's key at 0 and OP_TRUE at 1; Q, proven by the same BUMP,
        // spends L:1 and is written before it. The door counts the spenders
        // the reader judges, the unproven ones: a proven entry is a mined
        // transaction whose root the door holds to a header, so L, written
        // last, is the payment and is judged by its output.
        let g = spending(&rootless(&[(1, vec![0x52])]), &[(5000, OP_TRUE.to_vec())]);
        let l = spending(&g, &[(1000, our_script_bytes()), (1000, OP_TRUE.to_vec())]);
        let q = spending_output(&l, 1, &[(1000, vec![0x52])]);
        let (beef, root) = beef_entries(&[(&g, true), (&q, true), (&l, true)], &[&g, &q]);
        let service = Stub::root(&root);
        let mut doors = every_door(&beef, &service).await;
        let structural_only = doors.remove(doors.len() - 2);
        for verdict in doors {
            assert_eq!(verdict, PaymentVerdict::Verified { satoshis: 1000 });
        }
        assert_eq!(
            *reason_of(&structural_only),
            UnverifiableReason::RootsUnchecked {
                satoshis: 1000,
                roots: 1
            }
        );
        assert_eq!(crate::payment_subject_txid(&beef), Ok(l.id()));
    }

    #[tokio::test]
    async fn a_beef_with_no_transaction_in_full_pays_nothing_at_every_door() {
        // No entry at all, and a payment's txid alone: no transaction is
        // written in full, so nothing pays. The full and structural checks
        // answer `NoTransaction`; the output check and the subject's txid
        // answer that the BEEF carries no subject to read.
        let paying = spending(&rootless(&[(1, vec![0x52])]), &[(1000, our_script_bytes())]);
        let (stub, root) = beef_entries(&[(&paying, false)], &[&paying]);
        let empty = Beef::new().to_binary().unwrap();
        for (beef, unreadable) in [
            (&empty, "No transactions in BEEF".to_string()),
            (
                &stub,
                format!("Transaction {} not found in BEEF", paying.id()),
            ),
        ] {
            let service = Stub::root(&root);
            let mut doors = every_door(beef, &service).await;
            let output_only = doors.pop().unwrap();
            for verdict in doors {
                assert_eq!(*reason_of(&verdict), UnverifiableReason::NoTransaction);
            }
            assert!(
                matches!(reason_of(&output_only), UnverifiableReason::MalformedTransaction(text) if text.contains(&unreadable)),
                "{output_only:?}"
            );
            assert!(matches!(
                crate::payment_subject_txid(beef),
                Err(UnverifiableReason::MalformedTransaction(text)) if text.contains(&unreadable)
            ));
        }
    }

    /// The door's rule for a BEEF with no Atomic prefix is the reader's own
    /// answer (`last_entry_spend`): the tap keeps no state that grows with
    /// the bundle, and the subject reader parses a payment once.
    #[test]
    fn the_rule_for_a_beef_with_no_prefix_is_the_readers_answer() {
        let doors = include_str!("payment_verify.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert_eq!(
            doors.matches(".last_entry_spend()").count(),
            2,
            "both readers ask"
        );
        assert!(!doors.contains("HashMap") && !doors.contains("HashSet"));
        let subject = include_str!("brc29.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(subject.contains(".last_entry_spend()"));
        assert_eq!(
            subject.matches("from_beef").count() + subject.matches("from_binary").count(),
            1,
            "one parse"
        );
    }

    /// A header service answering `root` at every height and a tip at
    /// `tip_height`, counting the tips asked.
    struct TipStub {
        root: String,
        tip_height: u32,
        tips_asked: std::cell::Cell<u32>,
    }
    impl HeaderService for TipStub {
        async fn mining_tip(&self) -> Result<Option<ChainTip>, ServiceError> {
            self.tips_asked.set(self.tips_asked.get() + 1);
            Ok(Some(
                ChainTip::new(self.tip_height, 1_700_000_000)
                    .with_genesis_height(620_538)
                    .with_csv_height(419_328),
            ))
        }
        async fn merkle_root(&self, _height: u32) -> Result<Option<MerkleRoot>, ServiceError> {
            Ok(Some(MerkleRoot::new(&self.root)))
        }
    }

    /// The full check over `beef`, whole and in chunks of 1 and 7 bytes,
    /// each with a header service of its own: each door's verdict and the
    /// tips it asked.
    async fn full_doors_with_tip(beef: &[u8], root: &str) -> Vec<(PaymentVerdict, u32)> {
        let service = || TipStub {
            root: root.to_string(),
            tip_height: 900_000,
            tips_asked: std::cell::Cell::new(0),
        };
        let whole = service();
        let verdict = verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            beef,
            0,
            1000,
            Some(&whole),
            None,
        )
        .await
        .unwrap();
        let mut doors = vec![(verdict, whole.tips_asked.get())];
        for chunk in [1, 7] {
            let streamed = service();
            let verdict = match verify_brc29_payment_stream(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &mut Chunked { bytes: beef, chunk },
                0,
                1000,
                Some(&streamed),
                None,
            )
            .await
            .unwrap()
            {
                Ok(paid) => PaymentVerdict::Verified {
                    satoshis: paid.satoshis,
                },
                Err(word) => word,
            };
            doors.push((verdict, streamed.tips_asked.get()));
        }
        doors
    }

    #[tokio::test]
    async fn a_spend_of_a_coinbase_asks_the_tip_whichever_is_written_first() {
        // A coinbase proven at PROOF_HEIGHT pays OP_TRUE; the child spends it
        // and pays the price to the server's key. The host's tip is at
        // 900,000, so the coinbase is mature: the door asks the tip once,
        // whether the coinbase is written before its spender or after it.
        let mut coinbase = Transaction::new();
        let mut input = bsv_sdk::transaction::TransactionInput::new(
            bsv_sdk::Txid::from_display_bytes([0; 32]),
            u32::MAX,
        );
        input.unlocking_script =
            Some(bsv_sdk::script::UnlockingScript::from_binary(&[3, 0x50, 0xf8, 0x0c]).unwrap());
        coinbase.inputs_mut().push(input);
        coinbase
            .add_output(bsv_sdk::transaction::TransactionOutput::new(
                5000,
                bsv_sdk::script::LockingScript::from_binary(OP_TRUE).unwrap(),
            ))
            .unwrap();
        let child = spending(&coinbase, &[(1000, our_script_bytes())]);
        let (in_order, root) = beef_written(&[&coinbase, &child], 0);
        let (child_first, _) = beef_written(&[&child, &coinbase], 1);
        let named = atomic(&child, &child_first);
        for (verdict, asked) in full_doors_with_tip(&in_order, &root).await {
            assert_eq!(verdict, PaymentVerdict::Verified { satoshis: 1000 });
            assert_eq!(asked, 1);
        }
        // Written after its spender with no prefix, the coinbase is the
        // transaction written last, which the child spends: the door's own
        // answer, once the reader has judged the spend with the tip.
        for (verdict, asked) in full_doors_with_tip(&child_first, &root).await {
            assert_eq!(
                verdict,
                PaymentVerdict::Unverifiable {
                    reason: UnverifiableReason::SubjectNotLast {
                        last: coinbase.id(),
                        spent_by: child.id(),
                    }
                }
            );
            assert_eq!(asked, 1);
        }
        for (verdict, asked) in full_doors_with_tip(&named, &root).await {
            assert_eq!(verdict, PaymentVerdict::Verified { satoshis: 1000 });
            assert_eq!(asked, 1);
        }
    }

    /// The named opt-out keeps every offline check (the structure, the
    /// output, the proof's presence) and answers a proof with roots
    /// `RootsUnchecked`, by name, carrying the amount.
    #[test]
    fn structural_only_keeps_offline_checks_and_names_the_skip() {
        let (proven, _) = beef_with_proven_payment(&our_script(), 1000);
        assert_eq!(
            *reason_of(&structural(&proven)),
            UnverifiableReason::RootsUnchecked {
                satoshis: 1000,
                roots: 1
            }
        );
        let shown = structural(&proven).to_string();
        assert!(
            shown.contains("structural-only") && shown.contains("1 merkle root"),
            "{shown}"
        );

        let unproven = beef_with_unproven_payment(&our_script(), 1000);
        assert!(matches!(
            reason_of(&structural(&unproven)),
            UnverifiableReason::InvalidBeef { kind, .. } if kind == "InputNamesNoElement"
        ));

        let (underpaid, _) = beef_with_proven_payment(&our_script(), 999);
        assert!(matches!(
            structural(&underpaid),
            PaymentVerdict::Underpaid { .. }
        ));

        assert!(matches!(
            reason_of(&structural(&[0u8; 16])),
            UnverifiableReason::InvalidBeef { kind, .. } if kind == "BadVersion"
        ));
    }

    /// A deep honest chain: one proven parent and a few thousand unproven
    /// links, each spending the one before with its empty unlock against
    /// `OP_TRUE`, the last paying us. The reader runs every script and
    /// answers `Verified`; nothing is refused for the count (the chain is
    /// well within the door's figure of bytes).
    #[tokio::test]
    async fn a_deep_honest_chain_is_verified_whole() {
        const LINKS: usize = 3_000;
        let mut txs: Vec<Transaction> = Vec::with_capacity(LINKS + 1);
        txs.push(proven_parent(OP_TRUE.to_vec(), 1000));
        for i in 0..LINKS {
            let lock = if i + 1 == LINKS {
                our_script_bytes()
            } else {
                OP_TRUE.to_vec()
            };
            let next = spending(&txs[i], &[(1000, lock)]);
            txs.push(next);
        }
        let refs: Vec<&Transaction> = txs.iter().collect();
        let (beef, root) = beef_of(&refs, true);
        let headers = Stub::root(&root);
        let verified = verify_brc29_payment_verified(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
            Some(&headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(verified.satoshis, 1000);
        assert_eq!(verified.txid, txs[LINKS].id());
        assert_eq!(headers.asked(), vec![PROOF_HEIGHT]);
    }

    /// Two BUMPs at one height with two roots are two questions: the one
    /// the header does not carry is a mismatch, whichever is asked first.
    #[tokio::test]
    async fn two_roots_at_one_height_are_two_questions() {
        let (honest, honest_root) = beef_with_proven_payment(&our_script(), 1000);
        let mut beef = Beef::from_binary(&honest).unwrap();
        let forged = payment_tx(&hex::encode([0x53]), 5);
        beef.merge_bump(
            bsv_sdk::transaction::MerklePath::new(
                PROOF_HEIGHT,
                vec![vec![bsv_sdk::transaction::MerklePathLeaf::new_txid(
                    0,
                    forged.txid(),
                )]],
            )
            .unwrap(),
        );
        // The forged stranger proven by its own BUMP, then the honest payment
        // last so it stays the subject.
        let subject = Transaction::from_beef(&honest, None).unwrap();
        let mut rebuilt = Beef::new();
        for bump in beef.bumps().to_vec() {
            rebuilt.merge_bump(bump);
        }
        rebuilt.merge_raw_tx(forged.to_binary(), Some(1)).unwrap();
        rebuilt.merge_raw_tx(subject.to_binary(), Some(0)).unwrap();
        let bytes = rebuilt.to_binary().unwrap();
        let headers = Stub::root(&honest_root);
        let verdict = full(&bytes, &headers).await;
        assert_eq!(
            verdict,
            PaymentVerdict::RootMismatch {
                height: PROOF_HEIGHT,
                root: forged.id()
            },
            "the forged root at the honest height is held to the header"
        );
    }
}
