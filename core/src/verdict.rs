//! The words a BRC-29 payment check answers with: one enum, no booleans.
//! The rule behind it: a payment verifier answers in words, never a
//! boolean, fails closed without a header service, and never serves on a
//! root it could not check.
//!
//! A host collapses the words to "serve" or "refuse" in ONE visible match.
//! Only [`PaymentVerdict::Verified`] serves. [`PaymentVerdict::NoHeaderService`]
//! is the server's own fault and is answered as a 5xx, never as a client
//! error. [`PaymentVerdict::Unverifiable`] is a refusal too, and its
//! [`UnverifiableReason`] says whose side it is on
//! ([`UnverifiableReason::is_server_side`]): a header lookup the service
//! could not answer is the server's (a 5xx of its own, the quote kept, the
//! same payment retried later); invalid bytes, a
//! spend the interpreter refuses, a missing output, a key that does not
//! derive and a proof that is absent are the payer's (a 4xx, no fields).
//! The core never serves on it,
//! and neither may a host.
//!
//! No word and no reason is a count. A refusal of the bytes is for invalid
//! bytes, named by offset and kind.
//!
//! Two reasons are not a verdict at all. [`UnverifiableReason::SizeNotJudged`]:
//! the payment is longer than the most this host reads of a payment, and
//! the door refused it before reading it (a bound of the host, not a rule of
//! the chain); a host asks [`PaymentVerdict::is_size_decline`].
//! [`UnverifiableReason::MemoryNotJudged`]:
//! the host declined memory for a script while it ran (a bound of the host,
//! not a rule of the chain). It names the unproven transaction (the payment
//! itself or one of its ancestors) and the input whose script it was, and
//! the budget in force at the door; a host asks [`PaymentVerdict::is_memory_decline`]
//! and answers it as "not judged", never as a payment to discard.

use std::fmt;

/// The verdict on one BRC-29 payment: the six words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentVerdict {
    /// The payment's bytes are a valid BEEF whose scripts run, the subject's
    /// output pays the server's derived key at least the quoted amount, and
    /// every merkle root in the proof matches the block header at its
    /// height. `satoshis` is the output's amount, which may exceed the price.
    Verified { satoshis: u64 },
    /// The output pays the derived key, but less than required.
    Underpaid { paid: u64, required: u64 },
    /// The output's locking script is not the one derived for this
    /// (server, sender, prefix, suffix) tuple: it pays another server, an
    /// older quote, or the sender itself. Both scripts in hex.
    WrongScript { expected: String, actual: String },
    /// No header service was supplied, so SPV cannot run. Fail closed: a
    /// deployment fault, refused BEFORE the bytes are read. Answer it as a
    /// 5xx server fault, never a 4xx client error.
    NoHeaderService,
    /// A merkle root in the proof differs from the block header at that
    /// height: a fraud signal, never an outage.
    RootMismatch { height: u32, root: String },
    /// The payment cannot be verified; the reason says what and whose side
    /// ([`UnverifiableReason::is_server_side`]). A refusal: a host fails
    /// closed on it. The server's side (a header the service could not
    /// answer for) is answered 5xx with the quote kept, since the payment
    /// may be good and only the check is missing; the payer's side (invalid
    /// bytes, a refused spend, no proof, a key that does not derive, a
    /// missing output) is answered 4xx with the quote kept, since the payer
    /// must send another payment. The one `Unverifiable` a host may serve on
    /// is [`UnverifiableReason::RootsUnchecked`], and only through the
    /// opt-out that names it
    /// ([`verify_brc29_payment_structural_only`](crate::verify_brc29_payment_structural_only)).
    Unverifiable { reason: UnverifiableReason },
}

/// Why a payment is [`PaymentVerdict::Unverifiable`].
///
/// No reason is a count: a payment is refused for what its bytes say.
/// [`SizeNotJudged`](Self::SizeNotJudged) names the most this host reads of
/// a payment, and [`MemoryNotJudged`](Self::MemoryNotJudged) the host's
/// memory bound, under which a script was declined memory while it ran:
/// both are bounds of the host, and neither is a verdict on the payment.
///
/// Non-exhaustive: a reason may be added in a minor release, so a match on
/// it carries a catch-all arm. The six words of [`PaymentVerdict`] are the
/// contract and stay exhaustive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnverifiableReason {
    /// Header context needed for finality or coinbase maturity was unavailable.
    /// The host must supply a tip; the same payment may be retried. Server-side.
    MiningContextUnavailable {
        /// Byte offset of the contextual check.
        offset: u64,
        /// Spending transaction in display hex.
        txid: String,
        /// Input if the check names one.
        input: Option<u32>,
        /// Finality or CoinbaseMaturity.
        check: String,
    },
    /// The BEEF's bytes are invalid: the stream offset of the byte and one
    /// of the streaming reader's kinds (bsv-rs 0.5.0 or later,
    /// `transaction::beef_stream::Kind`, as its name; `NoInputs`, since
    /// 0.4.1, for a raw transaction with no input, at its leading byte). The
    /// reading stopped there. The payer's side.
    InvalidBeef {
        /// The stream offset of the byte the refusal names.
        offset: u64,
        /// The kind, as the reader names it (`BadVersion`, `Truncated`,
        /// `InputNamesNoElement`, ...).
        kind: String,
        /// The reader's refusal with its data (txids in display hex).
        reason: String,
    },
    /// The BEEF's bytes are well formed up to `offset` and the script
    /// interpreter refused a spend of an unproven transaction: an input
    /// that does not unlock the parent output the BEEF carries, a parent
    /// output that is not there to spend, or a transaction worth more than
    /// its inputs, or a local evaluator decline under a work resource bound
    /// (not a script validity judgment). The payer's side. A decline under a
    /// memory bound is [`MemoryNotJudged`](Self::MemoryNotJudged), not this.
    SpendRefused {
        /// The offset of the input (or of the transaction, for the value
        /// rule).
        offset: u64,
        /// The spending transaction (display hex).
        txid: String,
        /// The input, when one input is named.
        input: Option<u32>,
        /// Why, as the reader says it.
        why: String,
    },
    /// NOT JUDGED: this host declined memory for the script of an input of
    /// an unproven transaction in the payment's BEEF: the payment itself (the
    /// subject), or an ancestor the BEEF carries without a proof. bsv-rs runs
    /// the scripts of a transaction only when it carries no merkle path of its
    /// own, so a transaction with its proof is never named here. The decline
    /// is the interpreter's under THIS HOST's per-stack memory budget (a
    /// stack, the alt stack, or one element, refused before the step that
    /// would need it): the budget the verifier was given,
    /// [`DEFAULT_STACK_MEMORY_LIMIT`](crate::DEFAULT_STACK_MEMORY_LIMIT)
    /// unless the host named another. The bound is a bound of this host, not
    /// a rule of the chain, so this is no verdict on the payment: the script
    /// was not judged. The reference verifier runs under no such ceiling and
    /// names no budget here. The ways out, the first free: present this
    /// payment again once `txid` has its proof (when `txid` is the payment
    /// itself, once it is mined), or pay with other coins. A refusal (fail
    /// closed), never served, never server-side;
    /// [`is_memory_decline`](Self::is_memory_decline) names it. Its text is
    /// the description a host gives the payer. A decline under a WORK bound
    /// is [`WorkNotJudged`](Self::WorkNotJudged).
    MemoryNotJudged {
        /// The offset of the input in the payment's bytes.
        offset: u64,
        /// The transaction whose script was running (display hex), as the
        /// reader hashed it from the payer's own bytes.
        txid: String,
        /// Its input whose script was declined memory, as the reader names it.
        input: Option<u32>,
        /// The resource of the decline, as bsv-rs names it: `Stack`,
        /// `AltStack` or `ElementSize`.
        resource: String,
        /// The budget in force at the door, in bytes: the figure the host
        /// named, else [`DEFAULT_STACK_MEMORY_LIMIT`](crate::DEFAULT_STACK_MEMORY_LIMIT),
        /// whatever figure the interpreter's limit reports.
        budget: u64,
        /// The bytes the refused step would have needed.
        attempted: u64,
    },
    /// NOT JUDGED: this host declined work for the script of an input of an
    /// unproven transaction in the payment's BEEF (the payment itself, or an
    /// ancestor the BEEF carries without a proof), under the work bound the
    /// host named (bsv-rs's `NotJudgedCause::WorkBudgetExceeded` or
    /// `TransactionWorkBudgetExceeded`). The bound is a bound of this host,
    /// not a rule of the chain, so this is no verdict on the payment: the
    /// script was not judged. The ways out, the first free: present this
    /// payment again once `txid` has its proof, or pay with other coins. A
    /// refusal (fail closed), never served, never server-side;
    /// [`is_work_decline`](Self::is_work_decline) names it. Its text is the
    /// description a host gives the payer.
    WorkNotJudged {
        /// The offset of the input in the payment's bytes.
        offset: u64,
        /// The transaction whose script was running (display hex).
        txid: String,
        /// Its input whose script was declined work.
        input: Option<u32>,
        /// The reader's cause, with the bound and the work done.
        cause: String,
    },
    /// NOT JUDGED: the payment is longer than the most this host reads of a
    /// payment, `budget` bytes
    /// ([`DEFAULT_PAYMENT_BYTES_LIMIT`](crate::DEFAULT_PAYMENT_BYTES_LIMIT)
    /// unless the host named another), and the door refused it before it
    /// parsed or verified any of it. The bound is a bound of this host, not
    /// a rule of the chain, so this is no verdict on the payment. The door
    /// keeps nothing of a refused payment. A refusal, never served, never server-side;
    /// [`is_size_decline`](Self::is_size_decline) names it. Its text is the
    /// description a host gives the payer.
    SizeNotJudged {
        /// The payment's length in bytes, where the door knows it (a door
        /// that takes a slice); `None` where the door read no further than
        /// `budget` plus one byte of a source.
        size: Option<u64>,
        /// The most this door reads of a payment, in bytes.
        budget: u64,
    },
    /// The bytes are not a BEEF the output check can read (the offline
    /// output check, which reads the subject transaction). The payer's side.
    MalformedTransaction(String),
    /// The BEEF carries no raw transaction: nothing pays. The payer's side.
    NoTransaction,
    /// The subject transaction has no output at the index that is paid.
    /// The payer's side.
    OutputMissing {
        /// The index the payment names.
        output_index: u32,
        /// How many outputs the transaction has.
        output_count: usize,
    },
    /// The SENDER's identity key does not derive a BRC-29 key (it is not a
    /// public key). The payer's side. A SERVER key that does not derive is
    /// the host's own fault and is [`PaymentFault::KeyDerivation`], never
    /// this.
    KeyDerivation(String),
    /// The BEEF is valid and gives no root to check for `txid`: it carries
    /// no BUMP, so nothing is proven. The payer's side: the server never fetches a missing proof; the payer
    /// sends a proven BEEF. A transaction with no input is invalid bytes to
    /// the reader (bsv-rs 0.4.1, [`InvalidBeef`](Self::InvalidBeef) with the
    /// kind `NoInputs` at its leading byte), refused before this word;
    /// 0.4.0's reader read it as valid with no root and this word refused it,
    /// and that rule stays beneath the reader's as defense in depth.
    NoProof {
        /// The transaction whose proof is absent (display hex): the
        /// subject; beneath the reader, an unproven transaction with no
        /// input.
        txid: String,
    },
    /// The header service could not answer for `height` (outage, timeout,
    /// HTTP error, unparseable body, height not yet indexed): the lowest
    /// such height. The SERVER's side: nothing charged, the quote kept, the
    /// same payment retried once the service answers.
    HeaderLookupFailed {
        /// The height asked for.
        height: u32,
        /// What the service said.
        reason: String,
    },
    /// The caller opted out of SPV by name
    /// ([`verify_brc29_payment_structural_only`](crate::verify_brc29_payment_structural_only)):
    /// the BEEF is valid and the output pays `satoshis`, and `roots` merkle
    /// roots were NOT checked against block headers, by choice. Neither
    /// side's fault; the one `Unverifiable` a host may serve on, and only
    /// because its caller named the opt-out.
    RootsUnchecked {
        /// The output's satoshis (at least the price).
        satoshis: u64,
        /// How many distinct roots went unchecked.
        roots: usize,
    },
    /// The door's own answer to a BEEF with no Atomic prefix whose
    /// transaction written last is spent by an unproven entry of the same
    /// BEEF (an input of that entry names it, whichever output), by the
    /// reader's own answer (bsv-rs's `LastEntrySpend::UnprovenSpender`). The
    /// door judges the transaction written last as the payment, and the
    /// payment is one no unproven entry of the BEEF spends; an entry proven by
    /// a BUMP is a mined transaction whose root the door holds to a header,
    /// and is not counted. Nothing further is read of the payment. The payer's side: write the payment last, or name it with an
    /// Atomic prefix. The adapter answers it 400 `ERR_SUBJECT_NOT_LAST`.
    SubjectNotLast {
        /// The transaction written last (display hex).
        last: String,
        /// The earliest unproven entry, in wire order, that spends it
        /// (display hex).
        spent_by: String,
    },
    /// The door's own answer to a BEEF with no Atomic prefix for which the
    /// reader cannot tell whether another entry spends the transaction
    /// written last (bsv-rs's `LastEntrySpend::NotDetermined`): at these
    /// doors, a transaction written last whose txid is also written earlier
    /// in the BEEF, in full or as a txid alone. Never accepted; nothing
    /// further is read of the payment. The payer's side: write each
    /// transaction once with the payment last, or name the payment with an
    /// Atomic prefix. The adapter answers it 400 `ERR_SUBJECT_NOT_DETERMINED`.
    SubjectNotDetermined {
        /// The transaction written last (display hex).
        last: String,
        /// Why the reader cannot tell, as bsv-rs names it
        /// (`LastEntryUndetermined`, e.g. `RepeatedLastEntry`).
        reason: String,
    },
}

impl UnverifiableReason {
    /// `true` when the server, not the payment, is why it cannot be
    /// verified: [`HeaderLookupFailed`](Self::HeaderLookupFailed) or missing mining context.
    /// A host answers a server-side reason 5xx with the quote kept (retry
    /// the same payment) and every other reason 4xx (send another payment).
    pub fn is_server_side(&self) -> bool {
        matches!(
            self,
            Self::HeaderLookupFailed { .. } | Self::MiningContextUnavailable { .. }
        )
    }

    /// `true` for [`MemoryNotJudged`](Self::MemoryNotJudged) alone: the
    /// host declined memory for a script, which was not judged. A host
    /// answers it as its own "not judged" (the adapter: 422
    /// `ERR_PAYMENT_MEMORY`), never as a payment the payer must discard.
    pub fn is_memory_decline(&self) -> bool {
        matches!(self, Self::MemoryNotJudged { .. })
    }

    /// `true` for [`WorkNotJudged`](Self::WorkNotJudged) alone: the host
    /// declined work for a script under its work bound, which was not
    /// judged. A host answers it as its own "not judged" (the adapter: 422
    /// `ERR_PAYMENT_WORK`), never as a payment the payer must discard.
    pub fn is_work_decline(&self) -> bool {
        matches!(self, Self::WorkNotJudged { .. })
    }

    /// `true` for [`SizeNotJudged`](Self::SizeNotJudged) alone: the payment
    /// is longer than the most this host reads of a payment, and was not
    /// judged. A host answers it as its own "not judged" (the adapter: 413
    /// `ERR_PAYMENT_SIZE`), never as a payment the payer must discard.
    pub fn is_size_decline(&self) -> bool {
        matches!(self, Self::SizeNotJudged { .. })
    }
}

impl fmt::Display for UnverifiableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MiningContextUnavailable { offset, txid, input, check } => write!(f, "mining context unavailable for {check}: transaction {txid} at offset {offset}, input {input:?}; the host's header service must supply a mining tip"),
            Self::InvalidBeef {
                offset,
                kind,
                reason,
            } => write!(f, "BEEF is invalid at offset {offset} ({kind}): {reason}"),
            Self::SpendRefused {
                offset,
                txid,
                input,
                why,
            } => {
                write!(f, "transaction {txid} at offset {offset} ")?;
                if let Some(input) = input {
                    write!(f, "input {input} ")?;
                }
                write!(f, "does not spend: {why}")
            }
            Self::MemoryNotJudged {
                txid,
                input,
                budget,
                ..
            } => {
                write!(f, "Not judged: this host declined memory for ")?;
                match input {
                    Some(input) => write!(f, "the script of input {input} of transaction {txid}")?,
                    None => write!(f, "a script of transaction {txid}")?,
                }
                write!(
                    f,
                    ", an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is {budget} bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins."
                )
            }
            Self::WorkNotJudged {
                txid, input, cause, ..
            } => {
                write!(f, "Not judged: this host declined work for ")?;
                match input {
                    Some(input) => write!(f, "the script of input {input} of transaction {txid}")?,
                    None => write!(f, "a script of transaction {txid}")?,
                }
                write!(
                    f,
                    ", an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors), under this host's work resource bound ({cause}): a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins."
                )
            }
            Self::SizeNotJudged { size, budget } => {
                match size {
                    Some(size) => write!(f, "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment")?,
                    None => write!(f, "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment")?,
                }
                write!(
                    f,
                    ": a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."
                )
            }
            Self::SubjectNotLast { last, spent_by } => write!(
                f,
                "This door judges the transaction written last: write the payment last. The transaction written last is {last}; {spent_by}, written before it, spends it."
            ),
            Self::SubjectNotDetermined { last, reason } => {
                write!(
                    f,
                    "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: "
                )?;
                if reason == "RepeatedLastEntry" {
                    write!(f, "{last}, written last, is also written before it.")?;
                } else {
                    write!(f, "the transaction written last is {last} ({reason}).")?;
                }
                write!(
                    f,
                    " Write each transaction once with the payment last, or name the payment with an Atomic prefix."
                )
            }
            Self::MalformedTransaction(e) => write!(f, "payment transaction unreadable: {e}"),
            Self::NoTransaction => write!(f, "BEEF carries no raw transaction: nothing pays"),
            Self::OutputMissing {
                output_index,
                output_count,
            } => write!(
                f,
                "payment transaction has no output at index {output_index} ({output_count} outputs present)"
            ),
            Self::KeyDerivation(e) => write!(f, "sender key does not derive a BRC-29 key: {e}"),
            Self::NoProof { txid } => write!(
                f,
                "no merkle proof for transaction {txid}: the BEEF gives no root to check (no BUMP, or an ancestry that reaches no proof); send a proven BEEF"
            ),
            Self::HeaderLookupFailed { height, reason } => write!(
                f,
                "the header service could not answer at height {height}: {reason}"
            ),
            Self::RootsUnchecked { satoshis, roots } => write!(
                f,
                "structural-only verification: {roots} merkle root(s) NOT checked against block headers (no SPV), by the caller's choice; the output carries {satoshis} satoshis"
            ),
        }
    }
}

/// A payment the full check verified: the amount read from the paying
/// output and the subject transaction's txid as the reader hashed it, so a
/// host internalizes and records without parsing the BEEF a second time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPayment {
    /// Satoshis in the paying output (at least the price).
    pub satoshis: u64,
    /// The subject transaction's txid (display hex).
    pub txid: String,
}

impl PaymentVerdict {
    /// The word alone, for logs and conformance tables.
    pub fn word(&self) -> &'static str {
        match self {
            PaymentVerdict::Verified { .. } => "Verified",
            PaymentVerdict::Underpaid { .. } => "Underpaid",
            PaymentVerdict::WrongScript { .. } => "WrongScript",
            PaymentVerdict::NoHeaderService => "NoHeaderService",
            PaymentVerdict::RootMismatch { .. } => "RootMismatch",
            PaymentVerdict::Unverifiable { .. } => "Unverifiable",
        }
    }

    /// `true` only for [`Verified`](Self::Verified): the one word the core
    /// stands behind and the one word a host may serve on. Every other word
    /// is a refusal, [`Unverifiable`](Self::Unverifiable) included (fail
    /// closed, rule of 2026-10-08). This is the only accept predicate the
    /// core offers; there is no `is_accepted` that answers differently.
    pub fn is_verified(&self) -> bool {
        matches!(self, PaymentVerdict::Verified { .. })
    }

    /// `true` for every word but [`Verified`](Self::Verified): the payment
    /// is not served. [`Unverifiable`](Self::Unverifiable) is refused like
    /// the rest; what differs is only how a host renders it (a 5xx with the
    /// quote kept when the reason is the server's, a 4xx when it is the
    /// payer's).
    pub fn is_refused(&self) -> bool {
        !self.is_verified()
    }

    /// `true` for an [`Unverifiable`](Self::Unverifiable) whose reason is the
    /// server's ([`UnverifiableReason::is_server_side`]); `false` for every
    /// other word, [`NoHeaderService`](Self::NoHeaderService) included (a
    /// misconfiguration, the host's 500, not a transient condition).
    pub fn is_server_side_unverifiable(&self) -> bool {
        matches!(
            self,
            PaymentVerdict::Unverifiable { reason } if reason.is_server_side()
        )
    }

    /// `true` for an [`Unverifiable`](Self::Unverifiable) whose reason is
    /// [`UnverifiableReason::MemoryNotJudged`]: not judged at the host's
    /// memory bound, not a verdict on the payment. `false` for every other
    /// word.
    pub fn is_memory_decline(&self) -> bool {
        matches!(
            self,
            PaymentVerdict::Unverifiable { reason } if reason.is_memory_decline()
        )
    }

    /// `true` for an [`Unverifiable`](Self::Unverifiable) whose reason is
    /// [`UnverifiableReason::SizeNotJudged`]: the payment is longer than the
    /// most this host reads of a payment, not judged; not a verdict on the
    /// payment. `false` for every other word.
    pub fn is_size_decline(&self) -> bool {
        matches!(
            self,
            PaymentVerdict::Unverifiable { reason } if reason.is_size_decline()
        )
    }
}

impl fmt::Display for PaymentVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PaymentVerdict::Verified { satoshis } => {
                write!(f, "Verified: the output carries {} satoshis", satoshis)
            }
            PaymentVerdict::Underpaid { paid, required } => write!(
                f,
                "Payment output carries {} satoshis but {} are required",
                paid, required
            ),
            PaymentVerdict::WrongScript { expected, actual } => write!(
                f,
                "Payment output does not pay this server's BRC-29 derived key (expected script {}, got {})",
                expected, actual
            ),
            PaymentVerdict::NoHeaderService => write!(
                f,
                "No header service configured for SPV: pass one, or opt out by name with verify_brc29_payment_structural_only"
            ),
            PaymentVerdict::RootMismatch { height, root } => write!(
                f,
                "Payment merkle root {} at height {} does not match the block header",
                root, height
            ),
            PaymentVerdict::Unverifiable { reason } => {
                write!(f, "Payment not verified: {}", reason)
            }
        }
    }
}

/// The host's own fault while judging a payment: the input could not be
/// judged for a reason that is the server's, never the payer's. A payer's
/// bytes never produce one (they are an [`UnverifiableReason`]); a host
/// renders a fault as its own 500.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaymentFault {
    /// The SERVER's key does not derive: an invalid server private key or a
    /// derivation the wallet refused. Fix the deployment.
    KeyDerivation(String),
    /// The payment's byte source failed while it was being read. Never
    /// raised for bytes in hand (a slice cannot fail to be read); the arm a
    /// host that streams a body will meet. Says nothing about the payment
    /// and is never an acceptance.
    Source(String),
}

impl fmt::Display for PaymentFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PaymentFault::KeyDerivation(msg) => {
                write!(f, "Server key derivation failed: {}", msg)
            }
            PaymentFault::Source(msg) => {
                write!(f, "The payment's byte source failed: {}", msg)
            }
        }
    }
}

impl std::error::Error for PaymentFault {}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup_failed() -> UnverifiableReason {
        UnverifiableReason::HeaderLookupFailed {
            height: 7,
            reason: "HTTP 503".into(),
        }
    }

    #[test]
    fn the_six_words_are_the_six_words() {
        let words = [
            PaymentVerdict::Verified { satoshis: 1 }.word(),
            PaymentVerdict::Underpaid {
                paid: 1,
                required: 2,
            }
            .word(),
            PaymentVerdict::WrongScript {
                expected: "a".into(),
                actual: "b".into(),
            }
            .word(),
            PaymentVerdict::NoHeaderService.word(),
            PaymentVerdict::RootMismatch {
                height: 1,
                root: "c".into(),
            }
            .word(),
            PaymentVerdict::Unverifiable {
                reason: lookup_failed(),
            }
            .word(),
        ];
        assert_eq!(
            words,
            [
                "Verified",
                "Underpaid",
                "WrongScript",
                "NoHeaderService",
                "RootMismatch",
                "Unverifiable"
            ]
        );
    }

    /// The one accept predicate: `Verified` alone. Every other word, every
    /// `Unverifiable` included, is refused: no helper in the core answers
    /// "accepted" for a root that was not checked.
    #[test]
    fn only_verified_is_verified_every_other_word_is_refused() {
        let verified = PaymentVerdict::Verified { satoshis: 5 };
        assert!(verified.is_verified());
        assert!(!verified.is_refused());
        let refused = [
            PaymentVerdict::Underpaid {
                paid: 4,
                required: 5,
            },
            PaymentVerdict::WrongScript {
                expected: "a".into(),
                actual: "b".into(),
            },
            PaymentVerdict::NoHeaderService,
            PaymentVerdict::RootMismatch {
                height: 1,
                root: "c".into(),
            },
            PaymentVerdict::Unverifiable {
                reason: lookup_failed(),
            },
            PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::NoProof { txid: "ab".into() },
            },
            PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::RootsUnchecked {
                    satoshis: 5,
                    roots: 1,
                },
            },
        ];
        for word in refused {
            assert!(!word.is_verified(), "{word:?}");
            assert!(word.is_refused(), "{word:?} is a refusal, fail closed");
        }
    }

    /// The side of each reason: a header the service could not answer for
    /// is the server's; everything else is the payer's (or the caller's
    /// named choice), 4xx at the host.
    #[test]
    fn only_a_header_lookup_failure_is_the_servers_side() {
        assert!(lookup_failed().is_server_side());
        assert!(PaymentVerdict::Unverifiable {
            reason: lookup_failed()
        }
        .is_server_side_unverifiable());
        let payers = [
            UnverifiableReason::InvalidBeef {
                offset: 12,
                kind: "InputNamesNoElement".into(),
                reason: "x".into(),
            },
            UnverifiableReason::SpendRefused {
                offset: 40,
                txid: "ab".into(),
                input: Some(0),
                why: "Script(..)".into(),
            },
            UnverifiableReason::MemoryNotJudged {
                offset: 40,
                txid: "ab".into(),
                input: Some(1),
                resource: "AltStack".into(),
                budget: 10,
                attempted: 11,
            },
            UnverifiableReason::SizeNotJudged {
                size: Some(11),
                budget: 10,
            },
            UnverifiableReason::MalformedTransaction("x".into()),
            UnverifiableReason::NoTransaction,
            UnverifiableReason::OutputMissing {
                output_index: 1,
                output_count: 1,
            },
            UnverifiableReason::KeyDerivation("x".into()),
            UnverifiableReason::NoProof { txid: "ab".into() },
            UnverifiableReason::RootsUnchecked {
                satoshis: 1,
                roots: 1,
            },
            UnverifiableReason::SubjectNotLast {
                last: "ab".into(),
                spent_by: "cd".into(),
            },
        ];
        for reason in payers {
            assert!(!reason.is_server_side(), "{reason:?}");
            assert!(!PaymentVerdict::Unverifiable { reason }.is_server_side_unverifiable());
        }
        assert!(
            !PaymentVerdict::NoHeaderService.is_server_side_unverifiable(),
            "a misconfiguration is the host's 500, not a transient 503"
        );
    }

    #[test]
    fn display_names_the_fact() {
        let s = PaymentVerdict::Underpaid {
            paid: 5,
            required: 10,
        }
        .to_string();
        assert!(
            s.contains("5 satoshis") && s.contains("10 are required"),
            "{s}"
        );
        let s = PaymentVerdict::RootMismatch {
            height: 42,
            root: "ab".into(),
        }
        .to_string();
        assert!(s.contains("height 42"), "{s}");
        let s = PaymentVerdict::NoHeaderService.to_string();
        assert!(
            s.contains("header service") && s.contains("structural_only"),
            "{s}"
        );
        let s = PaymentVerdict::Unverifiable {
            reason: lookup_failed(),
        }
        .to_string();
        assert!(s.contains("height 7") && s.contains("HTTP 503"), "{s}");
        let s = UnverifiableReason::InvalidBeef {
            offset: 12,
            kind: "InputNamesNoElement".into(),
            reason: "invalid BEEF at byte 12: InputNamesNoElement { txid: \"11\" }".into(),
        }
        .to_string();
        assert!(
            s.contains("offset 12") && s.contains("InputNamesNoElement") && s.contains("\"11\""),
            "{s}"
        );
        let s = UnverifiableReason::SpendRefused {
            offset: 40,
            txid: "ab".into(),
            input: Some(0),
            why: "Script(\"fail\")".into(),
        }
        .to_string();
        assert!(
            s.contains("transaction ab") && s.contains("input 0") && s.contains("fail"),
            "{s}"
        );
        let decline = PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::MemoryNotJudged {
                offset: 40,
                txid: "ef".into(),
                input: Some(2),
                resource: "Stack".into(),
                budget: 1_000_000,
                attempted: 1_000_002,
            },
        };
        assert!(decline.is_memory_decline() && decline.is_refused());
        assert!(!decline.is_server_side_unverifiable());
        assert_eq!(
            decline.to_string(),
            "Payment not verified: Not judged: this host declined memory for the script of input 2 of transaction ef, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 1000000 bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction ef has its proof, or pay with other coins."
        );
        // The input not known: "a script of transaction", nothing else moves.
        assert_eq!(
            UnverifiableReason::MemoryNotJudged {
                offset: 40,
                txid: "ef".into(),
                input: None,
                resource: "ElementSize".into(),
                budget: 1_000_000,
                attempted: 1_000_002,
            }
            .to_string(),
            "Not judged: this host declined memory for a script of transaction ef, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 1000000 bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction ef has its proof, or pay with other coins."
        );
        assert!(!PaymentVerdict::Unverifiable {
            reason: lookup_failed()
        }
        .is_memory_decline());
        let size = PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SizeNotJudged {
                size: Some(614_401),
                budget: 614_400,
            },
        };
        assert!(size.is_size_decline() && size.is_refused());
        assert!(!size.is_memory_decline() && !size.is_server_side_unverifiable());
        assert!(!decline.is_size_decline());
        assert_eq!(
            size.to_string(),
            "Payment not verified: Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."
        );
        assert_eq!(
            UnverifiableReason::SizeNotJudged {
                size: None,
                budget: 614_400,
            }
            .to_string(),
            "Not judged: this payment is more than 614400 bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."
        );
        let s = UnverifiableReason::NoProof { txid: "cd".into() }.to_string();
        assert!(s.contains("cd") && s.contains("no merkle proof"), "{s}");
        let s = UnverifiableReason::OutputMissing {
            output_index: 3,
            output_count: 1,
        }
        .to_string();
        assert!(s.contains("index 3") && s.contains("1 outputs"), "{s}");
        let s = UnverifiableReason::RootsUnchecked {
            satoshis: 7,
            roots: 2,
        }
        .to_string();
        assert!(
            s.contains("structural-only")
                && s.contains("2 merkle root")
                && s.contains("7 satoshis"),
            "{s}"
        );
        let boxed: Box<dyn std::error::Error> = Box::new(PaymentFault::KeyDerivation("x".into()));
        assert!(boxed.to_string().contains("Server key"));
    }
}
