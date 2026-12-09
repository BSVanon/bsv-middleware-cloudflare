//! BRC-29 Payment middleware for Cloudflare Workers.
//!
//! This is a 1:1 port of payment-express-middleware, adapted for Cloudflare Workers.
//! It implements the same payment flow:
//! 1. Requires auth middleware to run first (checks auth_context)
//! 2. Calculates request price via user-provided function
//! 3. If price = 0: free pass
//! 4. If no x-bsv-payment header: returns 402 with derivation prefix (nonce)
//! 5. If payment header present: verifies nonce, reads the paying output and
//!    compares it with the price, internalizes payment via storage server
//!
//! Payment internalization uses `WorkerStorageClient` to talk to a remote storage
//! server (e.g. `storage.babbage.systems`) over BRC-103/104, matching how the TypeScript
//! Express middleware uses a `WalletInterface` (which is a remote wallet client).

use crate::client::WorkerStorageClient;
use crate::error::{AuthCloudflareError, Result};
use crate::middleware::auth::{add_cors_headers, sign_json_response, AuthSession};
use crate::types::{AuthContext, BsvPayment, ErrorResponse, PaymentContext};
#[cfg(test)]
use bsv_middleware_core::UnverifiableReason;
use bsv_middleware_core::{payment_subject_txid, PaymentPrefixStore, PrefixClaim};
use bsv_middleware_core::{verify_payment_output, PaymentFault, PaymentVerdict};
use bsv_sdk::auth::utils::{create_nonce, verify_nonce};
use bsv_sdk::primitives::{from_base64, PrivateKey};
use bsv_sdk::wallet::ProtoWallet;
use worker::{Headers, Request, Response};

/// Payment header names (BRC-29).
pub mod payment_headers {
    /// Payment data (JSON).
    pub const PAYMENT: &str = "x-bsv-payment";
    /// Payment protocol version.
    pub const VERSION: &str = "x-bsv-payment-version";
    /// Amount required in satoshis.
    pub const SATOSHIS_REQUIRED: &str = "x-bsv-payment-satoshis-required";
    /// Derivation prefix for payment address.
    pub const DERIVATION_PREFIX: &str = "x-bsv-payment-derivation-prefix";
    /// Amount paid in satoshis (response header).
    pub const SATOSHIS_PAID: &str = "x-bsv-payment-satoshis-paid";
    /// Transaction ID of the accepted payment (response header).
    pub const TXID: &str = "x-bsv-payment-txid";
    /// Supported payment transports (BRC-105 negotiation).
    pub const TRANSPORTS: &str = "x-bsv-payment-transports";
}

const PAYMENT_VERSION: &str = "1.0";
const ORIGINATOR: &str = "bsv-auth-cloudflare";

/// Legacy KV namespace. Payment replay protection uses [`PaymentPrefixStore`].
#[allow(deprecated)]
pub use bsv_middleware_core::store::PAYMENT_NONCE_SCOPE;

/// The output of the payment transaction that is internalized (and read).
const PAYMENT_OUTPUT_INDEX: usize = 0;

/// Options for payment middleware.
///
/// Mirrors payment-express-middleware's `PaymentMiddlewareOptions`:
/// - `server_private_key` for nonce operations (HMAC-based derivation prefix)
/// - `calculate_price` to determine per-request pricing
/// - `storage_url` for the remote storage server that handles `internalizeAction`
///
/// In the TypeScript middleware, a `WalletInterface` is passed in — typically a
/// `WalletClient` connected to `storage.babbage.systems`. Here, we use
/// `WorkerStorageClient` (created internally from the server key + storage URL)
/// to achieve the same thing.
pub struct PaymentMiddlewareOptions<F> {
    /// Server's private key (64-char hex). Used for:
    /// - Creating `ProtoWallet` for nonce operations (create_nonce/verify_nonce)
    /// - Authenticating to the storage server via BRC-103/104
    pub server_private_key: String,
    /// Function to calculate price for a request (in satoshis).
    /// Return 0 for free requests.
    /// Express equivalent: `calculateRequestPrice`
    pub calculate_price: F,
    /// URL of the storage server for payment internalization.
    /// Defaults to `WorkerStorageClient::MAINNET_URL` (<https://storage.babbage.systems>).
    pub storage_url: String,
    /// BRC-100 labels attached to every payment internalize.
    /// Real-wallet label permission is granted PER LABEL, which makes labels
    /// load-bearing, not decoration — production servers use small frozen
    /// vocabularies (e.g. "beacon read-fee"). `None` omits the key from the
    /// wire entirely (bit-compatible with the pre-labels behavior).
    pub labels: Option<Vec<String>>,
}

impl<F> PaymentMiddlewareOptions<F> {
    /// Creates new payment middleware options with mainnet storage.
    pub fn new(server_private_key: String, calculate_price: F) -> Self {
        Self {
            server_private_key,
            calculate_price,
            storage_url: WorkerStorageClient::MAINNET_URL.to_string(),
            labels: None,
        }
    }

    /// Creates new payment middleware options with a custom storage URL.
    pub fn with_storage_url(
        server_private_key: String,
        calculate_price: F,
        storage_url: String,
    ) -> Self {
        Self {
            server_private_key,
            calculate_price,
            storage_url,
            labels: None,
        }
    }

    /// Attach BRC-100 labels to every payment internalize (builder-style).
    pub fn with_labels(mut self, labels: Vec<String>) -> Self {
        self.labels = Some(labels);
        self
    }
}

/// Result of payment processing.
pub enum PaymentResult {
    /// No payment needed (price was 0).
    /// Express equivalent: `req.payment = { satoshisPaid: 0 }`, then `next()`
    Free,
    /// Payment required - return this 402 response.
    /// Express equivalent: `res.status(402).set({...}).json({...})`
    Required(Response),
    /// Payment verified successfully.
    /// Express equivalent: `req.payment = { satoshisPaid, accepted, tx }`, then `next()`
    Verified(PaymentContext),
    /// Payment verification failed - return this error response.
    Failed(Response),
}

/// Process payment for a request, with single-use derivation prefixes.
///
/// This is a port of payment-express-middleware's `createPaymentMiddleware`
/// (bsv-blockchain/ts-stack at `57c5f130`,
/// `packages/middleware/payment-express-middleware/src/index.ts`), with the
/// differences listed in the repository's `docs/REFERENCE-DIFFERENCES.md`:
///
/// 1. **`accepted` gate.** As the reference (`index.ts:166-175`,
///    `:306-308`), a wallet result that is not newly accepted (`accepted` not
///    `true`, or `isMerge` present and not `false`) is 409
///    `ERR_PAYMENT_REPLAYED` ([`PaymentResult::Failed`]), never a new
///    challenge; its body names the payment's `txid`, `derivationPrefix`,
///    `derivationSuffix` and the payer's `senderIdentityKey` beside the
///    reference's members, and the door logs one line with the same four,
///    for a payer or a host to settle it by hand. One answer is served
///    instead: `accepted: true, isMerge: true` on a claim re-taken from an
///    attempt released in the same claim store, by whichever door of that
///    store released it ([`PrefixClaim::Retaken`], answered by an exact store
///    that every door sharing the wallet identity uses; the claim does not
///    read the door), whose earlier wallet call ended in an error and served
///    nothing: served once across every door of that store. Any other payment the
///    wallet did not newly accept never reaches the handler.
/// 2. **Single-use derivation prefix.** The reference claims each
///    transaction id in its replay store after the wallet accepts it (409
///    `ERR_PAYMENT_REPLAYED` on a second claim, `index.ts:333-335`). Here,
///    each verified prefix is consumed through
///    [`PaymentPrefixStore::claim_prefix`] bound to its first subject txid
///    with **no expiry** (the HMAC itself never expires), before the
///    wallet: the same transaction presented again is the reference's 409
///    `ERR_PAYMENT_REPLAYED` ("This payment was already used."); another
///    transaction under a used prefix is 400
///    `ERR_INVALID_DERIVATION_PREFIX`.
/// 3. **Atomic BEEF only.** As the reference's `parseAtomicPayment`
///    (`index.ts:105-126`), the payment is taken only as Atomic BEEF: a
///    transaction with no Atomic prefix is refused with 400
///    `ERR_INVALID_PAYMENT`, its description saying what to send, before
///    the prefix is claimed or the wallet called. The wallet is handed the
///    transaction the prefix names and its own dependency closure alone,
///    written by bsv-rs's `Beef::to_binary_atomic`, and
///    [`PaymentContext::tx`] is that Atomic BEEF in base64. The verifier a
///    host calls itself ([`verify_brc29_payment`](crate::payment_verify::verify_brc29_payment),
///    [`verify_payment_output`]) also reads a BEEF with no prefix.
/// 4. **The paying output is read.** Like the reference (2.1.9's
///    `parseAtomicPayment` reads output 0's satoshis and refuses below the
///    price), output 0 is read and compared with the price before
///    internalizing; unlike it, the output must also be locked to the
///    server's BRC-29 key, because the storage server checks neither (the
///    reference leaves the script to its wallet's signer, which is not on
///    this path). The check is the core's
///    (`bsv_middleware_core::verify_payment_output`), answered in its words
///    and decided here in one match (`judge_paying_output`): a short or
///    misdirected payment (`Underpaid`, `WrongScript`) is refused with 400
///    `ERR_INVALID_PAYMENT`, as the reference does, and the quote is kept:
///    no fresh challenge, the prefix not consumed, the wallet not called,
///    so the client corrects the payment and retries under the same prefix
///    (0.4.0; 0.3.8 answered 402 with a fresh challenge). An unreadable
///    payment, a proof contradicting a block header, or a payment that
///    cannot be verified for a reason that is the payer's (`Unverifiable`
///    with a payer-side reason: invalid BEEF bytes, a refused spend, no
///    proof, no such output) is 400 as
///    well, the quote kept; a server that cannot judge (`NoHeaderService`,
///    or the server's own key not deriving: a `PaymentFault`) 500; a root
///    the header service could not check (`Unverifiable` with a server-side
///    reason) is refused with 503 `ERR_HEADER_SERVICE_UNAVAILABLE` and the
///    quote kept (fail-closed, 0.4.0: nothing is served on an unchecked
///    root; the client retries the same payment later). `satoshis_paid` is
///    the amount read, not the price. A payment longer than
///    [`DEFAULT_PAYMENT_BYTES_LIMIT`](crate::DEFAULT_PAYMENT_BYTES_LIMIT)
///    bytes, measured on the decoded transaction (its length computed from
///    the `transaction` member's base64 before it is decoded; never the
///    header's value or the multipart part as presented), is not judged: 413 `ERR_PAYMENT_SIZE` with the body of
///    [`PaymentVerifyError::size_decline_body`](crate::PaymentVerifyError::size_decline_body),
///    the quote kept, the prefix not consumed, the wallet not called, one
///    `payment.not_judged` line logged.
///
///    This path runs no SPV of its own: output 0's script and amount are
///    checked here, and nothing on this path checks the transaction's
///    merkle proof against a block header. Whether the payment is real and
///    confirmable is left to the wallet storage server when it
///    internalizes the transaction, which this crate does not verify. A
///    caller that wants the proof checked through a header service before
///    internalize runs
///    [`verify_brc29_payment`](crate::payment_verify::verify_brc29_payment)
///    first.
///
/// Consumption ordering (money path):
/// - The prefix is consumed **before** `internalizeAction`, so concurrent
///   duplicates cannot both reach the wallet (subject to the storage
///   backend's consistency; see [`crate::KvPrefixStore`] for
///   the KV residual window).
/// - If `internalizeAction` fails with an **error**, the prefix is released
///   (best-effort) only to the same txid, retaining its binding forever, and
///   the payer is answered 400 `ERR_PAYMENT_FAILED` with the door's own
///   sentence (the wallet's text is logged alone). The same payment
///   presented again re-takes the claim; a wallet that then answers it as a
///   merge serves it where the store answers [`PrefixClaim::Retaken`].
/// - If the wallet's result is not newly accepted, or the call succeeds,
///   the prefix stays consumed.
///
/// **IMPORTANT**: Auth middleware MUST run before this. The `auth_context`
/// parameter must come from successful authentication. If `auth_context` is
/// not properly authenticated, this returns ERR_SERVER_MISCONFIGURED
/// (matching Express behavior when `req.auth.identityKey` is missing).
///
/// This entry point's answers are not BRC-104-signed: a client that reads
/// only signed answers (the reference's `AuthFetch`) cannot read them. A
/// door whose payers use such a client calls
/// [`process_payment_with_storage_signed`] or
/// [`process_payment_with_storage_signed_and_body`].
pub async fn process_payment_with_storage<F, S>(
    req: &Request,
    auth_context: &AuthContext,
    options: &PaymentMiddlewareOptions<F>,
    prefixes: &S,
) -> Result<PaymentResult>
where
    F: Fn(&Request) -> u64,
    S: PaymentPrefixStore + ?Sized,
{
    process_payment_inner(req, auth_context, options, prefixes, Transports::Header).await
}

/// The request's own payload, as the host's handler is to read it after the
/// payment door: the request's body and content type as they came, or, for
/// a payment sent in a multipart body, the part `body` and its content type
/// (an empty body and none when the request had no body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentRequestBody {
    /// The payload's bytes.
    pub body: Vec<u8>,
    /// The payload's content type, whole.
    pub content_type: Option<String>,
}

/// [`process_payment_with_storage`] given the request's body as well (the
/// bytes the auth entry points hand back), which also reads a payment sent
/// in a `multipart/form-data` body: the part `x-bsv-payment` carries the
/// payment JSON and the part `body` the request's own payload with its
/// content type. Its 402 names the transports `header,multipart`.
///
/// One payment source: a payment both in the header and in a part, or a
/// multipart body that is not that form and carries no payment header, is
/// refused with 400 `ERR_MALFORMED_PAYMENT` before anything is claimed; a
/// payment part longer than the door reads is not judged (413
/// `ERR_PAYMENT_SIZE`). A multipart body with no part named `x-bsv-payment`
/// (a form with no part at all included) is the request's own, and no
/// payment: the 402 challenge, as the reference's door reads it. The [`PaymentRequestBody`] returned beside the
/// result is what the host's handler reads in place of the request's body.
///
/// Its answers are not BRC-104-signed, as [`process_payment_with_storage`]'s:
/// a door whose payers use a client that reads only signed answers (the
/// reference's `AuthFetch`) calls [`process_payment_with_storage_signed_and_body`].
pub async fn process_payment_with_storage_and_body<F, S>(
    req: &Request,
    body: Vec<u8>,
    auth_context: &AuthContext,
    options: &PaymentMiddlewareOptions<F>,
    prefixes: &S,
) -> Result<(PaymentResult, PaymentRequestBody)>
where
    F: Fn(&Request) -> u64,
    S: PaymentPrefixStore + ?Sized,
{
    let headers = req.headers();
    let (input, request) = read_payment_input(
        headers.get("content-type").ok().flatten(),
        headers.get(payment_headers::PAYMENT).ok().flatten(),
        body,
    );
    let decision = decide_payment_input(
        auth_context,
        || (options.calculate_price)(req),
        input,
        &options.server_private_key,
        prefixes,
        |derivation_prefix, derivation_suffix, tx_bytes| async move {
            internalize_payment(
                options,
                auth_context,
                &derivation_prefix,
                &derivation_suffix,
                tx_bytes,
            )
            .await
        },
    )
    .await?;
    Ok((
        decision_into_result(decision, Transports::HeaderAndMultipart)?,
        request,
    ))
}

/// [`process_payment_with_storage_and_body`] with BRC-104-signed responses,
/// as [`process_payment_with_storage_signed`] signs them.
pub async fn process_payment_with_storage_signed_and_body<F, S>(
    req: &Request,
    body: Vec<u8>,
    auth_context: &AuthContext,
    options: &PaymentMiddlewareOptions<F>,
    prefixes: &S,
    session: &AuthSession,
) -> Result<(PaymentResult, PaymentRequestBody)>
where
    F: Fn(&Request) -> u64,
    S: PaymentPrefixStore + ?Sized,
{
    let headers = req.headers();
    let (input, request) = read_payment_input(
        headers.get("content-type").ok().flatten(),
        headers.get(payment_headers::PAYMENT).ok().flatten(),
        body,
    );
    let decision = decide_payment_input(
        auth_context,
        || (options.calculate_price)(req),
        input,
        &options.server_private_key,
        prefixes,
        |derivation_prefix, derivation_suffix, tx_bytes| async move {
            internalize_payment(
                options,
                auth_context,
                &derivation_prefix,
                &derivation_suffix,
                tx_bytes,
            )
            .await
        },
    )
    .await?;
    Ok((
        decision_into_result_signed(decision, session, Transports::HeaderAndMultipart)?,
        request,
    ))
}

/// The transports a 402 names: the ones the entry point that answers it
/// reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transports {
    /// The `x-bsv-payment` header alone.
    Header,
    /// The header, and a payment part of a `multipart/form-data` body.
    HeaderAndMultipart,
}

impl Transports {
    fn value(self) -> &'static str {
        match self {
            Transports::Header => "header",
            Transports::HeaderAndMultipart => "header,multipart",
        }
    }

    /// The 402's description: how to pay, by each form the answer offers.
    /// The header alone: the reference's sentence (`ts-stack@57c5f130`
    /// `payment-express-middleware/src/index.ts:208`); with multipart, that
    /// sentence and the multipart form, which the reference's 402 does not
    /// describe.
    fn how_to_pay(self) -> &'static str {
        match self {
            Transports::Header => "A BSV payment is required. Provide the X-BSV-Payment header.",
            Transports::HeaderAndMultipart => {
                "A BSV payment is required. Provide the X-BSV-Payment header, or send a multipart/form-data body with the payment as its part named x-bsv-payment and the request's body as its part named body."
            }
        }
    }
}

/// The most of a multipart payment part, as presented, the door reads: the
/// base64 of [`DEFAULT_PAYMENT_BYTES_LIMIT`](crate::DEFAULT_PAYMENT_BYTES_LIMIT)
/// bytes and 4,096 bytes for the JSON's other members. The figure itself is
/// measured on the decoded transaction the part carries.
const PAYMENT_PART_LIMIT: usize = crate::DEFAULT_PAYMENT_BYTES_LIMIT.div_ceil(3) * 4 + 4096;

/// Where the payment door found a request's payment.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PaymentInput {
    /// No payment: the 402 challenge.
    Absent,
    /// The payment JSON, from the header or a multipart part.
    Json(String),
    /// A second payment source, or a multipart body that is not the form:
    /// the fault says which.
    Malformed(crate::middleware::multipart::MultipartFault),
    /// A payment part longer than [`PAYMENT_PART_LIMIT`].
    TooLong,
}

impl From<Option<String>> for PaymentInput {
    fn from(header: Option<String>) -> Self {
        header.map_or(PaymentInput::Absent, PaymentInput::Json)
    }
}

/// Reads a request's payment from its content type, its `x-bsv-payment`
/// header and its body, and the payload the host's handler reads.
pub(crate) fn read_payment_input(
    content_type: Option<String>,
    header: Option<String>,
    body: Vec<u8>,
) -> (PaymentInput, PaymentRequestBody) {
    use crate::middleware::multipart::{read_multipart_payment, MultipartFault, MultipartRead};
    let multipart = content_type.as_deref().is_some_and(|value| {
        value
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("multipart/form-data")
    });
    let read = match &content_type {
        Some(value) if multipart => read_multipart_payment(value, &body, PAYMENT_PART_LIMIT),
        _ => MultipartRead::NoPayment,
    };
    let input = match (read, header) {
        (
            MultipartRead::Payment {
                json,
                body,
                content_type,
            },
            None,
        ) => {
            return (
                PaymentInput::Json(json),
                PaymentRequestBody { body, content_type },
            )
        }
        (MultipartRead::Payment { .. }, Some(_)) => {
            PaymentInput::Malformed(MultipartFault::TwoPayments)
        }
        (MultipartRead::TooLong, Some(_)) => {
            PaymentInput::Malformed(MultipartFault::PartTooLongBesideHeader)
        }
        (MultipartRead::TooLong, None) => PaymentInput::TooLong,
        (MultipartRead::Malformed(fault), None) => PaymentInput::Malformed(fault),
        (MultipartRead::NoPayment | MultipartRead::Malformed(_), header) => header.into(),
    };
    (input, PaymentRequestBody { body, content_type })
}

/// [`process_payment_with_storage`] with BRC-104-signed responses.
///
/// Identical decision flow, but every response this middleware builds —
/// the 402 challenges AND the failure responses — is signed against
/// `session` via [`sign_json_response`], the shape AuthFetch-class clients
/// expect. Production servers previously hand-rolled this composition
/// caller-side; pass the [`AuthSession`] from `process_auth` and the crate
/// carries it.
pub async fn process_payment_with_storage_signed<F, S>(
    req: &Request,
    auth_context: &AuthContext,
    options: &PaymentMiddlewareOptions<F>,
    prefixes: &S,
    session: &AuthSession,
) -> Result<PaymentResult>
where
    F: Fn(&Request) -> u64,
    S: PaymentPrefixStore + ?Sized,
{
    let payment_header = req.headers().get(payment_headers::PAYMENT).ok().flatten();
    let decision = decide_payment(
        auth_context,
        || (options.calculate_price)(req),
        payment_header,
        &options.server_private_key,
        prefixes,
        |derivation_prefix, derivation_suffix, tx_bytes| async move {
            internalize_payment(
                options,
                auth_context,
                &derivation_prefix,
                &derivation_suffix,
                tx_bytes,
            )
            .await
        },
    )
    .await?;
    decision_into_result_signed(decision, session, Transports::Header)
}

/// Shared implementation with mandatory transaction-bound prefix protection.
///
/// Thin `worker::Request`/`Response` shell: extracts the price closure and
/// `x-bsv-payment` header from the request, delegates every money-path
/// decision to [`decide_payment`] (request-free, so `cargo test` executes
/// it natively), then renders the returned [`PaymentDecision`] into the
/// exact HTTP responses this function historically built inline.
async fn process_payment_inner<F, S>(
    req: &Request,
    auth_context: &AuthContext,
    options: &PaymentMiddlewareOptions<F>,
    prefixes: &S,
    transports: Transports,
) -> Result<PaymentResult>
where
    F: Fn(&Request) -> u64,
    S: PaymentPrefixStore + ?Sized,
{
    let payment_header = req.headers().get(payment_headers::PAYMENT).ok().flatten();
    let decision = decide_payment(
        auth_context,
        || (options.calculate_price)(req),
        payment_header,
        &options.server_private_key,
        prefixes,
        |derivation_prefix, derivation_suffix, tx_bytes| async move {
            internalize_payment(
                options,
                auth_context,
                &derivation_prefix,
                &derivation_suffix,
                tx_bytes,
            )
            .await
        },
    )
    .await?;
    decision_into_result(decision, transports)
}

/// Pure-data outcome of the payment decision core ([`decide_payment`]).
///
/// Each variant maps 1:1 onto a [`PaymentResult`] (see
/// [`decision_into_result`]); the split exists so the money path can be
/// executed under native `cargo test` — `worker::Response`/`Headers` wrap
/// `web_sys` types that only function on a live Workers runtime.
#[derive(Debug, PartialEq, Eq)]
enum PaymentDecision {
    /// Auth middleware didn't run first → 500 `ERR_SERVER_MISCONFIGURED`
    /// ([`PaymentResult::Failed`]).
    Misconfigured,
    /// Price was 0 → [`PaymentResult::Free`].
    Free,
    /// No `x-bsv-payment` header → 402 `ERR_PAYMENT_REQUIRED` challenge
    /// ([`PaymentResult::Required`]).
    Challenge {
        price: u64,
        derivation_prefix: String,
    },
    /// The challenge's derivation prefix could not be made → 503
    /// `ERR_PAYMENT_UNAVAILABLE`, `retryable: true` and `Retry-After`
    /// ([`PaymentResult::Failed`]).
    ChallengeUnavailable,
    /// The payment is not a JSON object of three canonical base64 members →
    /// 400 `ERR_MALFORMED_PAYMENT` ([`PaymentResult::Failed`]).
    MalformedHeader,
    /// A payment both in the header and in a multipart part, or a multipart
    /// body that is not the two-part form and no header → 400
    /// `ERR_MALFORMED_PAYMENT` with the fault's own sentence, before
    /// anything is claimed ([`PaymentResult::Failed`]).
    MalformedMultipart(crate::middleware::multipart::MultipartFault),
    /// Derivation prefix failed HMAC verification → 400
    /// `ERR_INVALID_DERIVATION_PREFIX` ([`PaymentResult::Failed`]).
    InvalidPrefix,
    /// The payment's derivation prefix already holds this transaction (the
    /// same payment presented again) → 409 `ERR_PAYMENT_REPLAYED`, before
    /// the wallet ([`PaymentResult::Failed`]).
    ReplayedPrefix,
    /// Another transaction already bound this prefix. 400, no fresh challenge.
    PrefixUsedByAnotherTransaction,
    /// Claim store fault: retryable 503, quote kept, no wallet call.
    PrefixStoreUnavailable { detail: String },
    /// The wallet did not take the payment as new (`accepted` not `true`, or
    /// `isMerge` not `false` where it is present, except a merge on a claim
    /// re-taken from an attempt released in the same claim store) → 409
    /// `ERR_PAYMENT_REPLAYED`, its body naming the payment whole (txid,
    /// derivation prefix and suffix, the payer's identity key), one line
    /// logged; no new challenge, the prefix stays consumed
    /// ([`PaymentResult::Failed`]).
    WalletRejected {
        txid: String,
        derivation_prefix: String,
        derivation_suffix: String,
        sender_identity_key: String,
    },
    /// `internalizeAction` errored (payment NOT processed; prefix released
    /// best-effort) → 400 `ERR_PAYMENT_FAILED` with the door's sentence
    /// ([`WALLET_ERROR`]); the wallet's text is logged alone
    /// ([`PaymentResult::Failed`]).
    InternalizeError,
    /// The paying output carries less than the price or is not locked to
    /// the server's BRC-29 key → 400 `ERR_INVALID_PAYMENT`, the quote kept:
    /// no fresh challenge, the prefix never consumed, the wallet never
    /// called ([`PaymentResult::Failed`]). The client corrects the payment
    /// and retries under the same prefix.
    NotCovered { description: String },
    /// The payment is not an Atomic BEEF, or its transaction cannot be read, has no output 0, carries a
    /// proof that contradicts a block header, or cannot be verified for a
    /// reason that is the payer's (invalid BEEF bytes, a refused spend, no
    /// proof) → 400 `ERR_INVALID_PAYMENT`, the quote kept; the prefix is not
    /// consumed ([`PaymentResult::Failed`]).
    InvalidPayment { description: String },
    /// The server cannot judge the payment (the core answered
    /// `NoHeaderService`, or the server's own key does not derive: a
    /// `PaymentFault`) → 500 `ERR_PAYMENT_INTERNAL`: the server's own
    /// fault, never a client error; the prefix is not consumed
    /// ([`PaymentResult::Failed`]).
    ServerFault { description: String },
    /// The header service could not answer for a merkle root (the core
    /// answered `Unverifiable`) → 503 `ERR_HEADER_SERVICE_UNAVAILABLE`,
    /// `retryable: true` and `Retry-After`, the quote kept: a transient server-side condition, nothing served on an
    /// unchecked root (fail-closed), no fresh challenge, the prefix not
    /// consumed, the wallet not called; the client retries the same payment
    /// later ([`PaymentResult::Failed`]).
    HeaderServiceUnavailable { description: String },
    /// The payment is longer than the most this host reads of a payment →
    /// 413 `ERR_PAYMENT_SIZE`, not judged, the quote kept: no fresh
    /// challenge, the prefix not consumed, the wallet not called
    /// ([`PaymentResult::Failed`]).
    SizeNotJudged { size: Option<u64>, budget: u64 },
    /// Wallet accepted → [`PaymentResult::Verified`]; `satoshis_paid` is
    /// read from the paying output.
    Verified { satoshis_paid: u64, tx: String },
}

/// What this path does with the core's answer on the paying output.
#[derive(Debug, PartialEq, Eq)]
enum OutputJudgement {
    /// Serve; `satoshis_paid` is the amount the output carries.
    Covered { satoshis_paid: u64 },
    /// 400 `ERR_INVALID_PAYMENT`, the quote kept: no fresh challenge, the
    /// prefix not consumed, the wallet never called.
    NotCovered { description: String },
    /// 400 `ERR_INVALID_PAYMENT`, the quote kept; the prefix is kept.
    Invalid { description: String },
    /// 500 `ERR_PAYMENT_INTERNAL`: the server's own; the prefix is kept.
    ServerFault { description: String },
    /// 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept: the root could
    /// not be checked, so nothing is served (fail-closed); the client
    /// retries the same payment once the service answers.
    HeaderServiceUnavailable { description: String },
    /// 413 `ERR_PAYMENT_SIZE`, not judged, the quote kept; the prefix is kept.
    SizeNotJudged { size: Option<u64>, budget: u64 },
}

/// The wire pair for a root the header service could not check: a 503, the
/// server's transient condition, distinct from the 500 of a server that has
/// no header service at all and from the 400s of a payment that is wrong.
const HEADER_SERVICE_UNAVAILABLE: (u16, &str) = (503, "ERR_HEADER_SERVICE_UNAVAILABLE");

/// The one match on this path from the core's words (and faults) to what
/// the middleware answers:
///
/// | the core says | this path answers |
/// |---|---|
/// | `Verified { satoshis }` | serve; `satoshis_paid = satoshis` |
/// | `Underpaid` / `WrongScript` | 400, the quote kept: no fresh challenge, prefix not consumed, wallet not called |
/// | `NoHeaderService` | 500: the server's own fault |
/// | `RootMismatch` | 400: a proof that contradicts a block header is a fraud signal, refused |
/// | `Unverifiable`, `reason.is_server_side()` | 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept: refused, fail-closed (0.4.0); the client retries the same payment later |
/// | `Unverifiable`, the payer's reason | 400, the quote kept: unreadable bytes, no such output, a sender key that does not derive, invalid BEEF, a refused spend, no proof (0.5.0) |
/// | a `PaymentFault` | 500: the server's own key does not derive (0.5.0; a payer's bytes are never a fault) |
///
/// Only `Verified` serves. The output check ([`verify_payment_output`])
/// answers `Verified`, `Underpaid`, `WrongScript`, a payer-side
/// `Unverifiable` or the server's fault; the SPV words are the path's
/// standing answer should the check grow a proof step. The output check
/// asks no header service and runs no script, so at this door a payer never
/// meets the 500 of `NoHeaderService`, the 503 of a root not checked, nor a
/// work or memory decline (which this match would answer 400 with the
/// payer's reasons); a host that runs the verifier itself answers those by
/// [`PaymentVerifyError::response_class`](crate::PaymentVerifyError::response_class)
/// (a work or memory decline 422).
fn judge_paying_output(
    answer: std::result::Result<PaymentVerdict, PaymentFault>,
) -> OutputJudgement {
    match answer {
        Ok(PaymentVerdict::Verified { satoshis }) => OutputJudgement::Covered {
            satoshis_paid: satoshis,
        },
        Ok(verdict @ (PaymentVerdict::Underpaid { .. } | PaymentVerdict::WrongScript { .. })) => {
            OutputJudgement::NotCovered {
                description: verdict.to_string(),
            }
        }
        Ok(verdict @ PaymentVerdict::NoHeaderService) => OutputJudgement::ServerFault {
            description: verdict.to_string(),
        },
        Ok(verdict @ PaymentVerdict::RootMismatch { .. }) => OutputJudgement::Invalid {
            description: verdict.to_string(),
        },
        // A root that could not be checked is not evidence: refused, as the
        // server's transient condition (503) with the quote kept, never
        // served and never blamed on the client (fail-closed, 0.4.0).
        Ok(PaymentVerdict::Unverifiable {
            reason: bsv_middleware_core::UnverifiableReason::SizeNotJudged { size, budget },
        }) => OutputJudgement::SizeNotJudged { size, budget },
        Ok(verdict @ PaymentVerdict::Unverifiable { .. })
            if verdict.is_server_side_unverifiable() =>
        {
            OutputJudgement::HeaderServiceUnavailable {
                description: verdict.to_string(),
            }
        }
        // The payer's: unreadable bytes, no such output, a sender key that
        // does not derive, invalid BEEF, a refused spend, no proof. 400 with
        // the quote kept (0.5.0).
        Ok(verdict @ PaymentVerdict::Unverifiable { .. }) => OutputJudgement::Invalid {
            description: verdict.to_string(),
        },
        // A fault is the server's own (its key does not derive): never the
        // payer's bytes since 0.5.0.
        Err(fault) => OutputJudgement::ServerFault {
            description: fault.to_string(),
        },
    }
}

/// Request/`Response`-free core of BRC-29 payment processing.
///
/// Owns every ordering decision on the money path — auth gate → price →
/// challenge → header parse → HMAC verify → base64 decode → **consume
/// prefix** → internalize → **accepted gate / release** — over plain data,
/// so the whole path executes under native `cargo test` (handler logic
/// is executed by tests, not just its pure helpers).
///
/// Parameters that exist purely as seams:
/// - `calculate_price` is lazy so the Express ordering is preserved
///   exactly: the reference errors on a missing `req.auth` *before*
///   calling `calculateRequestPrice`.
/// - `internalize` abstracts the wallet-communication phase
///   ([`internalize_payment`] in production, whose `WorkerStorageClient`
///   HTTP transport cannot run off-Workers). It receives
///   `(derivation_prefix, derivation_suffix, tx_bytes)` and returns the
///   wallet's `internalizeAction` JSON.
async fn decide_payment<P, S, I, Fut>(
    auth_context: &AuthContext,
    calculate_price: P,
    payment_header: Option<String>,
    server_private_key: &str,
    prefixes: &S,
    internalize: I,
) -> Result<PaymentDecision>
where
    P: FnOnce() -> u64,
    S: PaymentPrefixStore + ?Sized,
    I: FnOnce(String, String, Vec<u8>) -> Fut,
    Fut: core::future::Future<Output = Result<serde_json::Value>>,
{
    decide_payment_input(
        auth_context,
        calculate_price,
        payment_header.into(),
        server_private_key,
        prefixes,
        internalize,
    )
    .await
}

/// [`decide_payment`] over the payment wherever the request carried it
/// ([`read_payment_input`]).
async fn decide_payment_input<P, S, I, Fut>(
    auth_context: &AuthContext,
    calculate_price: P,
    payment_input: PaymentInput,
    server_private_key: &str,
    prefixes: &S,
    internalize: I,
) -> Result<PaymentDecision>
where
    P: FnOnce() -> u64,
    S: PaymentPrefixStore + ?Sized,
    I: FnOnce(String, String, Vec<u8>) -> Fut,
    Fut: core::future::Future<Output = Result<serde_json::Value>>,
{
    // Step 1: Verify auth middleware ran first (matches Express check for req.auth.identityKey)
    if !auth_context.is_authenticated || auth_context.identity_key == "unknown" {
        return Ok(PaymentDecision::Misconfigured);
    }

    // Step 2: Calculate price
    let price = calculate_price();

    // Step 3: If price is 0, proceed immediately (matches Express: `req.payment = { satoshisPaid: 0 }`)
    if price == 0 {
        return Ok(PaymentDecision::Free);
    }

    // Create wallet for nonce operations
    let private_key = PrivateKey::from_hex(server_private_key).map_err(|e| {
        AuthCloudflareError::ConfigError(format!("Invalid server private key: {}", e))
    })?;
    let wallet = ProtoWallet::new(Some(private_key));

    // Step 4: Check for a payment (the header, or a multipart part)
    let payment_json = match payment_input {
        PaymentInput::Json(json) => json,
        PaymentInput::Absent => {
            // No payment provided - generate nonce and return 402
            // Matches Express: `const derivationPrefix = await createNonce(wallet)`
            // and its 503 when the nonce cannot be made (`index.ts:210-213`).
            let Ok(derivation_prefix) = create_nonce(&wallet, None, Some(ORIGINATOR)).await else {
                return Ok(PaymentDecision::ChallengeUnavailable);
            };
            return Ok(PaymentDecision::Challenge {
                price,
                derivation_prefix,
            });
        }
        PaymentInput::Malformed(fault) => return Ok(PaymentDecision::MalformedMultipart(fault)),
        PaymentInput::TooLong => {
            return Ok(size_not_judged(
                None,
                crate::DEFAULT_PAYMENT_BYTES_LIMIT as u64,
                &auth_context.identity_key,
            ))
        }
    };

    // Payment provided - parse and verify
    // Step 5: Parse payment JSON
    // Express: `paymentData = JSON.parse(String(bsvPaymentHeader))`
    let mut payment: BsvPayment = match serde_json::from_str(&payment_json) {
        Ok(p) => p,
        // Express catches parse error and returns ERR_MALFORMED_PAYMENT
        Err(_) => return Ok(PaymentDecision::MalformedHeader),
    };
    // The reference's `parsePaymentHeader` (`index.ts:88-96`): each member
    // in canonical base64; the transaction's is read once its size is known.
    if !is_canonical_base64(&payment.derivation_prefix)
        || !is_canonical_base64(&payment.derivation_suffix)
    {
        return Ok(PaymentDecision::MalformedHeader);
    }
    // The header's text is read; the payment holds what is used from it.
    drop(payment_json);

    // Step 6: Verify derivation prefix (nonce)
    // Express: `const valid = await verifyNonce(paymentData.derivationPrefix, wallet)`
    let nonce_valid = verify_nonce(&payment.derivation_prefix, &wallet, None, Some(ORIGINATOR))
        .await
        .unwrap_or_default();

    if !nonce_valid {
        // Express: returns ERR_INVALID_DERIVATION_PREFIX
        return Ok(PaymentDecision::InvalidPrefix);
    }

    // The payment's bytes, counted from the base64's length before any of it
    // is decoded: a payment longer than the most this host reads is not
    // judged, before anything is claimed or handed to the wallet.
    let budget = crate::DEFAULT_PAYMENT_BYTES_LIMIT;
    let size = base64_decoded_len(&payment.transaction);
    if size > budget {
        return Ok(size_not_judged(
            Some(size as u64),
            budget as u64,
            &auth_context.identity_key,
        ));
    }

    // Decode the transaction BEFORE consuming the prefix — a
    // malformed payload must not burn the client's derivation prefix.
    if !is_canonical_base64(&payment.transaction) {
        return Ok(PaymentDecision::MalformedHeader);
    }
    let Ok(tx_bytes) = from_base64(&payment.transaction) else {
        return Ok(PaymentDecision::MalformedHeader);
    };

    // The reference's `parseAtomicPayment` (`index.ts:105-126`): the payment
    // is taken only as Atomic BEEF, and what is read and handed to the
    // wallet from here on is its declared transaction and that
    // transaction's own dependency closure, as the key library writes it.
    let tx_bytes = match atomic_payment(&tx_bytes) {
        AtomicRead::Read(bytes) => bytes,
        AtomicRead::NotAtomic => {
            return Ok(PaymentDecision::InvalidPayment {
                description: NOT_ATOMIC.to_string(),
            })
        }
        AtomicRead::Unreadable => {
            return Ok(PaymentDecision::InvalidPayment {
                description: UNREADABLE_ATOMIC.to_string(),
            })
        }
    };
    // The paid request's record names the transaction as handed on.
    payment.transaction = bsv_sdk::primitives::to_base64(&tx_bytes);

    // Step 6a: read the output that will be internalized and compare it
    // with the price before anyone is asked to record it. The storage
    // server checks neither the amount nor the script, so this is the only
    // check on the path. The core answers in its words; `judge_paying_output`
    // is this path's one match over them. Before consumption: a refusal
    // here is deterministic, so it must not burn the prefix, and the quote
    // stays whole (no fresh challenge) for the corrected retry.
    let satoshis_paid = match judge_paying_output(verify_payment_output(
        server_private_key,
        &auth_context.identity_key,
        &payment.derivation_prefix,
        &payment.derivation_suffix,
        &tx_bytes,
        PAYMENT_OUTPUT_INDEX,
        price,
    )) {
        OutputJudgement::Covered { satoshis_paid } => satoshis_paid,
        OutputJudgement::NotCovered { description } => {
            return Ok(PaymentDecision::NotCovered { description })
        }
        OutputJudgement::Invalid { description } => {
            return Ok(PaymentDecision::InvalidPayment { description })
        }
        OutputJudgement::ServerFault { description } => {
            return Ok(PaymentDecision::ServerFault { description })
        }
        OutputJudgement::HeaderServiceUnavailable { description } => {
            return Ok(PaymentDecision::HeaderServiceUnavailable { description })
        }
        OutputJudgement::SizeNotJudged { size, budget } => {
            return Ok(size_not_judged(size, budget, &auth_context.identity_key))
        }
    };

    // M14: bind the subject before any wallet call. No expiry; faults fail closed.
    let txid = match payment_subject_txid(&tx_bytes) {
        Ok(txid) => txid,
        Err(reason) => {
            return Ok(PaymentDecision::InvalidPayment {
                description: reason.to_string(),
            })
        }
    };
    // `retaken`: this door's own earlier attempt with this transaction ended
    // in a wallet error, and the store's re-take is exact.
    let retaken = match prefixes
        .claim_prefix(&payment.derivation_prefix, &txid, ORIGINATOR)
        .await
    {
        Err(e) => {
            return Ok(PaymentDecision::PrefixStoreUnavailable {
                detail: e.to_string(),
            })
        }
        Ok(PrefixClaim::Won) => false,
        Ok(PrefixClaim::Retaken) => true,
        Ok(PrefixClaim::SameTransaction | PrefixClaim::Unknown) => {
            return Ok(PaymentDecision::ReplayedPrefix)
        }
        Ok(PrefixClaim::OtherTransaction) => {
            return Ok(PaymentDecision::PrefixUsedByAnotherTransaction)
        }
    };

    // Step 7: internalize the payment (see `internalize_payment`).
    // The whole wallet-communication phase maps to the reference's
    // try/catch around `wallet.internalizeAction(...)`.
    let internalize_result = internalize(
        payment.derivation_prefix.clone(),
        payment.derivation_suffix.clone(),
        tx_bytes,
    )
    .await;

    match internalize_result {
        Ok(result) => {
            // As the reference (ts-stack `57c5f130`, `index.ts:306-308`): a
            // result that is not newly accepted is 409
            // `ERR_PAYMENT_REPLAYED`, never a new challenge; the prefix
            // stays consumed. A missing or non-boolean `accepted` counts as
            // not accepted: never fail open on the money path. A merge on a
            // claim re-taken from an attempt released in the same claim store
            // (by any door of that store) is served: that attempt ended in a
            // wallet error and served nothing.
            if !internalize_accepted(&result) && !(retaken && internalize_merged(&result)) {
                warn_log(&wallet_rejected_line(
                    &txid,
                    &payment.derivation_prefix,
                    &payment.derivation_suffix,
                    &auth_context.identity_key,
                ));
                return Ok(PaymentDecision::WalletRejected {
                    txid,
                    derivation_prefix: payment.derivation_prefix,
                    derivation_suffix: payment.derivation_suffix,
                    sender_identity_key: auth_context.identity_key.clone(),
                });
            }

            // Success - matches Express: req.payment = { satoshisPaid, accepted, tx }
            Ok(PaymentDecision::Verified {
                satoshis_paid,
                tx: payment.transaction,
            })
        }
        Err(e) => {
            // Retain the binding even on an ambiguous wallet error: only this
            // transaction may retry, subject to the wallet's duplicate handling.
            if let Err(release_err) = prefixes
                .release_prefix(&payment.derivation_prefix, &txid)
                .await
            {
                warn_log(&format!("payment prefix release failed: {release_err}"));
            }

            // The reference's 400 `ERR_PAYMENT_FAILED` (`index.ts:348-350`),
            // with the door's sentence; the wallet's text goes to the log
            // alone, as the reference logs its error (`index.ts:143-149`).
            warn_log(&wallet_error_line(&txid, &payment.derivation_prefix, &e));
            Ok(PaymentDecision::InternalizeError)
        }
    }
}

/// What [`atomic_payment`] read.
enum AtomicRead {
    /// The declared transaction and its closure, as Atomic BEEF.
    Read(Vec<u8>),
    /// Bytes that do not begin with the Atomic BEEF prefix.
    NotAtomic,
    /// Bytes that begin with the prefix and that the library does not read
    /// or write as Atomic BEEF within the parse budget.
    Unreadable,
}

/// The four bytes an Atomic BEEF begins with (BRC-95), `0x01010101`.
const ATOMIC_BEEF_PREFIX: [u8; 4] = [0x01, 0x01, 0x01, 0x01];

/// The payment as this door reads it and hands it to the wallet: the
/// transaction an Atomic BEEF declares and its own dependency closure alone,
/// written by the key library (`Beef::to_binary_atomic`), as the reference's
/// `parseAtomicPayment` writes it (`toBinaryAtomic`). Bytes with no Atomic
/// prefix are [`AtomicRead::NotAtomic`]; bytes with it that the library does
/// not read or write as one are [`AtomicRead::Unreadable`]; the read carries
/// the output check's parse budget.
fn atomic_payment(tx_bytes: &[u8]) -> AtomicRead {
    use bsv_sdk::transaction::{Beef, BeefParseBudget};
    if !tx_bytes.starts_with(&ATOMIC_BEEF_PREFIX) {
        return AtomicRead::NotAtomic;
    }
    let read = Beef::from_binary_with_parse_budget(
        tx_bytes,
        &BeefParseBudget::per_element_overhead_multiple(
            bsv_middleware_core::PAYMENT_PARSE_OVERHEAD_MULTIPLE,
        ),
    )
    .ok()
    .and_then(|mut beef| {
        let subject = beef.atomic_txid?;
        beef.to_binary_atomic(subject).ok()
    });
    match read {
        Some(bytes) => AtomicRead::Read(bytes),
        None => AtomicRead::Unreadable,
    }
}

/// The reference's `isCanonicalBase64` (`index.ts:47-60`): the standard
/// alphabet, a length that is a multiple of four, at most two `=` at the end,
/// and the bits the padding leaves unused at zero.
fn is_canonical_base64(value: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = value.as_bytes();
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) || padding > 2 {
        return false;
    }
    let data = &bytes[..bytes.len() - padding];
    if !data.iter().all(|b| ALPHABET.contains(b)) {
        return false;
    }
    let last = ALPHABET
        .iter()
        .position(|&b| Some(&b) == data.last())
        .unwrap_or(0);
    match padding {
        0 => true,
        1 => last & 3 == 0,
        _ => last & 15 == 0,
    }
}

/// The bytes a base64 text decodes to, from its length and padding alone.
fn base64_decoded_len(encoded: &str) -> usize {
    let len = encoded.len();
    let padding = encoded
        .bytes()
        .rev()
        .take(2)
        .take_while(|&b| b == b'=')
        .count();
    let tail = match len % 4 {
        2 => 1,
        3 => 2,
        _ => 0,
    };
    (len / 4 * 3 + tail).saturating_sub(padding)
}

/// The size decline at this door, its one `payment.not_judged` line logged
/// with the payer's identity key.
fn size_not_judged(size: Option<u64>, budget: u64, payer: &str) -> PaymentDecision {
    let reason = bsv_middleware_core::UnverifiableReason::SizeNotJudged { size, budget };
    if let Some(line) = crate::payment_verify::not_judged_line(&reason, payer) {
        warn_log(&line);
    }
    PaymentDecision::SizeNotJudged { size, budget }
}

/// The 413 body of a size decline at this door: the adapter's one shape.
fn size_decline_body(size: Option<u64>, budget: u64) -> serde_json::Value {
    crate::payment_verify::size_decline_json(
        &bsv_middleware_core::UnverifiableReason::SizeNotJudged { size, budget },
    )
    .expect("a size decline has its body")
}

/// The status and the code of each answer of this door that carries one:
/// the reference's (bsv-blockchain/ts-stack `57c5f130`,
/// `payment-express-middleware/src/index.ts`) where it answers the same
/// situation, and the door's own where it has none (a row of
/// `docs/REFERENCE-DIFFERENCES.md`). `None` for a free or a verified
/// request, which carry no answer of the door's.
fn wire_class(decision: &PaymentDecision) -> Option<(u16, &'static str)> {
    Some(match decision {
        PaymentDecision::Free | PaymentDecision::Verified { .. } => return None,
        PaymentDecision::Misconfigured => (500, "ERR_SERVER_MISCONFIGURED"),
        PaymentDecision::Challenge { .. } => (402, "ERR_PAYMENT_REQUIRED"),
        PaymentDecision::ChallengeUnavailable | PaymentDecision::PrefixStoreUnavailable { .. } => {
            (503, "ERR_PAYMENT_UNAVAILABLE")
        }
        PaymentDecision::MalformedHeader | PaymentDecision::MalformedMultipart(_) => {
            (400, "ERR_MALFORMED_PAYMENT")
        }
        PaymentDecision::InvalidPrefix | PaymentDecision::PrefixUsedByAnotherTransaction => {
            (400, "ERR_INVALID_DERIVATION_PREFIX")
        }
        PaymentDecision::ReplayedPrefix | PaymentDecision::WalletRejected { .. } => {
            (409, "ERR_PAYMENT_REPLAYED")
        }
        PaymentDecision::InternalizeError => (400, "ERR_PAYMENT_FAILED"),
        PaymentDecision::NotCovered { .. } | PaymentDecision::InvalidPayment { .. } => {
            (400, "ERR_INVALID_PAYMENT")
        }
        PaymentDecision::ServerFault { .. } => (500, "ERR_PAYMENT_INTERNAL"),
        PaymentDecision::HeaderServiceUnavailable { .. } => HEADER_SERVICE_UNAVAILABLE,
        PaymentDecision::SizeNotJudged { .. } => (413, crate::ERR_PAYMENT_SIZE),
    })
}

/// What the door answers for a decision: nothing of its own (free, or
/// verified with the request's payment context), or one reply: its status,
/// its JSON body and its headers, the 402 challenge marked as such.
enum DoorReply {
    Free,
    Verified(PaymentContext),
    Reply {
        status: u16,
        body: serde_json::Value,
        headers: Vec<(String, String)>,
        challenge: bool,
    },
}

/// The one place each decision becomes its status, body and headers; both
/// renderers ([`decision_into_result`], [`decision_into_result_signed`])
/// write what this answers.
fn door_reply(decision: PaymentDecision, transports: Transports) -> DoorReply {
    let Some((status, code)) = wire_class(&decision) else {
        return match decision {
            PaymentDecision::Verified { satoshis_paid, tx } => {
                DoorReply::Verified(PaymentContext {
                    satoshis_paid,
                    accepted: true,
                    tx: Some(tx),
                })
            }
            _ => DoorReply::Free,
        };
    };
    let error = |description: &str| {
        serde_json::to_value(ErrorResponse::new(code, description))
            .expect("an error body serializes")
    };
    let (body, headers) = match decision {
        PaymentDecision::Free | PaymentDecision::Verified { .. } => unreachable!("no class"),
        PaymentDecision::Misconfigured => (
            error("The payment middleware must be executed after the Auth middleware."),
            Vec::new(),
        ),
        PaymentDecision::Challenge {
            price,
            derivation_prefix,
        } => (
            serde_json::json!({
                "status": "error",
                "code": code,
                "satoshisRequired": price,
                "description": transports.how_to_pay()
            }),
            challenge_header_pairs(price, &derivation_prefix, transports),
        ),
        PaymentDecision::ChallengeUnavailable => {
            let (_, body, headers) = challenge_unavailable_response();
            (body, headers)
        }
        PaymentDecision::MalformedHeader => (error(MALFORMED_HEADER), Vec::new()),
        PaymentDecision::MalformedMultipart(fault) => (error(fault.sentence()), Vec::new()),
        PaymentDecision::InvalidPrefix => (error(INVALID_PREFIX), Vec::new()),
        PaymentDecision::ReplayedPrefix => (error(REPLAYED), Vec::new()),
        PaymentDecision::PrefixUsedByAnotherTransaction => (
            error("The derivation prefix was already used by another transaction (BRC-105: each prefix pays once). Nothing was internalized; request a fresh challenge."),
            Vec::new(),
        ),
        PaymentDecision::PrefixStoreUnavailable { detail } => {
            warn_log(&format!("payment prefix store unavailable: {detail}"));
            let (_, body, headers) = payment_unavailable_response();
            (body, headers)
        }
        PaymentDecision::WalletRejected {
            txid,
            derivation_prefix,
            derivation_suffix,
            sender_identity_key,
        } => (
            wallet_rejected_body(
                &txid,
                &derivation_prefix,
                &derivation_suffix,
                &sender_identity_key,
            ),
            Vec::new(),
        ),
        PaymentDecision::InternalizeError => (error(WALLET_ERROR), Vec::new()),
        PaymentDecision::InvalidPayment { description }
        | PaymentDecision::ServerFault { description } => (error(&description), Vec::new()),
        PaymentDecision::NotCovered { description } => {
            (error(&not_covered_description(&description)), Vec::new())
        }
        PaymentDecision::HeaderServiceUnavailable { description } => {
            let (_, body, headers) = header_service_unavailable_response(&description);
            (body, headers)
        }
        PaymentDecision::SizeNotJudged { size, budget } => {
            (size_decline_body(size, budget), Vec::new())
        }
    };
    DoorReply::Reply {
        status,
        body,
        headers,
        challenge: status == 402,
    }
}

/// Renders a [`PaymentDecision`] into the [`PaymentResult`] (and its HTTP
/// `Response` bodies/headers); a 402 names `transports`, the ones the entry
/// point that answers reads.
fn decision_into_result(
    decision: PaymentDecision,
    transports: Transports,
) -> Result<PaymentResult> {
    match door_reply(decision, transports) {
        DoorReply::Free => Ok(PaymentResult::Free),
        DoorReply::Verified(context) => Ok(PaymentResult::Verified(context)),
        DoorReply::Reply {
            status,
            body,
            headers,
            challenge,
        } => {
            let response = Response::from_json(&body)
                .map_err(|e| AuthCloudflareError::TransportError(e.to_string()))?
                .with_status(status);
            for (name, value) in headers {
                response.headers().set(&name, &value)?;
            }
            let response = add_cors_headers(response);
            Ok(if challenge {
                PaymentResult::Required(response)
            } else {
                PaymentResult::Failed(response)
            })
        }
    }
}

/// [`decision_into_result`] with every built response BRC-104-signed
/// against the caller's [`AuthSession`]. Free/Verified variants carry no
/// response and pass through untouched.
fn decision_into_result_signed(
    decision: PaymentDecision,
    session: &AuthSession,
    transports: Transports,
) -> Result<PaymentResult> {
    match door_reply(decision, transports) {
        DoorReply::Free => Ok(PaymentResult::Free),
        DoorReply::Verified(context) => Ok(PaymentResult::Verified(context)),
        DoorReply::Reply {
            status,
            body,
            headers,
            challenge,
        } => {
            let response = sign_json_response(&body, status, &headers, session)?;
            Ok(if challenge {
                PaymentResult::Required(response)
            } else {
                PaymentResult::Failed(response)
            })
        }
    }
}

/// The 409 body of a payment the wallet did not take as new: the
/// reference's status and code (`index.ts:306-308`), and beside them what a
/// payer or a host needs to settle the payment by hand: its txid, its
/// derivation prefix and suffix, and the payer's identity key.
fn wallet_rejected_body(
    txid: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    sender_identity_key: &str,
) -> serde_json::Value {
    serde_json::json!({
        "status": "error",
        "code": "ERR_PAYMENT_REPLAYED",
        "txid": txid,
        "derivationPrefix": derivation_prefix,
        "derivationSuffix": derivation_suffix,
        "senderIdentityKey": sender_identity_key,
        "description": "This payment was not newly accepted. Nothing was served for it and no new payment is asked for: the payment named here is the host's to settle or return by hand.",
    })
}

/// The one line the door logs for a payment the wallet did not take as new:
/// what the host needs to settle it by hand.
fn wallet_rejected_line(
    txid: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    sender_identity_key: &str,
) -> String {
    format!(
        "payment.wallet_rejected txid={txid} derivationPrefix={derivation_prefix} derivationSuffix={derivation_suffix} senderIdentityKey={sender_identity_key}"
    )
}

/// The one line the door logs for a wallet call that ended in an error: the
/// wallet's text, which the payer is not given.
fn wallet_error_line(txid: &str, derivation_prefix: &str, error: &dyn std::fmt::Display) -> String {
    format!("payment.wallet_error txid={txid} derivationPrefix={derivation_prefix} error={error}")
}

/// The description of a wallet call that ended in an error: the door's own.
const WALLET_ERROR: &str = "The payment could not be accepted. Nothing was served. Present this same payment again; if it is refused again, ask for a new challenge and pay with a new transaction. The payment already sent is the host's to settle or return.";

/// The description of a payment that carries the Atomic BEEF prefix and
/// cannot be read.
const UNREADABLE_ATOMIC: &str = "The payment transaction carries the Atomic BEEF prefix and could not be read: its bytes are not a BEEF this door reads, or they pass the door's parse budget. Send the payment as the wallet's createAction returned it.";

/// The 503 of a challenge that could not be made (the reference's
/// `index.ts:210-213`), to be retried: `retryable: true` and `Retry-After`.
fn challenge_unavailable_response() -> (u16, serde_json::Value, Vec<(String, String)>) {
    (
        503,
        serde_json::json!({
            "status": "error",
            "code": "ERR_PAYMENT_UNAVAILABLE",
            "description": "Payment processing is temporarily unavailable. Send the request again.",
            "retryable": true
        }),
        vec![("Retry-After".into(), "5".into())],
    )
}

/// The 503 of a root the header service could not check, to be retried with
/// the same payment: `retryable: true` and `Retry-After`.
fn header_service_unavailable_response(
    detail: &str,
) -> (u16, serde_json::Value, Vec<(String, String)>) {
    let (status, code) = HEADER_SERVICE_UNAVAILABLE;
    (
        status,
        serde_json::json!({
            "status": "error",
            "code": code,
            "description": header_service_unavailable_description(detail),
            "retryable": true
        }),
        vec![("Retry-After".into(), "5".into())],
    )
}

/// Shared wire response for the stock door's and `payment_prefix_gate`'s claim-store failures.
pub(crate) fn payment_unavailable_response() -> (u16, serde_json::Value, Vec<(String, String)>) {
    (
        503,
        serde_json::json!({
            "status": "error",
            "code": "ERR_PAYMENT_UNAVAILABLE",
            "description": "Payment processing is temporarily unavailable. Retry the same payment.",
            "retryable": true
        }),
        vec![("Retry-After".into(), "5".into())],
    )
}

/// The 503 body description for a root the header service could not check:
/// nothing was charged, the quote stands, the client retries the SAME
/// payment later (not a corrected one: the payment may well be right).
fn header_service_unavailable_description(detail: &str) -> String {
    format!(
        "{detail}. The server could not check the payment's proof against a block header, so it was not accepted; nothing was charged and the challenge is unchanged. Retry the same payment later under the same derivation prefix."
    )
}

/// The 400 body description for a payment that does not cover the price:
/// the quote stands, so the client is told to retry under the same prefix.
fn not_covered_description(detail: &str) -> String {
    format!(
        "The BSV payment does not pay the required amount to the server ({detail}). The payment challenge is unchanged: correct the payment and retry with the same derivation prefix."
    )
}

/// The description of a derivation prefix this door does not verify: no
/// challenge rides with it, so it says how to get one, and whose the payment
/// already sent is.
const INVALID_PREFIX: &str = "The X-BSV-Payment-Derivation-Prefix header is not valid: ask for a new challenge by sending the request again without a payment; a payment already sent is the host's to settle or return.";

/// The description of a payment that is not an Atomic BEEF: what to send.
const NOT_ATOMIC: &str = "The payment transaction is not an Atomic BEEF: send the payment as Atomic BEEF (BRC-95), the form a BRC-100 wallet's createAction returns.";

/// The description of a payment that is not a JSON object of three
/// canonical base64 members (the reference's, `index.ts:448`, `:454`).
const MALFORMED_HEADER: &str = "The X-BSV-Payment header is malformed.";

/// The description of the same payment presented again (the reference's,
/// `index.ts:334`).
const REPLAYED: &str = "This payment was already used.";

/// The description of a payment both in the header and in a multipart part.
#[cfg(test)]
const MALFORMED_MULTIPART: &str =
    crate::middleware::multipart::MultipartFault::TwoPayments.sentence();

/// [`challenge_headers`] as owned pairs — the shape [`sign_json_response`]
/// takes (and signs: `x-bsv-payment-*` headers are in the signable set).
fn challenge_header_pairs(
    price: u64,
    derivation_prefix: &str,
    transports: Transports,
) -> Vec<(String, String)> {
    vec![
        (
            payment_headers::VERSION.to_string(),
            PAYMENT_VERSION.to_string(),
        ),
        (
            payment_headers::SATOSHIS_REQUIRED.to_string(),
            price.to_string(),
        ),
        (
            payment_headers::DERIVATION_PREFIX.to_string(),
            derivation_prefix.to_string(),
        ),
        (
            payment_headers::TRANSPORTS.to_string(),
            transports.value().to_string(),
        ),
    ]
}

/// Warn on the Workers console; no-op under native `cargo test` (the
/// `console_*` macros call wasm-bindgen imports that panic off-WASM, and
/// the decision core executes natively in tests).
fn warn_log(message: &str) {
    #[cfg(target_arch = "wasm32")]
    worker::console_warn!("{}", message);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = message;
}

/// Wallet-communication phase of payment processing.
///
/// Creates a BRC-103/104 session with the storage server on first RPC call.
/// Sequence: makeAvailable → findOrInsertUser → internalizeAction (matches
/// wallet-toolbox StorageClient initialization pattern). Any failure here is
/// the equivalent of the TS reference's `catch` around
/// `wallet.internalizeAction(...)` and maps to a 400 `ERR_PAYMENT_FAILED`
/// (after releasing the consumed prefix).
///
/// The server identity is derived from `options.server_private_key` — the
/// same key the decision core's nonce wallet uses.
async fn internalize_payment<F>(
    options: &PaymentMiddlewareOptions<F>,
    auth_context: &AuthContext,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: Vec<u8>,
) -> Result<serde_json::Value> {
    let storage_wallet = ProtoWallet::new(Some(
        PrivateKey::from_hex(&options.server_private_key).map_err(|e| {
            AuthCloudflareError::ConfigError(format!("Invalid server private key: {}", e))
        })?,
    ));
    let server_identity = storage_wallet.identity_key().to_hex();
    let mut storage_client = WorkerStorageClient::new(storage_wallet, &options.storage_url);

    // Initialize connection and register user
    storage_client.make_available().await?;
    let user_result: serde_json::Value =
        storage_client.find_or_insert_user(&server_identity).await?;
    let user_id = user_result.get("userId").and_then(|v| v.as_i64());

    let auth_json = serde_json::json!({
        "identityKey": server_identity,
        "userId": user_id
    });
    // Express equivalent:
    //   const { accepted } = await wallet.internalizeAction({
    //     tx: Utils.toArray(paymentData.transaction, 'base64'),
    //     outputs: [{ paymentRemittance: { derivationPrefix, derivationSuffix, senderIdentityKey }, outputIndex: 0, protocol: 'wallet payment' }],
    //     description: 'Payment for request'
    //   })
    //
    // The request is written once, `tx` as its byte values straight into the
    // signed buffer, and `tx_bytes` is released before it is sent.
    let args_json = remittance_args(
        derivation_prefix,
        derivation_suffix,
        &auth_context.identity_key,
        options.labels.as_ref(),
    );

    storage_client
        .internalize_action_with_tx(auth_json, args_json, tx_bytes)
        .await
}

/// The `internalizeAction` args for a verified payment, every field but
/// `tx` (which the storage client writes beside them, in the place
/// [`internalize_args`]' value holds it). Labels ride top-level (the shape
/// wallet storage persists and `listActions({labels})` filters on); `None`
/// omits the key entirely (bit-compatible pre-labels shape).
fn remittance_args(
    derivation_prefix: &str,
    derivation_suffix: &str,
    sender_identity_key: &str,
    labels: Option<&Vec<String>>,
) -> serde_json::Value {
    let mut args = serde_json::json!({
        "outputs": [{
            "outputIndex": PAYMENT_OUTPUT_INDEX,
            "protocol": "wallet payment",
            "paymentRemittance": {
                "derivationPrefix": derivation_prefix,
                "derivationSuffix": derivation_suffix,
                "senderIdentityKey": sender_identity_key
            },
            "insertionRemittance": null
        }],
        "description": "Payment for request"
    });
    if let Some(labels) = labels {
        args["labels"] = serde_json::json!(labels);
    }
    args
}

/// The `internalizeAction` args for a verified payment as one value, `tx`
/// included: the tests pin the request the storage client writes to the
/// one this value serializes to.
#[cfg(test)]
fn internalize_args(
    tx_bytes: &[u8],
    derivation_prefix: &str,
    derivation_suffix: &str,
    sender_identity_key: &str,
    labels: Option<&Vec<String>>,
) -> serde_json::Value {
    let mut args = serde_json::json!({
        "tx": tx_bytes,
        "outputs": [{
            "outputIndex": PAYMENT_OUTPUT_INDEX,
            "protocol": "wallet payment",
            "paymentRemittance": {
                "derivationPrefix": derivation_prefix,
                "derivationSuffix": derivation_suffix,
                "senderIdentityKey": sender_identity_key
            },
            "insertionRemittance": null
        }],
        "description": "Payment for request"
    });
    if let Some(labels) = labels {
        args["labels"] = serde_json::json!(labels);
    }
    args
}

/// A wallet answer of `accepted: true, isMerge: true`: the wallet already
/// held the transaction. Served only on a claim re-taken from an attempt
/// released in the same claim store ([`PrefixClaim::Retaken`]), by whichever
/// door of that store released it.
fn internalize_merged(result: &serde_json::Value) -> bool {
    result.get("accepted") == Some(&serde_json::Value::Bool(true))
        && result.get("isMerge") == Some(&serde_json::Value::Bool(true))
}

/// Whether an `internalizeAction` response affirmatively accepted the payment.
///
/// Only a literal `"accepted": true` counts, with `isMerge` absent or a
/// literal `false`; missing or non-boolean values are treated as rejected
/// (never fail open on the money path). See
/// [`process_payment_with_storage`] for the reference's answer to the same
/// result.
fn internalize_accepted(result: &serde_json::Value) -> bool {
    // The reference's `isNewlyAcceptedInternalization` (`index.ts:166-175`).
    result.get("accepted") == Some(&serde_json::Value::Bool(true))
        && result
            .get("isMerge")
            .is_none_or(|merge| merge == &serde_json::Value::Bool(false))
}

/// Add payment success headers to response.
///
/// Express equivalent: `res.set({ 'x-bsv-payment-satoshis-paid': String(requestPrice) })`
pub fn add_payment_headers(response: Response, payment: &PaymentContext) -> Response {
    let headers = Headers::new();
    let _ = headers.set(
        payment_headers::SATOSHIS_PAID,
        &payment.satoshis_paid.to_string(),
    );
    response.with_headers(headers)
}

/// Creates a payment failed response.
pub fn payment_failed_response(error: &str) -> worker::Result<Response> {
    let response =
        Response::from_json(&ErrorResponse::new("ERR_PAYMENT_FAILED", error))?.with_status(400);
    Ok(add_cors_headers(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_sdk::primitives::PrivateKey;

    const TEST_KEY_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    // ===========================================
    // Labels hook + internalize args wire shape
    // ===========================================

    #[test]
    fn internalize_args_without_labels_omits_the_key_entirely() {
        let args = internalize_args(&[1u8, 2, 3], "prefix-b64", "suffix-b64", "02abc", None);
        assert!(
            args.get("labels").is_none(),
            "labels key must be absent, not null"
        );
        let pr = &args["outputs"][0]["paymentRemittance"];
        assert_eq!(pr["derivationPrefix"], "prefix-b64");
        assert_eq!(pr["derivationSuffix"], "suffix-b64");
        assert_eq!(pr["senderIdentityKey"], "02abc");
        assert_eq!(args["outputs"][0]["protocol"], "wallet payment");
        assert_eq!(args["description"], "Payment for request");
    }

    #[test]
    fn internalize_args_with_labels_rides_them_top_level() {
        let labels = vec!["beacon read-fee".to_string()];
        let args = internalize_args(&[1u8], "p", "s", "02abc", Some(&labels));
        assert_eq!(args["labels"], serde_json::json!(["beacon read-fee"]));
    }

    #[test]
    fn with_labels_builder_sets_labels_and_defaults_are_none() {
        let opts = PaymentMiddlewareOptions::new("key".to_string(), |_req: &Request| 1u64);
        assert!(
            opts.labels.is_none(),
            "labels default to None (pre-labels wire shape)"
        );
        let opts = opts.with_labels(vec!["beacon donation".to_string()]);
        assert_eq!(
            opts.labels.as_deref(),
            Some(&["beacon donation".to_string()][..])
        );
    }

    // ===========================================
    // Payment header constant tests
    // ===========================================

    #[test]
    fn test_payment_header_constants() {
        // Verify header names match BRC-29 spec exactly
        assert_eq!(payment_headers::PAYMENT, "x-bsv-payment");
        assert_eq!(payment_headers::VERSION, "x-bsv-payment-version");
        assert_eq!(
            payment_headers::SATOSHIS_REQUIRED,
            "x-bsv-payment-satoshis-required"
        );
        assert_eq!(
            payment_headers::DERIVATION_PREFIX,
            "x-bsv-payment-derivation-prefix"
        );
        assert_eq!(
            payment_headers::SATOSHIS_PAID,
            "x-bsv-payment-satoshis-paid"
        );
    }

    #[test]
    fn test_payment_version() {
        assert_eq!(PAYMENT_VERSION, "1.0");
    }

    // ===========================================
    // HMAC nonce tests (stateless derivation prefix)
    // ===========================================

    #[tokio::test]
    async fn test_create_and_verify_nonce() {
        let pk = PrivateKey::from_hex(TEST_KEY_HEX).unwrap();
        let wallet = ProtoWallet::new(Some(pk));

        // Create a nonce (derivation prefix)
        let nonce = create_nonce(&wallet, None, Some(ORIGINATOR)).await.unwrap();
        assert!(!nonce.is_empty(), "Nonce should not be empty");

        // Verify the nonce - should succeed
        let valid = verify_nonce(&nonce, &wallet, None, Some(ORIGINATOR))
            .await
            .unwrap();
        assert!(valid, "Valid nonce should verify");
    }

    #[tokio::test]
    async fn test_nonce_verification_fails_for_different_key() {
        let pk1 = PrivateKey::from_hex(TEST_KEY_HEX).unwrap();
        let wallet1 = ProtoWallet::new(Some(pk1));

        let pk2 = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000002",
        )
        .unwrap();
        let wallet2 = ProtoWallet::new(Some(pk2));

        // Create with wallet1
        let nonce = create_nonce(&wallet1, None, Some(ORIGINATOR))
            .await
            .unwrap();

        // Verify with wallet2 - should fail
        let valid = verify_nonce(&nonce, &wallet2, None, Some(ORIGINATOR))
            .await
            .unwrap();
        assert!(!valid, "Nonce created with different key should not verify");
    }

    #[tokio::test]
    async fn test_nonce_verification_fails_for_tampered_nonce() {
        let pk = PrivateKey::from_hex(TEST_KEY_HEX).unwrap();
        let wallet = ProtoWallet::new(Some(pk));

        let nonce = create_nonce(&wallet, None, Some(ORIGINATOR)).await.unwrap();

        // Tamper with the nonce — with a byte that DIFFERS from the original's
        // first (a fixed "x" equalled the original one run in sixty-four: the
        // 2026-09-14 flake, "zero flakiness is a bug").
        let first = nonce.as_bytes()[0] as char;
        let tampered = format!("{}{}", if first == 'x' { 'y' } else { 'x' }, &nonce[1..]);

        let valid = verify_nonce(&tampered, &wallet, None, Some(ORIGINATOR))
            .await
            .unwrap_or(false);
        assert!(!valid, "Tampered nonce should not verify");
    }

    #[tokio::test]
    async fn test_nonce_uniqueness() {
        let pk = PrivateKey::from_hex(TEST_KEY_HEX).unwrap();
        let wallet = ProtoWallet::new(Some(pk));

        let nonce1 = create_nonce(&wallet, None, Some(ORIGINATOR)).await.unwrap();
        let nonce2 = create_nonce(&wallet, None, Some(ORIGINATOR)).await.unwrap();

        assert_ne!(nonce1, nonce2, "Each nonce should be unique");

        // Both should still verify
        let valid1 = verify_nonce(&nonce1, &wallet, None, Some(ORIGINATOR))
            .await
            .unwrap();
        let valid2 = verify_nonce(&nonce2, &wallet, None, Some(ORIGINATOR))
            .await
            .unwrap();
        assert!(valid1 && valid2, "Both nonces should verify");
    }

    // ===========================================
    // accepted-gate tests
    // ===========================================
    // The TS reference (payment-express-middleware 1.2.3) proceeds to next()
    // regardless of `accepted`. We gate: only a literal `accepted: true`
    // counts, and anything else is a rejected payment.

    #[test]
    fn test_internalize_accepted_true() {
        let result = serde_json::json!({ "accepted": true, "satoshisPaid": 100 });
        assert!(internalize_accepted(&result));
    }

    #[test]
    fn test_internalize_accepted_false_is_rejected() {
        let result = serde_json::json!({ "accepted": false });
        assert!(
            !internalize_accepted(&result),
            "accepted=false must NOT be treated as success"
        );
    }

    #[test]
    fn test_internalize_accepted_missing_is_rejected() {
        let result = serde_json::json!({ "satoshisPaid": 100 });
        assert!(
            !internalize_accepted(&result),
            "missing accepted field must fail closed"
        );
    }

    #[test]
    fn test_internalize_accepted_non_bool_is_rejected() {
        for v in [
            serde_json::json!({ "accepted": "true" }),
            serde_json::json!({ "accepted": 1 }),
            serde_json::json!({ "accepted": null }),
        ] {
            assert!(
                !internalize_accepted(&v),
                "non-boolean accepted must fail closed: {v}"
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn test_payment_nonce_scope_constant() {
        // Consumed derivation prefixes are recorded under this scope in the
        // SessionStorage nonce store; changing it orphans consumption records.
        assert_eq!(PAYMENT_NONCE_SCOPE, "payment-derivation-prefix");
    }

    // ===========================================
    // BsvPayment deserialization tests
    // ===========================================

    #[test]
    fn test_bsv_payment_deserialization() {
        let json = r#"{
            "derivationPrefix": "test-prefix",
            "derivationSuffix": "test-suffix",
            "transaction": "AQAAAA=="
        }"#;

        let payment: BsvPayment = serde_json::from_str(json).unwrap();
        assert_eq!(payment.derivation_prefix, "test-prefix");
        assert_eq!(payment.derivation_suffix, "test-suffix");
        assert_eq!(payment.transaction, "AQAAAA==");
    }

    #[test]
    fn test_bsv_payment_camel_case() {
        // Verify camelCase deserialization matches Express's JSON.parse()
        let json = r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"dHg="}"#;
        let payment: BsvPayment = serde_json::from_str(json).unwrap();
        assert_eq!(payment.derivation_prefix, "p");
        assert_eq!(payment.derivation_suffix, "s");
        assert_eq!(payment.transaction, "dHg=");
    }

    #[test]
    fn test_bsv_payment_missing_field_fails() {
        let json = r#"{"derivationPrefix":"p","derivationSuffix":"s"}"#;
        let result: std::result::Result<BsvPayment, _> = serde_json::from_str(json);
        assert!(result.is_err(), "Missing transaction field should fail");
    }

    #[test]
    fn test_bsv_payment_invalid_json_fails() {
        let result: std::result::Result<BsvPayment, _> = serde_json::from_str("not json");
        assert!(result.is_err(), "Invalid JSON should fail");
    }

    // ===========================================
    // PaymentContext tests
    // ===========================================

    #[test]
    fn test_payment_context_with_tx() {
        let ctx = PaymentContext {
            satoshis_paid: 500,
            accepted: true,
            tx: Some("base64tx".to_string()),
        };
        assert_eq!(ctx.satoshis_paid, 500);
        assert!(ctx.accepted);
        assert_eq!(ctx.tx.as_deref(), Some("base64tx"));
    }

    #[test]
    fn test_payment_context_free() {
        let ctx = PaymentContext {
            satoshis_paid: 0,
            accepted: true,
            tx: None,
        };
        assert_eq!(ctx.satoshis_paid, 0);
        assert!(ctx.tx.is_none());
    }

    // ===========================================
    // ErrorResponse tests
    // ===========================================

    #[test]
    fn test_error_response_serialization() {
        let err = ErrorResponse::new("ERR_PAYMENT_REQUIRED", "Payment needed");
        let json = serde_json::to_string(&err).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed["status"], "error");
        assert_eq!(parsed["code"], "ERR_PAYMENT_REQUIRED");
        assert_eq!(parsed["description"], "Payment needed");
    }

    #[test]
    fn test_error_response_matches_express_format() {
        // Express returns: { status: 'error', code: '...', description: '...' }
        let err = ErrorResponse::new("ERR_MALFORMED_PAYMENT", "Bad JSON");
        let json = serde_json::to_string(&err).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        // Must have exactly these fields (matching Express)
        assert!(parsed.get("status").is_some());
        assert!(parsed.get("code").is_some());
        assert!(parsed.get("description").is_some());
    }

    // ===========================================
    // PaymentMiddlewareOptions tests
    // ===========================================

    #[test]
    fn test_payment_middleware_options_construction() {
        let opts = PaymentMiddlewareOptions::new("key".to_string(), |_req: &Request| 100u64);
        assert_eq!(opts.server_private_key, "key");
        assert_eq!(opts.storage_url, WorkerStorageClient::MAINNET_URL);
    }

    #[test]
    fn test_payment_middleware_options_custom_storage_url() {
        let opts = PaymentMiddlewareOptions::with_storage_url(
            "key".to_string(),
            |_req: &Request| 100u64,
            "https://custom-storage.example.com".to_string(),
        );
        assert_eq!(opts.storage_url, "https://custom-storage.example.com");
    }

    // ===========================================
    // Executed money-path tests
    // ===========================================
    // `decide_payment` is the whole payment decision path over plain data
    // (no worker::Request/Response, which only exist on a live Workers
    // runtime), so these tests EXECUTE the ordering that matters on the
    // money path — consume-before-internalize, replay rejection, release
    // on wallet error, keep-consumed on wallet rejection, fail-closed on
    // storage faults — instead of only covering pure helpers (#29 lesson).

    // ===========================================
    // The six words on the paying output
    // ===========================================
    //
    // `judge_paying_output` is this path's one match over the core's
    // answer. The output check gives three of the six words today; the
    // table pins all six (and the faults), so the path's answer to a proof
    // step is settled before one exists.
    mod judge {
        use super::*;

        fn covered(judgement: OutputJudgement) -> u64 {
            match judgement {
                OutputJudgement::Covered { satoshis_paid } => satoshis_paid,
                other => panic!("expected Covered, got {other:?}"),
            }
        }

        #[test]
        fn a_size_decline_is_its_own_judgement() {
            let j = judge_paying_output(Ok(PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::SizeNotJudged {
                    size: Some(11),
                    budget: 10,
                },
            }));
            assert_eq!(
                j,
                OutputJudgement::SizeNotJudged {
                    size: Some(11),
                    budget: 10
                }
            );
        }

        #[test]
        fn verified_serves_the_amount_read() {
            let j = judge_paying_output(Ok(PaymentVerdict::Verified { satoshis: 501 }));
            assert_eq!(covered(j), 501);
        }

        #[test]
        fn underpaid_and_wrong_script_are_refused_with_the_quote_kept() {
            let j = judge_paying_output(Ok(PaymentVerdict::Underpaid {
                paid: 499,
                required: 500,
            }));
            assert!(
                matches!(&j, OutputJudgement::NotCovered { description }
                    if description.contains("carries 499 satoshis but 500 are required")),
                "{j:?}"
            );
            let j = judge_paying_output(Ok(PaymentVerdict::WrongScript {
                expected: "aa".into(),
                actual: "bb".into(),
            }));
            assert!(
                matches!(&j, OutputJudgement::NotCovered { description }
                    if description.contains("does not pay this server's BRC-29 derived key")),
                "{j:?}"
            );
        }

        #[test]
        fn no_header_service_is_the_servers_own_fault() {
            let j = judge_paying_output(Ok(PaymentVerdict::NoHeaderService));
            assert!(
                matches!(&j, OutputJudgement::ServerFault { description }
                    if description.contains("header service")),
                "{j:?}"
            );
        }

        #[test]
        fn root_mismatch_is_refused_without_a_fresh_challenge() {
            let j = judge_paying_output(Ok(PaymentVerdict::RootMismatch {
                height: 42,
                root: "ab".into(),
            }));
            assert!(
                matches!(&j, OutputJudgement::Invalid { description }
                    if description.contains("height 42")),
                "{j:?}"
            );
        }

        /// Fail-closed (0.4.0): a root the header service could not check
        /// is never served. It is the server's transient condition, so the
        /// answer is a 503 of its own (not the 500 of a missing service, not
        /// a 400 blaming the client), the quote kept for a retry of the same
        /// payment.
        #[test]
        fn unverifiable_is_refused_as_header_service_unavailable_with_the_quote_kept() {
            let j = judge_paying_output(Ok(PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::HeaderLookupFailed {
                    height: 7,
                    reason: "HTTP 503".into(),
                },
            }));
            assert!(
                matches!(&j, OutputJudgement::HeaderServiceUnavailable { description }
                    if description.contains("HTTP 503") && description.contains("height 7")),
                "{j:?}"
            );
            assert_eq!(
                HEADER_SERVICE_UNAVAILABLE,
                (503, "ERR_HEADER_SERVICE_UNAVAILABLE")
            );
            let body = header_service_unavailable_description("detail");
            assert!(
                body.starts_with("detail.")
                    && body.contains("nothing was charged")
                    && body.contains("same derivation prefix"),
                "{body}"
            );
        }

        /// The payer's side of `Unverifiable` (0.5.0): unreadable bytes, no such output, invalid BEEF, a
        /// refused spend, no proof. A 400 with the quote kept, never the 503
        /// of the server's own outage.
        #[test]
        fn payer_side_unverifiable_is_an_invalid_payment_with_the_quote_kept() {
            for reason in [
                UnverifiableReason::MalformedTransaction("x".into()),
                UnverifiableReason::OutputMissing {
                    output_index: 0,
                    output_count: 0,
                },
                UnverifiableReason::KeyDerivation("sender".into()),
                UnverifiableReason::InvalidBeef {
                    offset: 12,
                    kind: "InputNamesNoElement".into(),
                    reason: "x".into(),
                },
                UnverifiableReason::SpendRefused {
                    offset: 40,
                    txid: "ab".into(),
                    input: Some(0),
                    why: "Script".into(),
                },
                UnverifiableReason::NoProof { txid: "ab".into() },
                UnverifiableReason::NoTransaction,
            ] {
                let verdict = PaymentVerdict::Unverifiable { reason };
                let text = verdict.to_string();
                let j = judge_paying_output(Ok(verdict));
                assert!(
                    matches!(&j, OutputJudgement::Invalid { description } if *description == text),
                    "{j:?}"
                );
            }
        }

        /// A fault is the server's own (0.5.0): its key does not derive.
        #[test]
        fn every_fault_is_the_servers_own() {
            for fault in [
                PaymentFault::KeyDerivation("x".into()),
                PaymentFault::Source("x".into()),
            ] {
                let text = fault.to_string();
                let j = judge_paying_output(Err(fault));
                assert!(
                    matches!(&j, OutputJudgement::ServerFault { description } if *description == text),
                    "{j:?}"
                );
            }
        }
    }

    mod decide {
        use super::*;
        use bsv_middleware_core::{MemoryStore, StoreError};

        #[derive(Default)]
        struct TestPrefixes {
            inner: MemoryStore,
            held: std::cell::RefCell<std::collections::HashSet<String>>,
            fail_release: std::cell::Cell<bool>,
        }
        impl TestPrefixes {
            fn is_consumed(&self, prefix: &str) -> bool {
                self.held.borrow().contains(prefix)
            }
            fn consumed_count(&self) -> usize {
                self.held.borrow().len()
            }
            fn fail_consume(&self, fail: bool) {
                self.inner.fail(fail);
            }
            fn fail_release(&self, fail: bool) {
                self.fail_release.set(fail);
            }
        }
        impl PaymentPrefixStore for TestPrefixes {
            async fn claim_prefix(
                &self,
                prefix: &str,
                txid: &str,
                agent: &str,
            ) -> std::result::Result<PrefixClaim, StoreError> {
                let result = self.inner.claim_prefix(prefix, txid, agent).await?;
                if matches!(result, PrefixClaim::Won | PrefixClaim::Retaken) {
                    self.held.borrow_mut().insert(prefix.to_string());
                }
                Ok(result)
            }
            async fn release_prefix(
                &self,
                prefix: &str,
                txid: &str,
            ) -> std::result::Result<(), StoreError> {
                if self.fail_release.get() {
                    return Err(StoreError::new("release fault"));
                }
                self.inner.release_prefix(prefix, txid).await?;
                self.held.borrow_mut().remove(prefix);
                Ok(())
            }
        }
        use crate::types::AuthContext;

        /// The paying client's identity key: 2·G, a point on the curve
        /// (the BRC-29 derivation needs one).
        const CLIENT_IDENTITY: &str =
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        const PRICE: u64 = 500;

        fn server_wallet() -> ProtoWallet {
            ProtoWallet::new(Some(PrivateKey::from_hex(TEST_KEY_HEX).unwrap()))
        }

        fn auth() -> AuthContext {
            AuthContext::authenticated(CLIENT_IDENTITY.to_string())
        }

        /// A server-issued 402 challenge prefix, exactly as `Challenge`
        /// (and the deployed 402 builders) would hand to a client.
        async fn issued_prefix() -> String {
            create_nonce(&server_wallet(), None, Some(ORIGINATOR))
                .await
                .unwrap()
        }

        /// A payment of exactly the price to the server's derived key.
        fn header_for(prefix: &str) -> Option<String> {
            header_paying(prefix, &[(PRICE, derived_script(prefix))])
        }

        fn other_transaction(prefix: &str) -> Option<String> {
            header_paying(prefix, &[(PRICE + 1, derived_script(prefix))])
        }

        #[tokio::test]
        async fn a_prefix_reused_with_a_new_transaction_is_refused_before_the_wallet() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let first = header_for(&prefix);
            let second = other_transaction(&prefix);
            let txid = |header: &Option<String>| {
                let payment: BsvPayment = serde_json::from_str(header.as_ref().unwrap()).unwrap();
                payment_subject_txid(&from_base64(&payment.transaction).unwrap()).unwrap()
            };
            assert_ne!(txid(&first), txid(&second));
            let calls = std::cell::Cell::new(0);
            let wallet = |_, _, _| {
                calls.set(calls.get() + 1);
                async { Ok(serde_json::json!({ "accepted": true })) }
            };
            let first = decide_payment(&auth(), || PRICE, first, TEST_KEY_HEX, &store, wallet)
                .await
                .unwrap();
            assert!(matches!(first, PaymentDecision::Verified { .. }));
            let second = decide_payment(&auth(), || PRICE, second, TEST_KEY_HEX, &store, wallet)
                .await
                .unwrap();
            assert_eq!(second, PaymentDecision::PrefixUsedByAnotherTransaction);
            assert_eq!(calls.get(), 1);
        }

        fn exact_payment_b64(prefix: &str) -> String {
            crafted_payment_b64(&[(PRICE, derived_script(prefix))])
        }

        /// Internalizer for paths that must reject BEFORE the wallet.
        async fn wallet_unreachable(
            _prefix: String,
            _suffix: String,
            _tx: Vec<u8>,
        ) -> Result<serde_json::Value> {
            panic!("internalizeAction must not be reached on this path");
        }

        async fn wallet_accepts(
            _prefix: String,
            _suffix: String,
            _tx: Vec<u8>,
        ) -> Result<serde_json::Value> {
            Ok(serde_json::json!({ "accepted": true }))
        }

        async fn wallet_rejects(
            _prefix: String,
            _suffix: String,
            _tx: Vec<u8>,
        ) -> Result<serde_json::Value> {
            Ok(serde_json::json!({ "accepted": false }))
        }

        async fn wallet_errors(
            _prefix: String,
            _suffix: String,
            _tx: Vec<u8>,
        ) -> Result<serde_json::Value> {
            Err(AuthCloudflareError::TransportError("wallet down".into()))
        }

        #[tokio::test]
        async fn misconfigured_auth_rejects_before_price_calculation() {
            // Express errors on missing req.auth BEFORE calling
            // calculateRequestPrice — the panicking closure pins the order.
            for ctx in [
                AuthContext::unauthenticated(),
                AuthContext {
                    identity_key: "unknown".to_string(),
                    is_authenticated: true,
                },
            ] {
                let decision = decide_payment(
                    &ctx,
                    || -> u64 { panic!("price must not be calculated without auth") },
                    None,
                    TEST_KEY_HEX,
                    &TestPrefixes::default(),
                    wallet_unreachable,
                )
                .await
                .unwrap();
                assert_eq!(decision, PaymentDecision::Misconfigured);
            }
        }

        #[tokio::test]
        async fn price_zero_is_free_before_header_inspection() {
            // Express short-circuits on requestPrice === 0 before ever
            // reading x-bsv-payment — even a garbage header passes.
            let store = TestPrefixes::default();
            let decision = decide_payment(
                &auth(),
                || 0,
                Some("garbage, never parsed".to_string()),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(decision, PaymentDecision::Free);
            assert_eq!(store.consumed_count(), 0);
        }

        #[tokio::test]
        async fn missing_header_yields_verifiable_challenge() {
            let store = TestPrefixes::default();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                None,
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            match decision {
                PaymentDecision::Challenge {
                    price,
                    derivation_prefix,
                } => {
                    assert_eq!(price, PRICE);
                    let valid =
                        verify_nonce(&derivation_prefix, &server_wallet(), None, Some(ORIGINATOR))
                            .await
                            .unwrap();
                    assert!(valid, "issued challenge prefix must verify");
                }
                other => panic!("expected Challenge, got {other:?}"),
            }
            // Challenges are consumed at redemption, not issuance.
            assert_eq!(store.consumed_count(), 0);
        }

        #[tokio::test]
        async fn malformed_header_rejected_without_store_writes() {
            let store = TestPrefixes::default();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                Some("not json".to_string()),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(decision, PaymentDecision::MalformedHeader);
            assert_eq!(store.consumed_count(), 0);
        }

        #[tokio::test]
        async fn foreign_prefix_fails_hmac_before_store_and_wallet() {
            let store = TestPrefixes::default();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for("bm90LWEtcmVhbC1ub25jZQ=="),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(decision, PaymentDecision::InvalidPrefix);
            assert_eq!(store.consumed_count(), 0);
        }

        #[tokio::test]
        async fn bad_base64_tx_is_malformed_without_burning_the_prefix() {
            // Decode happens BEFORE consumption: a malformed payload must
            // not burn the client's one-shot derivation prefix.
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let header = serde_json::json!({
                "derivationPrefix": prefix,
                "derivationSuffix": "c3VmZml4",
                "transaction": "!!!not-base64!!!",
            })
            .to_string();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                Some(header),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(decision, PaymentDecision::MalformedHeader);
            assert!(
                !store.is_consumed(&prefix),
                "prefix must survive a malformed transaction payload"
            );
        }

        /// A header payment one byte over the limit is not judged (413),
        /// counted from the base64's length before it is decoded: nothing
        /// claimed, the wallet not called. At the limit the bytes are read
        /// (these are no BEEF: the payer's 400).
        #[tokio::test]
        async fn a_payment_over_the_limit_is_413_before_the_prefix_and_the_wallet() {
            use base64::Engine;
            let limit = crate::DEFAULT_PAYMENT_BYTES_LIMIT;
            for (len, over) in [(limit + 1, true), (limit + 2, true), (limit, false)] {
                let store = TestPrefixes::default();
                let prefix = issued_prefix().await;
                let header = serde_json::json!({
                    "derivationPrefix": prefix,
                    "derivationSuffix": "c3VmZml4",
                    "transaction": base64::engine::general_purpose::STANDARD.encode(vec![0xff; len]),
                })
                .to_string();
                let decision = decide_payment(
                    &auth(),
                    || PRICE,
                    Some(header),
                    TEST_KEY_HEX,
                    &store,
                    wallet_unreachable,
                )
                .await
                .unwrap();
                if over {
                    assert_eq!(
                        decision,
                        PaymentDecision::SizeNotJudged {
                            size: Some(len as u64),
                            budget: limit as u64,
                        }
                    );
                } else {
                    assert!(
                        matches!(decision, PaymentDecision::InvalidPayment { .. }),
                        "{decision:?}"
                    );
                }
                assert_eq!(store.consumed_count(), 0, "{len}");
            }
        }

        /// The header door counts the payment from the base64's length before
        /// it decodes any of it: a payment over the limit whose base64 is
        /// malformed is not judged (413 `ERR_PAYMENT_SIZE`), not the payer's
        /// malformed payment (400). Within the limit, malformed base64 is
        /// still the payer's 400.
        #[tokio::test]
        async fn an_over_size_header_payment_with_malformed_base64_is_413_not_400() {
            use base64::Engine;
            let limit = crate::DEFAULT_PAYMENT_BYTES_LIMIT;
            let mut text = base64::engine::general_purpose::STANDARD.encode(vec![0xff; limit + 1]);
            text.replace_range(8..9, "!");
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let header = serde_json::json!({
                "derivationPrefix": prefix,
                "derivationSuffix": "c3VmZml4",
                "transaction": text,
            })
            .to_string();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                Some(header),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(
                decision,
                PaymentDecision::SizeNotJudged {
                    size: Some(limit as u64 + 1),
                    budget: limit as u64,
                }
            );
            assert_eq!(store.consumed_count(), 0);

            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let header = serde_json::json!({
                "derivationPrefix": prefix,
                "derivationSuffix": "c3VmZml4",
                "transaction": "AA!A",
            })
            .to_string();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                Some(header),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(decision, PaymentDecision::MalformedHeader);
            assert_eq!(wire_class(&decision), Some((400, "ERR_MALFORMED_PAYMENT")));
            assert_eq!(store.consumed_count(), 0);
        }

        #[test]
        fn the_size_is_read_from_the_base64_length() {
            use base64::Engine;
            for len in [0, 1, 2, 3, 4, 5, 1000, 614_400, 614_401] {
                let text = base64::engine::general_purpose::STANDARD.encode(vec![7u8; len]);
                assert_eq!(base64_decoded_len(&text), len, "{len}");
            }
        }

        #[test]
        fn the_413_body_names_the_code_the_budget_and_the_size() {
            let body = size_decline_body(Some(614_401), 614_400);
            assert_eq!(body["code"], "ERR_PAYMENT_SIZE");
            assert_eq!(body["budget"], 614_400);
            assert_eq!(body["size"], 614_401);
            assert_eq!(
                body["description"],
                "Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."
            );
            assert_eq!(body.as_object().unwrap().len(), 4, "{body}");
            let body = size_decline_body(None, 614_400);
            assert!(body.get("size").is_none(), "{body}");
            assert_eq!(body.as_object().unwrap().len(), 3, "{body}");
        }

        #[tokio::test]
        async fn prefix_is_consumed_before_the_wallet_is_called() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let wallet_called = std::cell::Cell::new(false);
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                |seen_prefix: String, seen_suffix: String, tx: Vec<u8>| {
                    wallet_called.set(true);
                    assert_eq!(seen_prefix, prefix);
                    assert_eq!(seen_suffix, "c3VmZml4");
                    assert_eq!(
                        tx,
                        from_base64(&exact_payment_b64(&prefix)).unwrap(),
                        "decoded base64 of the payment"
                    );
                    assert!(
                        store.is_consumed(&prefix),
                        "prefix must already be consumed when internalize runs \
                         (concurrent duplicates must not both reach the wallet)"
                    );
                    async { Ok(serde_json::json!({ "accepted": true })) }
                },
            )
            .await
            .unwrap();
            assert!(wallet_called.get(), "accepting path must reach the wallet");
            assert_eq!(
                decision,
                PaymentDecision::Verified {
                    satoshis_paid: PRICE,
                    tx: exact_payment_b64(&prefix)
                }
            );
        }

        #[tokio::test]
        async fn redeemed_header_replay_is_rejected_before_the_wallet() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let first = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_accepts,
            )
            .await
            .unwrap();
            assert!(matches!(first, PaymentDecision::Verified { .. }));

            // Byte-identical replay of the captured X-BSV-Payment header:
            // rejected pre-wallet (the shim's stateless path deferred this
            // to the upstream wallet's duplicate handling — issue #44).
            let replay = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(replay, PaymentDecision::ReplayedPrefix);
        }

        #[tokio::test]
        async fn wallet_rejection_keeps_prefix_consumed_and_asks_no_new_payment() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_rejects,
            )
            .await
            .unwrap();
            match decision {
                PaymentDecision::WalletRejected {
                    derivation_prefix, ..
                } => assert_eq!(derivation_prefix, prefix),
                other => panic!("expected WalletRejected, got {other:?}"),
            }
            assert!(
                store.is_consumed(&prefix),
                "a wallet-REJECTED payment's prefix stays consumed"
            );

            // Retrying the rejected payment replays a consumed prefix.
            let retry = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(retry, PaymentDecision::ReplayedPrefix);
            let other = decide_payment(
                &auth(),
                || PRICE,
                other_transaction(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(other, PaymentDecision::PrefixUsedByAnotherTransaction);
        }

        #[tokio::test]
        async fn missing_accepted_field_fails_closed_end_to_end() {
            // internalize_accepted's fail-closed contract, executed through
            // the full decision path: no `accepted: true`, no Verified.
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                |_p: String, _s: String, _t: Vec<u8>| async {
                    Ok(serde_json::json!({ "satoshisPaid": PRICE }))
                },
            )
            .await
            .unwrap();
            assert!(matches!(decision, PaymentDecision::WalletRejected { .. }));
        }

        #[tokio::test]
        async fn an_internalize_error_releases_the_prefix_to_its_own_transaction_only() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let calls = std::cell::Cell::new(0);
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                |p, s, t| {
                    calls.set(calls.get() + 1);
                    wallet_errors(p, s, t)
                },
            )
            .await
            .unwrap();
            assert_eq!(decision, PaymentDecision::InternalizeError);
            // The wallet's text goes to the log line alone, never the body.
            let line = wallet_error_line(
                "t",
                &prefix,
                &AuthCloudflareError::TransportError("wallet down".into()),
            );
            assert!(line.contains("wallet down"), "{line}");
            assert!(line.starts_with("payment.wallet_error txid=t "), "{line}");
            assert!(!reply_body(decision).to_string().contains("wallet down"));
            assert!(
                !store.is_consumed(&prefix),
                "prefix released after a wallet ERROR (payment not processed)"
            );

            let other = decide_payment(
                &auth(),
                || PRICE,
                other_transaction(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(other, PaymentDecision::PrefixUsedByAnotherTransaction);
            assert_eq!(
                calls.get(),
                1,
                "refused transaction never reaches the wallet"
            );

            // The honest client retries the SAME real payment and succeeds.
            let retry = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                |p, s, t| {
                    calls.set(calls.get() + 1);
                    wallet_accepts(p, s, t)
                },
            )
            .await
            .unwrap();
            assert!(matches!(retry, PaymentDecision::Verified { .. }));
            assert_eq!(calls.get(), 2);
        }

        #[tokio::test]
        async fn release_failure_is_best_effort_error_still_reported() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            store.fail_release(true);
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_errors,
            )
            .await
            .unwrap();
            assert_eq!(decision, PaymentDecision::InternalizeError);
            assert!(
                store.is_consumed(&prefix),
                "when release fails the prefix stays consumed (client must re-challenge)"
            );
        }

        #[tokio::test]
        async fn store_fault_during_consume_fails_closed() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let header = header_for(&prefix);
            let calls = std::cell::Cell::new(0);
            store.fail_consume(true);
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &store,
                |_, _, _| {
                    calls.set(calls.get() + 1);
                    async { Ok(serde_json::json!({"accepted": true})) }
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                decision,
                PaymentDecision::PrefixStoreUnavailable { .. }
            ));
            let (status, body, headers) = payment_unavailable_response();
            assert_eq!(status, 503);
            assert_eq!(
                body,
                serde_json::json!({
                    "status": "error", "code": "ERR_PAYMENT_UNAVAILABLE",
                    "description": "Payment processing is temporarily unavailable. Retry the same payment.",
                    "retryable": true
                })
            );
            assert_eq!(headers, vec![("Retry-After".into(), "5".into())]);
            assert_eq!(calls.get(), 0);
            assert!(!store.is_consumed(&prefix));
            store.fail_consume(false);
            let retry = decide_payment(
                &auth(),
                || PRICE,
                header,
                TEST_KEY_HEX,
                &store,
                |_, _, _| {
                    calls.set(calls.get() + 1);
                    async { Ok(serde_json::json!({"accepted": true})) }
                },
            )
            .await
            .unwrap();
            assert!(matches!(retry, PaymentDecision::Verified { .. }));
            assert_eq!(calls.get(), 1);
            assert!(store.is_consumed(&prefix));
        }

        // ---- The reference's statuses and codes ----

        /// Each answer of this door has the reference's status and code
        /// (bsv-blockchain/ts-stack `57c5f130`,
        /// `payment-express-middleware/src/index.ts`) where the reference
        /// answers the same situation; the door's own classes are the rows of
        /// `docs/REFERENCE-DIFFERENCES.md`.
        #[test]
        fn every_answer_has_the_references_status_and_code() {
            let d = || "d".to_string();
            for (decision, class) in [
                (
                    PaymentDecision::Misconfigured,
                    (500, "ERR_SERVER_MISCONFIGURED"),
                ), // :398-405
                (
                    PaymentDecision::Challenge {
                        price: 1,
                        derivation_prefix: d(),
                    },
                    (402, "ERR_PAYMENT_REQUIRED"), // :196-209
                ),
                (
                    PaymentDecision::ChallengeUnavailable,
                    (503, "ERR_PAYMENT_UNAVAILABLE"),
                ), // :210-213
                (
                    PaymentDecision::MalformedHeader,
                    (400, "ERR_MALFORMED_PAYMENT"),
                ), // :447-456
                (
                    PaymentDecision::MalformedMultipart(
                        crate::middleware::multipart::MultipartFault::TwoPayments,
                    ),
                    (400, "ERR_MALFORMED_PAYMENT"),
                ), // :245-275
                (
                    PaymentDecision::InvalidPrefix,
                    (400, "ERR_INVALID_DERIVATION_PREFIX"),
                ), // :469-476
                (
                    PaymentDecision::ReplayedPrefix,
                    (409, "ERR_PAYMENT_REPLAYED"),
                ), // :333-335
                (
                    PaymentDecision::PrefixUsedByAnotherTransaction,
                    (400, "ERR_INVALID_DERIVATION_PREFIX"), // the door's own row
                ),
                (
                    PaymentDecision::PrefixStoreUnavailable { detail: d() },
                    (503, "ERR_PAYMENT_UNAVAILABLE"), // :323-331
                ),
                (
                    PaymentDecision::WalletRejected {
                        txid: d(),
                        derivation_prefix: d(),
                        derivation_suffix: d(),
                        sender_identity_key: d(),
                    },
                    (409, "ERR_PAYMENT_REPLAYED"), // :306-308
                ),
                (
                    PaymentDecision::InternalizeError,
                    (400, "ERR_PAYMENT_FAILED"), // :348-350
                ),
                (
                    PaymentDecision::NotCovered { description: d() },
                    (400, "ERR_INVALID_PAYMENT"), // :479-487
                ),
                (
                    PaymentDecision::InvalidPayment { description: d() },
                    (400, "ERR_INVALID_PAYMENT"), // :479-487
                ),
                (
                    PaymentDecision::ServerFault { description: d() },
                    (500, "ERR_PAYMENT_INTERNAL"), // :420-440
                ),
                (
                    PaymentDecision::HeaderServiceUnavailable { description: d() },
                    (503, "ERR_HEADER_SERVICE_UNAVAILABLE"), // the door's own row
                ),
                (
                    PaymentDecision::SizeNotJudged {
                        size: None,
                        budget: 1,
                    },
                    (413, "ERR_PAYMENT_SIZE"), // the door's own row
                ),
            ] {
                assert_eq!(wire_class(&decision), Some(class), "{decision:?}");
            }
            assert_eq!(wire_class(&PaymentDecision::Free), None);
            let verified = PaymentDecision::Verified {
                satoshis_paid: 1,
                tx: d(),
            };
            assert_eq!(wire_class(&verified), None);
        }

        /// No presented payment is answered with a fresh 402: the one 402 of
        /// this door is the challenge to a request that carried no payment,
        /// at both renderers.
        #[test]
        fn no_presented_payment_is_answered_a_fresh_402() {
            let src = include_str!("payment.rs");
            let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
            assert_eq!(code.matches("challenge_header_pairs(price,").count(), 1);
            assert_eq!(code.matches("(402, ").count(), 1);
            assert!(code
                .contains("PaymentDecision::Challenge { .. } => (402, \"ERR_PAYMENT_REQUIRED\")"));
            assert!(!code.contains("fresh_prefix"));
        }

        /// A payment the wallet did not take as new is the reference's 409
        /// `ERR_PAYMENT_REPLAYED`, never a fresh challenge; its body carries
        /// what a payer or a host needs to settle it by hand: its txid and
        /// its derivation prefix.
        #[tokio::test]
        async fn a_payment_the_wallet_did_not_accept_is_409_with_its_txid_and_prefix() {
            for result in [
                serde_json::json!({ "accepted": false }),
                serde_json::json!({ "satoshisPaid": PRICE }),
                serde_json::json!({ "accepted": true, "isMerge": true }),
                serde_json::json!({ "accepted": "true" }),
            ] {
                let store = TestPrefixes::default();
                let prefix = issued_prefix().await;
                let header = header_for(&prefix);
                let payment: BsvPayment = serde_json::from_str(header.as_ref().unwrap()).unwrap();
                let txid =
                    payment_subject_txid(&from_base64(&payment.transaction).unwrap()).unwrap();
                let answer = result.clone();
                let decision = decide_payment(
                    &auth(),
                    || PRICE,
                    header,
                    TEST_KEY_HEX,
                    &store,
                    |_p: String, _s: String, _t: Vec<u8>| async move { Ok(answer) },
                )
                .await
                .unwrap();
                assert_eq!(
                    decision,
                    PaymentDecision::WalletRejected {
                        txid: txid.clone(),
                        derivation_prefix: prefix.clone(),
                        derivation_suffix: SUFFIX.to_string(),
                        sender_identity_key: CLIENT_IDENTITY.to_string(),
                    },
                    "{result}"
                );
                assert!(store.is_consumed(&prefix), "{result}");
                assert_eq!(
                    wallet_rejected_body(&txid, &prefix, SUFFIX, CLIENT_IDENTITY),
                    serde_json::json!({
                        "status": "error",
                        "code": "ERR_PAYMENT_REPLAYED",
                        "txid": txid,
                        "derivationPrefix": prefix,
                        "derivationSuffix": SUFFIX,
                        "senderIdentityKey": CLIENT_IDENTITY,
                        "description": "This payment was not newly accepted. Nothing was served for it and no new payment is asked for: the payment named here is the host's to settle or return by hand.",
                    })
                );
                assert_eq!(
                    wallet_rejected_line(&txid, &prefix, SUFFIX, CLIENT_IDENTITY),
                    format!("payment.wallet_rejected txid={txid} derivationPrefix={prefix} derivationSuffix={SUFFIX} senderIdentityKey={CLIENT_IDENTITY}")
                );
            }
            // `isMerge` false is newly accepted, as the reference reads it.
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                |_p: String, _s: String, _t: Vec<u8>| async {
                    Ok(serde_json::json!({ "accepted": true, "isMerge": false }))
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(decision, PaymentDecision::Verified { .. }),
                "{decision:?}"
            );
        }

        /// The body the door answers for `decision`.
        fn reply_body(decision: PaymentDecision) -> serde_json::Value {
            match door_reply(decision, Transports::Header) {
                DoorReply::Reply { body, .. } => body,
                _ => panic!("the decision has no reply"),
            }
        }

        /// The members of `header`'s payment: its prefix, its suffix and the
        /// txid of the transaction it declares.
        fn payment_members(header: &Option<String>) -> (String, String, String) {
            let payment: BsvPayment = serde_json::from_str(header.as_ref().unwrap()).unwrap();
            let txid = payment_subject_txid(&from_base64(&payment.transaction).unwrap()).unwrap();
            (payment.derivation_prefix, payment.derivation_suffix, txid)
        }

        /// The 409 of a payment the wallet did not take as new names the
        /// payment whole: its txid, its derivation prefix and suffix, and
        /// the payer's identity key.
        fn assert_wallet_rejected_body(body: &serde_json::Value, header: &Option<String>) {
            let (prefix, suffix, txid) = payment_members(header);
            assert_eq!(body["code"], "ERR_PAYMENT_REPLAYED", "{body}");
            assert_eq!(body["txid"], txid.as_str(), "{body}");
            assert_eq!(body["derivationPrefix"], prefix.as_str(), "{body}");
            assert_eq!(body["derivationSuffix"], suffix.as_str(), "{body}");
            assert_eq!(body["senderIdentityKey"], CLIENT_IDENTITY, "{body}");
        }

        async fn wallet_merges(
            _prefix: String,
            _suffix: String,
            _tx: Vec<u8>,
        ) -> Result<serde_json::Value> {
            Ok(serde_json::json!({ "accepted": true, "isMerge": true }))
        }

        /// A store with no compare-and-set, as a KV store: a claim is a read,
        /// then a write when the read found the prefix free or released to
        /// this transaction, with an await between the two.
        #[derive(Default)]
        struct NoCompareAndSet(std::cell::RefCell<std::collections::HashMap<String, String>>);

        impl PaymentPrefixStore for NoCompareAndSet {
            async fn claim_prefix(
                &self,
                prefix: &str,
                txid: &str,
                _agent: &str,
            ) -> std::result::Result<PrefixClaim, StoreError> {
                let read = self.0.borrow().get(prefix).cloned();
                tokio::task::yield_now().await;
                let claim = match read.as_deref() {
                    None => PrefixClaim::Won,
                    Some(value) => match value.strip_prefix("released:") {
                        Some(bound) if bound == txid => PrefixClaim::Won,
                        Some(_) => PrefixClaim::OtherTransaction,
                        None if value == txid => PrefixClaim::SameTransaction,
                        None => PrefixClaim::OtherTransaction,
                    },
                };
                if claim == PrefixClaim::Won {
                    self.0
                        .borrow_mut()
                        .insert(prefix.to_string(), txid.to_string());
                }
                Ok(claim)
            }
            async fn release_prefix(
                &self,
                prefix: &str,
                txid: &str,
            ) -> std::result::Result<(), StoreError> {
                let mut records = self.0.borrow_mut();
                if records.get(prefix).map(String::as_str) == Some(txid) {
                    records.insert(prefix.to_string(), format!("released:{txid}"));
                }
                Ok(())
            }
        }

        /// A payment whose first attempt at this door ended in a wallet
        /// error is presented again; the wallet had recorded it and answers
        /// `accepted: true, isMerge: true`. The claim is re-taken from this
        /// door's released attempt on an exact store, so the payment is
        /// served, once: a later presentation is 409 before the wallet.
        #[tokio::test]
        async fn a_retry_after_a_wallet_error_that_the_wallet_recorded_is_served_once() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let header = header_for(&prefix);
            let calls = std::cell::Cell::new(0);
            let first = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &store,
                |p, s, t| {
                    calls.set(calls.get() + 1);
                    wallet_errors(p, s, t)
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(first, PaymentDecision::InternalizeError),
                "{first:?}"
            );
            let retry = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &store,
                |p, s, t| {
                    calls.set(calls.get() + 1);
                    wallet_merges(p, s, t)
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(retry, PaymentDecision::Verified { satoshis_paid, .. } if satoshis_paid == PRICE),
                "{retry:?}"
            );
            assert!(store.is_consumed(&prefix));
            let again = decide_payment(
                &auth(),
                || PRICE,
                header,
                TEST_KEY_HEX,
                &store,
                wallet_merges,
            )
            .await
            .unwrap();
            assert_eq!(again, PaymentDecision::ReplayedPrefix);
            assert_eq!(calls.get(), 2);
        }

        /// The prefix is released after every wallet error, a re-take's
        /// among them: a payment whose wallet call fails, and fails again on
        /// its re-take, reaches the wallet on its third presentation and is
        /// served; once served, the prefix is spent for good and a fourth
        /// presentation is 409 before the wallet.
        #[tokio::test]
        async fn a_retake_whose_wallet_call_fails_again_is_released_again() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let header = header_for(&prefix);
            let calls = std::cell::Cell::new(0);
            for attempt in 1..=2 {
                let failed = decide_payment(
                    &auth(),
                    || PRICE,
                    header.clone(),
                    TEST_KEY_HEX,
                    &store,
                    |p, s, t| {
                        calls.set(calls.get() + 1);
                        wallet_errors(p, s, t)
                    },
                )
                .await
                .unwrap();
                assert!(
                    matches!(failed, PaymentDecision::InternalizeError),
                    "attempt {attempt}: {failed:?}"
                );
                assert_eq!(calls.get(), attempt, "attempt {attempt} reached the wallet");
            }
            let served = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &store,
                |p, s, t| {
                    calls.set(calls.get() + 1);
                    wallet_merges(p, s, t)
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(served, PaymentDecision::Verified { satoshis_paid, .. } if satoshis_paid == PRICE),
                "{served:?}"
            );
            assert_eq!(calls.get(), 3);
            assert!(store.is_consumed(&prefix));
            let again = decide_payment(
                &auth(),
                || PRICE,
                header,
                TEST_KEY_HEX,
                &store,
                |p, s, t| {
                    calls.set(calls.get() + 1);
                    wallet_merges(p, s, t)
                },
            )
            .await
            .unwrap();
            assert_eq!(again, PaymentDecision::ReplayedPrefix);
            assert_eq!(
                calls.get(),
                3,
                "a served re-take never reaches the wallet again"
            );
        }

        /// On a store with no compare-and-set two presentations of one
        /// payment at once can both claim it; the wallet takes one as new
        /// and answers the other `isMerge: true`: one is served, the other
        /// is 409 and names the payment whole. A retry after a wallet error
        /// on that store is 409 too when the wallet answers a merge: its
        /// re-take is not exclusive.
        #[tokio::test]
        async fn on_a_store_with_no_compare_and_set_a_merge_is_409() {
            let store = NoCompareAndSet::default();
            let prefix = issued_prefix().await;
            let header = header_for(&prefix);
            let calls = std::cell::Cell::new(0);
            let wallet = |p, s, t| {
                calls.set(calls.get() + 1);
                let first = calls.get() == 1;
                async move {
                    if first {
                        wallet_accepts(p, s, t).await
                    } else {
                        wallet_merges(p, s, t).await
                    }
                }
            };
            let payer = auth();
            let (one, two) = futures::join!(
                decide_payment(
                    &payer,
                    || PRICE,
                    header.clone(),
                    TEST_KEY_HEX,
                    &store,
                    wallet
                ),
                decide_payment(
                    &payer,
                    || PRICE,
                    header.clone(),
                    TEST_KEY_HEX,
                    &store,
                    wallet
                ),
            );
            let (one, two) = (one.unwrap(), two.unwrap());
            assert_eq!(
                calls.get(),
                2,
                "both claims won on a store with no compare-and-set"
            );
            let answers = [one, two];
            let served = answers
                .iter()
                .filter(|d| matches!(d, PaymentDecision::Verified { .. }))
                .count();
            assert_eq!(served, 1, "{answers:?}");
            let refused = answers
                .into_iter()
                .find(|d| !matches!(d, PaymentDecision::Verified { .. }))
                .unwrap();
            assert!(
                matches!(refused, PaymentDecision::WalletRejected { .. }),
                "{refused:?}"
            );
            assert_wallet_rejected_body(&reply_body(refused), &header);

            let store = NoCompareAndSet::default();
            let prefix = issued_prefix().await;
            let header = header_for(&prefix);
            let first = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &store,
                wallet_errors,
            )
            .await
            .unwrap();
            assert!(
                matches!(first, PaymentDecision::InternalizeError),
                "{first:?}"
            );
            let retry = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &store,
                wallet_merges,
            )
            .await
            .unwrap();
            assert!(
                matches!(retry, PaymentDecision::WalletRejected { .. }),
                "{retry:?}"
            );
            assert_wallet_rejected_body(&reply_body(retry), &header);
        }

        /// Two doors that share one wallet identity (one server key), each
        /// with its own claim store: a payment served at the first and
        /// presented at the second meets the wallet's merge on a fresh
        /// claim, and is 409, its body naming the payment whole.
        #[tokio::test]
        async fn a_payment_served_at_one_door_and_presented_at_another_is_409() {
            let (door_a, door_b) = (TestPrefixes::default(), TestPrefixes::default());
            let prefix = issued_prefix().await;
            let header = header_for(&prefix);
            let served = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &door_a,
                wallet_accepts,
            )
            .await
            .unwrap();
            assert!(
                matches!(served, PaymentDecision::Verified { .. }),
                "{served:?}"
            );
            let at_b = decide_payment(
                &auth(),
                || PRICE,
                header.clone(),
                TEST_KEY_HEX,
                &door_b,
                wallet_merges,
            )
            .await
            .unwrap();
            assert!(
                matches!(at_b, PaymentDecision::WalletRejected { .. }),
                "{at_b:?}"
            );
            assert!(door_b.is_consumed(&prefix));
            assert_wallet_rejected_body(&reply_body(at_b), &header);
        }

        /// A wallet that throws is the reference's 400 `ERR_PAYMENT_FAILED`
        /// with the door's own sentence: what was served, what to present
        /// next, whose the payment is. The wallet's text is not in the body.
        #[tokio::test]
        async fn a_wallet_that_throws_is_answered_the_doors_sentence_not_the_wallets_text() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_errors,
            )
            .await
            .unwrap();
            let body = reply_body(decision);
            assert_eq!(body["code"], "ERR_PAYMENT_FAILED");
            assert_eq!(
                body["description"],
                "The payment could not be accepted. Nothing was served. Present this same payment again; if it is refused again, ask for a new challenge and pay with a new transaction. The payment already sent is the host's to settle or return."
            );
            assert!(!body.to_string().contains("wallet down"), "{body}");
        }

        /// A payment that carries the Atomic prefix and cannot be read is
        /// told so, not that it lacks the prefix.
        #[tokio::test]
        async fn an_atomic_payment_that_cannot_be_read_is_told_so() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let mut bytes = 0x0101_0101u32.to_le_bytes().to_vec();
            bytes.extend_from_slice(&[7; 32]);
            bytes.extend_from_slice(&[0xff; 12]);
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_with_transaction(&prefix, &bytes),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            let PaymentDecision::InvalidPayment { description } = decision else {
                panic!("expected InvalidPayment, got {decision:?}");
            };
            assert_ne!(description, NOT_ATOMIC);
            assert_eq!(
                description,
                "The payment transaction carries the Atomic BEEF prefix and could not be read: its bytes are not a BEEF this door reads, or they pass the door's parse budget. Send the payment as the wallet's createAction returned it."
            );
            assert!(!store.is_consumed(&prefix));
        }

        /// The same payment presented again is the reference's 409
        /// `ERR_PAYMENT_REPLAYED` ("This payment was already used.",
        /// `index.ts:333-335`), before the wallet.
        #[test]
        fn a_payment_presented_again_is_409_already_used() {
            assert_eq!(REPLAYED, "This payment was already used.");
            assert_eq!(
                wire_class(&PaymentDecision::ReplayedPrefix),
                Some((409, "ERR_PAYMENT_REPLAYED"))
            );
        }

        /// Every 503 this door gives is meant to be retried with the same
        /// payment (or, for a challenge, the same request): its body carries
        /// `retryable: true` and its headers `Retry-After`.
        #[test]
        fn every_503_carries_retryable_and_retry_after() {
            let retry_after = vec![("Retry-After".to_string(), "5".to_string())];
            let (status, body, headers) = payment_unavailable_response();
            assert_eq!(
                (status, body["retryable"].clone(), headers.clone()),
                (503, serde_json::json!(true), retry_after.clone())
            );
            let (status, body, headers) = challenge_unavailable_response();
            assert_eq!(status, 503);
            assert_eq!(
                body,
                serde_json::json!({
                    "status": "error",
                    "code": "ERR_PAYMENT_UNAVAILABLE",
                    "description": "Payment processing is temporarily unavailable. Send the request again.",
                    "retryable": true
                })
            );
            assert_eq!(headers, retry_after);
            let (status, body, headers) = header_service_unavailable_response("HTTP 503");
            assert_eq!(status, 503);
            assert_eq!(body["code"], "ERR_HEADER_SERVICE_UNAVAILABLE");
            assert_eq!(body["retryable"], true);
            assert_eq!(headers, retry_after);
        }

        /// A transaction or a derivation member that is not canonical base64
        /// is the reference's 400 `ERR_MALFORMED_PAYMENT`
        /// (`index.ts:88-96`), answered by the door, before the prefix and
        /// the wallet.
        #[tokio::test]
        async fn a_payment_member_that_is_not_canonical_base64_is_400_malformed() {
            let prefix = issued_prefix().await;
            let tx = exact_payment_b64(&prefix);
            for (p, s, t) in [
                (
                    prefix.clone(),
                    SUFFIX.to_string(),
                    "!!!not-base64!!!".to_string(),
                ),
                (prefix.clone(), SUFFIX.to_string(), "AQI".to_string()),
                (prefix.clone(), "c3VmZml5".replace('5', "!"), tx.clone()),
                (format!("{prefix}=="), SUFFIX.to_string(), tx.clone()),
            ] {
                let store = TestPrefixes::default();
                let header = serde_json::json!({
                    "derivationPrefix": p, "derivationSuffix": s, "transaction": t,
                })
                .to_string();
                let decision = decide_payment(
                    &auth(),
                    || PRICE,
                    Some(header),
                    TEST_KEY_HEX,
                    &store,
                    wallet_unreachable,
                )
                .await
                .unwrap();
                assert_eq!(decision, PaymentDecision::MalformedHeader, "{p} {s} {t}");
                assert_eq!(store.consumed_count(), 0);
            }
            assert_eq!(MALFORMED_HEADER, "The X-BSV-Payment header is malformed.");
        }

        // ---- P0-3b: the paying output is compared with the price ----
        //
        // Ported from the P0-3 finding onto the
        // session-lane line, where the check is the crate's own
        // `verify_brc29_payment_output`. Crafted payments only: one input
        // from a crafted parent, never signed, never broadcast; the wallet
        // is a stub that accepts anything well-formed (what the storage
        // servers do, per that report).

        use bsv_sdk::primitives::{to_base64, PublicKey};
        use bsv_sdk::script::LockingScript;
        use bsv_sdk::transaction::{Transaction, TransactionInput, TransactionOutput};
        use bsv_sdk::wallet::{Counterparty, GetPublicKeyArgs, Protocol, SecurityLevel};
        use std::sync::atomic::{AtomicUsize, Ordering};

        const SUFFIX: &str = "c3VmZml4";

        fn p2pkh(hash: &[u8; 20]) -> Vec<u8> {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(hash);
            s.extend_from_slice(&[0x88, 0xac]);
            s
        }

        /// The server's BRC-29 key for (prefix, SUFFIX, the client),
        /// derived here with the SDK, independent of the code under test.
        fn derived_script(prefix: &str) -> Vec<u8> {
            let derived = server_wallet()
                .get_public_key(GetPublicKeyArgs {
                    identity_key: false,
                    protocol_id: Some(Protocol::new(SecurityLevel::Counterparty, "3241645161d8")),
                    key_id: Some(format!("{prefix} {SUFFIX}")),
                    counterparty: Some(Counterparty::Other(
                        PublicKey::from_hex(CLIENT_IDENTITY).unwrap(),
                    )),
                    for_self: Some(true),
                    privileged: None,
                    privileged_reason: None,
                    seek_permission: None,
                })
                .unwrap();
            p2pkh(&PublicKey::from_hex(&derived.public_key).unwrap().hash160())
        }

        /// An Atomic BEEF (the shape a BRC-100 wallet's `createAction`
        /// hands the client) whose subject spends a crafted parent.
        fn crafted_payment_b64(outputs: &[(u64, Vec<u8>)]) -> String {
            let mut parent = Transaction::new();
            parent
                .add_output(TransactionOutput::new(
                    10_000,
                    LockingScript::from_binary(&p2pkh(&[7u8; 20])).unwrap(),
                ))
                .unwrap();
            let mut tx = Transaction::new();
            tx.add_input(TransactionInput::with_source_transaction(parent, 0))
                .unwrap();
            for (satoshis, script) in outputs {
                tx.add_output(TransactionOutput::new(
                    *satoshis,
                    LockingScript::from_binary(script).unwrap(),
                ))
                .unwrap();
            }
            to_base64(&tx.to_atomic_beef(true).unwrap())
        }

        fn header_paying(prefix: &str, outputs: &[(u64, Vec<u8>)]) -> Option<String> {
            Some(
                serde_json::json!({
                    "derivationPrefix": prefix,
                    "derivationSuffix": SUFFIX,
                    "transaction": crafted_payment_b64(outputs),
                })
                .to_string(),
            )
        }

        /// Runs the decision core for one crafted payment against a stub
        /// wallet that accepts; returns the decision and the wallet calls.
        async fn decide_crafted(
            outputs: impl FnOnce(&str) -> Vec<(u64, Vec<u8>)>,
        ) -> (PaymentDecision, usize) {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let calls = AtomicUsize::new(0);
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_paying(&prefix, &outputs(&prefix)),
                TEST_KEY_HEX,
                &store,
                |_prefix: String, _suffix: String, _tx: Vec<u8>| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async { Ok(serde_json::json!({ "accepted": true })) }
                },
            )
            .await
            .unwrap();
            (decision, calls.load(Ordering::SeqCst))
        }

        #[tokio::test]
        async fn with_no_prefix_a_last_transaction_another_entry_spends_is_not_atomic_400() {
            // The parent pays the price to the server's key at 0 and OP_TRUE
            // at 1, proven; the child, written first, spends output 1. With
            // no Atomic prefix the door refuses it before any claim or
            // wallet call, whatever the transaction written last answers.
            use bsv_sdk::primitives::{sha256d, to_var_int};
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let mut parent = Transaction::new();
            let mut funding =
                TransactionInput::new(bsv_sdk::Txid::from_hex(&"11".repeat(32)).unwrap(), 0);
            funding.unlocking_script = Some(bsv_sdk::script::UnlockingScript::new());
            parent.inputs_mut().push(funding);
            for script in [derived_script(&prefix), vec![0x51]] {
                parent
                    .add_output(TransactionOutput::new(
                        PRICE,
                        LockingScript::from_binary(&script).unwrap(),
                    ))
                    .unwrap();
            }
            let mut child = Transaction::new();
            let mut spend = TransactionInput::new(parent.txid(), 1);
            spend.unlocking_script = Some(bsv_sdk::script::UnlockingScript::new());
            child.inputs_mut().push(spend);
            child
                .add_output(TransactionOutput::new(
                    PRICE,
                    LockingScript::from_binary(&[0x52]).unwrap(),
                ))
                .unwrap();
            let mut beef = 0xEFBE_0002u32.to_le_bytes().to_vec();
            beef.push(1);
            beef.extend(to_var_int(850_000));
            beef.extend_from_slice(&[1, 1, 0, 2]);
            beef.extend_from_slice(&sha256d(&parent.to_binary()));
            beef.push(2);
            beef.push(0);
            beef.extend_from_slice(&child.to_binary());
            beef.extend_from_slice(&[1, 0]);
            beef.extend_from_slice(&parent.to_binary());
            let header = serde_json::json!({
                "derivationPrefix": prefix,
                "derivationSuffix": SUFFIX,
                "transaction": to_base64(&beef),
            })
            .to_string();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                Some(header),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(
                decision,
                PaymentDecision::InvalidPayment {
                    description: NOT_ATOMIC.to_string()
                }
            );
            assert!(!store.is_consumed(&prefix));
        }

        #[tokio::test]
        async fn with_no_prefix_a_last_transaction_also_written_before_it_is_not_atomic_400() {
            // P, proven, pays OP_TRUE; T spends it and pays the price to the
            // server's key at 0 and OP_TRUE at 1; E spends T:1; T is written
            // again last. With no Atomic prefix the door refuses it before
            // any claim or wallet call.
            use bsv_sdk::primitives::{sha256d, to_var_int};
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let spend = |parent: &Transaction, vout: u32, outputs: &[Vec<u8>]| {
                let mut tx = Transaction::new();
                let mut input = TransactionInput::new(parent.txid(), vout);
                input.unlocking_script = Some(bsv_sdk::script::UnlockingScript::new());
                tx.inputs_mut().push(input);
                for script in outputs {
                    tx.add_output(TransactionOutput::new(
                        PRICE,
                        LockingScript::from_binary(script).unwrap(),
                    ))
                    .unwrap();
                }
                tx
            };
            let mut funding = Transaction::new();
            funding
                .add_output(TransactionOutput::new(
                    PRICE,
                    LockingScript::from_binary(&[0x52]).unwrap(),
                ))
                .unwrap();
            let mut p = spend(&funding, 0, &[vec![0x51]]);
            p.outputs_mut()[0].satoshis = Some(3 * PRICE);
            let t = spend(&p, 0, &[derived_script(&prefix), vec![0x51]]);
            let e = spend(&t, 1, &[vec![0x52]]);
            let mut beef = 0xEFBE_0002u32.to_le_bytes().to_vec();
            beef.push(1);
            beef.extend(to_var_int(850_000));
            beef.extend_from_slice(&[1, 1, 0, 2]);
            beef.extend_from_slice(&sha256d(&p.to_binary()));
            beef.push(4);
            beef.extend_from_slice(&[1, 0]);
            beef.extend_from_slice(&p.to_binary());
            for tx in [&t, &e, &t] {
                beef.push(0);
                beef.extend_from_slice(&tx.to_binary());
            }
            let header = serde_json::json!({
                "derivationPrefix": prefix,
                "derivationSuffix": SUFFIX,
                "transaction": to_base64(&beef),
            })
            .to_string();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                Some(header),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(
                decision,
                PaymentDecision::InvalidPayment {
                    description: NOT_ATOMIC.to_string()
                }
            );
            assert!(!store.is_consumed(&prefix));
        }

        /// The paying transaction of [`crafted_payment_b64`] and its parent,
        /// as a plain BEEF (no Atomic prefix).
        fn plain_paying_beef(prefix: &str) -> Vec<u8> {
            let atomic = from_base64(&exact_payment_b64(prefix)).unwrap();
            let mut beef = bsv_sdk::transaction::Beef::from_binary(&atomic).unwrap();
            beef.atomic_txid = None;
            beef.to_binary().unwrap()
        }

        fn header_with_transaction(prefix: &str, transaction: &[u8]) -> Option<String> {
            Some(
                serde_json::json!({
                    "derivationPrefix": prefix,
                    "derivationSuffix": SUFFIX,
                    "transaction": to_base64(transaction),
                })
                .to_string(),
            )
        }

        /// The door takes a payment only as Atomic BEEF: a BEEF with no
        /// Atomic prefix is 400 `ERR_INVALID_PAYMENT`, its words saying what
        /// to send, before the prefix is claimed or the wallet called;
        /// whatever the transaction written last would answer.
        #[tokio::test]
        async fn a_payment_with_no_atomic_prefix_is_400_err_invalid_payment_before_the_prefix_and_the_wallet(
        ) {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_with_transaction(&prefix, &plain_paying_beef(&prefix)),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert_eq!(
                decision,
                PaymentDecision::InvalidPayment {
                    description: NOT_ATOMIC.to_string()
                }
            );
            assert!(!store.is_consumed(&prefix));
            assert_eq!(
                NOT_ATOMIC,
                "The payment transaction is not an Atomic BEEF: send the payment as Atomic BEEF (BRC-95), the form a BRC-100 wallet's createAction returns."
            );
        }

        /// As the reference does, the wallet is handed the declared payment
        /// and its own dependency closure alone, written by the key library
        /// (`Beef::to_binary_atomic`), not what else the bundle carried.
        #[tokio::test]
        async fn the_wallet_is_handed_the_declared_payment_and_its_closure_alone() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let atomic = from_base64(&exact_payment_b64(&prefix)).unwrap();
            let mut beef = bsv_sdk::transaction::Beef::from_binary(&atomic).unwrap();
            let subject = beef.atomic_txid.expect("an Atomic BEEF");
            let mut unrelated = Transaction::new();
            unrelated
                .add_output(TransactionOutput::new(
                    1,
                    LockingScript::from_binary(&[0x51]).unwrap(),
                ))
                .unwrap();
            beef.merge_transaction(unrelated);
            beef.atomic_txid = None;
            let mut sent = atomic[..36].to_vec();
            sent.extend(beef.to_binary().unwrap());
            let mut read = bsv_sdk::transaction::Beef::from_binary(&sent).unwrap();
            assert_eq!(read.atomic_txid, Some(subject));
            assert_eq!(read.txs().len(), 3, "the bundle carries an unrelated entry");
            let closure = read.to_binary_atomic(subject).unwrap();
            assert_ne!(closure, sent);
            let handed = std::cell::RefCell::new(Vec::new());
            let decision = decide_payment(
                &auth(),
                || PRICE,
                header_with_transaction(&prefix, &sent),
                TEST_KEY_HEX,
                &store,
                |_p: String, _s: String, tx: Vec<u8>| {
                    *handed.borrow_mut() = tx;
                    async { Ok(serde_json::json!({ "accepted": true })) }
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(decision, PaymentDecision::Verified { .. }),
                "{decision:?}"
            );
            assert_eq!(*handed.borrow(), closure);
        }

        fn satoshis_paid(decision: PaymentDecision) -> u64 {
            match decision_into_result(decision, Transports::Header) {
                Ok(PaymentResult::Verified(ctx)) => ctx.satoshis_paid,
                _ => panic!("expected a verified payment"),
            }
        }

        /// A refusal that keeps the quote: the decision carries the reason
        /// and no fresh prefix (none is minted), so the client retries under
        /// the prefix it already holds.
        fn assert_refused_quote_kept(decision: PaymentDecision, detail: &str) {
            match decision {
                PaymentDecision::NotCovered { description } => {
                    assert!(description.contains(detail), "{description}");
                }
                other => panic!("expected NotCovered, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn p0_3b_exact_price_is_served_and_records_the_price() {
            let (decision, calls) = decide_crafted(|p| vec![(PRICE, derived_script(p))]).await;
            assert_eq!(calls, 1);
            assert_eq!(satoshis_paid(decision), PRICE);
        }

        #[tokio::test]
        async fn p0_3b_one_satoshi_under_is_refused_before_the_wallet() {
            let (decision, calls) = decide_crafted(|p| vec![(PRICE - 1, derived_script(p))]).await;
            assert!(
                !matches!(decision, PaymentDecision::Verified { .. }),
                "an underpaid payment was served: {decision:?}"
            );
            assert_eq!(
                calls, 0,
                "the wallet was asked to internalize an underpaid payment"
            );
            assert_refused_quote_kept(decision, "carries 499 satoshis but 500 are required");
        }

        #[tokio::test]
        async fn p0_3b_one_satoshi_over_records_the_real_amount() {
            let (decision, calls) = decide_crafted(|p| vec![(PRICE + 1, derived_script(p))]).await;
            assert_eq!(calls, 1);
            assert_eq!(satoshis_paid(decision), PRICE + 1);
        }

        #[tokio::test]
        async fn p0_3b_output_at_another_script_is_refused_before_the_wallet() {
            let (decision, calls) = decide_crafted(|_| vec![(PRICE, p2pkh(&[9u8; 20]))]).await;
            assert!(
                !matches!(decision, PaymentDecision::Verified { .. }),
                "a payment to another script was served: {decision:?}"
            );
            assert_eq!(
                calls, 0,
                "the wallet was asked to internalize a payment to another script"
            );
            assert_refused_quote_kept(decision, "does not pay this server's BRC-29 derived key");
        }

        #[tokio::test]
        async fn p0_3b_derived_output_at_index_1_does_not_pay_output_0() {
            // Output 0 is what is internalized; paying the derived key at
            // index 1 while output 0 pays someone else is refused.
            let (decision, calls) =
                decide_crafted(|p| vec![(PRICE, p2pkh(&[9u8; 20])), (PRICE, derived_script(p))])
                    .await;
            assert_eq!(calls, 0);
            assert_refused_quote_kept(decision, "does not pay this server's BRC-29 derived key");
        }

        #[tokio::test]
        async fn p0_3b_unreadable_transaction_is_invalid_and_keeps_the_prefix() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let header = serde_json::json!({
                "derivationPrefix": prefix,
                "derivationSuffix": SUFFIX,
                "transaction": "AQIDBA==",
            })
            .to_string();
            let decision = decide_payment(
                &auth(),
                || PRICE,
                Some(header),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert!(
                matches!(decision, PaymentDecision::InvalidPayment { .. }),
                "{decision:?}"
            );
            assert!(!store.is_consumed(&prefix));
        }

        #[tokio::test]
        async fn p0_3b_a_refused_payment_keeps_the_prefix_for_a_correct_retry() {
            let store = TestPrefixes::default();
            let prefix = issued_prefix().await;
            let short = decide_payment(
                &auth(),
                || PRICE,
                header_paying(&prefix, &[(PRICE - 1, derived_script(&prefix))]),
                TEST_KEY_HEX,
                &store,
                wallet_unreachable,
            )
            .await
            .unwrap();
            assert!(
                matches!(short, PaymentDecision::NotCovered { .. }),
                "{short:?}"
            );
            assert!(!store.is_consumed(&prefix));
            let paid = decide_payment(
                &auth(),
                || PRICE,
                header_for(&prefix),
                TEST_KEY_HEX,
                &store,
                wallet_accepts,
            )
            .await
            .unwrap();
            assert_eq!(
                paid,
                PaymentDecision::Verified {
                    satoshis_paid: PRICE,
                    tx: exact_payment_b64(&prefix)
                }
            );
        }

        /// A prefix this door does not verify is answered with no challenge,
        /// so its words say what to do next, at both renderers.
        #[test]
        fn a_refused_prefix_says_how_to_get_a_new_challenge() {
            assert_eq!(
                INVALID_PREFIX,
                "The X-BSV-Payment-Derivation-Prefix header is not valid: ask for a new challenge by sending the request again without a payment; a payment already sent is the host's to settle or return."
            );
            let src = include_str!("payment.rs");
            let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
            assert!(code.contains(
                "PaymentDecision::InvalidPrefix => (error(INVALID_PREFIX), Vec::new()),"
            ));
        }

        // ---- The transports a 402 names, and the multipart payment ----

        /// The value of `x-bsv-payment-transports` among a 402's headers.
        fn transports_named(pairs: &[(String, String)]) -> &str {
            pairs
                .iter()
                .find(|(name, _)| name == payment_headers::TRANSPORTS)
                .map(|(_, value)| value.as_str())
                .expect("a 402 names its transports")
        }

        /// The source text of the function `name` in this file, to its end.
        fn function_text(name: &str) -> &'static str {
            let src = include_str!("payment.rs");
            let start = src
                .find(&format!("pub async fn {name}<"))
                .unwrap_or_else(|| panic!("{name} is in this file"));
            let rest = &src[start..];
            &rest[..rest.find("\n}\n").expect("the function ends")]
        }

        /// Every transport the 402 names is one the door reads: an entry
        /// point given only the request reads the `x-bsv-payment` header and
        /// names `header`; an entry point given the request's body also
        /// reads a multipart payment and names `header,multipart`. The fresh
        /// challenge of a payment the wallet did not accept names the same.
        #[test]
        fn every_transport_the_402_names_is_one_the_door_reads() {
            assert_eq!(
                transports_named(&challenge_header_pairs(PRICE, "p", Transports::Header)),
                "header"
            );
            assert_eq!(
                transports_named(&challenge_header_pairs(
                    PRICE,
                    "p",
                    Transports::HeaderAndMultipart
                )),
                "header,multipart"
            );
            for name in [
                "process_payment_with_storage",
                "process_payment_with_storage_signed",
            ] {
                let text = function_text(name);
                assert!(text.contains("Transports::Header)"), "{name}");
                assert!(!text.contains("HeaderAndMultipart"), "{name}");
                assert!(!text.contains("body"), "{name} is given no body");
            }
            for name in [
                "process_payment_with_storage_and_body",
                "process_payment_with_storage_signed_and_body",
            ] {
                let text = function_text(name);
                assert!(text.contains("read_payment_input("), "{name}");
                assert!(text.contains("Transports::HeaderAndMultipart"), "{name}");
            }
        }

        /// The 402's description tells the payer each form the answer
        /// offers: a header-only 402 says the reference's sentence word for
        /// word (`ts-stack@57c5f130`
        /// `payment-express-middleware/src/index.ts:208`); a 402 that also
        /// reads a multipart payment says that sentence and names the
        /// multipart form, its `x-bsv-payment` and `body` parts.
        #[test]
        fn the_402_names_each_form_it_offers() {
            let description = |transports| {
                let challenge = PaymentDecision::Challenge {
                    price: PRICE,
                    derivation_prefix: "p".into(),
                };
                match door_reply(challenge, transports) {
                    DoorReply::Reply { status, body, .. } => {
                        assert_eq!(status, 402);
                        body["description"].as_str().unwrap().to_string()
                    }
                    _ => panic!("a 402"),
                }
            };
            let reference = "A BSV payment is required. Provide the X-BSV-Payment header.";
            assert_eq!(description(Transports::Header), reference);
            let both = description(Transports::HeaderAndMultipart);
            assert!(
                both.starts_with("A BSV payment is required. Provide the X-BSV-Payment header"),
                "{both}"
            );
            for named in ["multipart/form-data", "x-bsv-payment", "body"] {
                assert!(both.contains(named), "{both} names {named}");
            }
        }

        /// A paid request in the multipart form the reference's client writes
        /// (`ts-stack@57c5f130` `packages/sdk/src/auth/utils/paymentTransport.ts`,
        /// `buildMultipartPayment`): the payment part first, then the
        /// request's own payload as the part `body` with its content type,
        /// none when the request has no body.
        fn reference_multipart(
            payment_json: &str,
            payload: Option<(&[u8], &str)>,
        ) -> (String, Vec<u8>) {
            let boundary = "----BsvPayment00112233445566778899aabbccddeeff";
            let mut body = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"\r\nContent-Type: application/json\r\n\r\n{payment_json}"
            )
            .into_bytes();
            if let Some((bytes, content_type)) = payload {
                body.extend_from_slice(
                    format!("\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"body\"\r\nContent-Type: {content_type}\r\n\r\n")
                        .as_bytes(),
                );
                body.extend_from_slice(bytes);
            }
            body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            (format!("multipart/form-data; boundary={boundary}"), body)
        }

        /// The payment the multipart part carries and the door reads.
        async fn paid_multipart(
            payload: Option<(&[u8], &str)>,
        ) -> (String, String, Vec<u8>, TestPrefixes) {
            let prefix = issued_prefix().await;
            let json = header_for(&prefix).unwrap();
            let (content_type, body) = reference_multipart(&json, payload);
            (prefix, content_type, body, TestPrefixes::default())
        }

        async fn decide_input(
            input: PaymentInput,
            store: &TestPrefixes,
            calls: &AtomicUsize,
        ) -> PaymentDecision {
            decide_payment_input(
                &auth(),
                || PRICE,
                input,
                TEST_KEY_HEX,
                store,
                |_prefix: String, _suffix: String, _tx: Vec<u8>| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async { Ok(serde_json::json!({ "accepted": true })) }
                },
            )
            .await
            .unwrap()
        }

        #[tokio::test]
        async fn a_multipart_payment_in_the_references_form_is_read_and_its_body_part_handed_on() {
            let payload: &[u8] = br#"{"prompt":"a lighthouse"}"#;
            let (prefix, content_type, body, store) =
                paid_multipart(Some((payload, "application/json"))).await;
            let (input, request) = read_payment_input(Some(content_type), None, body);
            assert_eq!(request.body, payload);
            assert_eq!(request.content_type.as_deref(), Some("application/json"));
            let calls = AtomicUsize::new(0);
            let decision = decide_input(input, &store, &calls).await;
            assert_eq!(satoshis_paid(decision), PRICE);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(store.is_consumed(&prefix));
        }

        #[tokio::test]
        async fn a_multipart_payment_with_no_body_part_hands_on_an_empty_body() {
            let (_, content_type, body, store) = paid_multipart(None).await;
            let (input, request) = read_payment_input(Some(content_type), None, body);
            assert!(request.body.is_empty());
            assert_eq!(request.content_type, None);
            let calls = AtomicUsize::new(0);
            assert_eq!(
                satoshis_paid(decide_input(input, &store, &calls).await),
                PRICE
            );
        }

        /// A request whose own body is multipart, paid in a multipart body
        /// (the part `body` carries the request's multipart with its own
        /// boundary, as a payer that goes multipart for a large payment
        /// writes it): the request's multipart reaches the host byte for
        /// byte, its content type whole.
        #[tokio::test]
        async fn a_multipart_payment_wrapping_a_multipart_request_hands_the_request_on_intact() {
            let inner_type = "multipart/form-data; boundary=InnerB0undary";
            let inner: &[u8] = b"--InnerB0undary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\r\n\x02--\r\n--InnerB0undary--\r\n";
            let (_, content_type, body, store) = paid_multipart(Some((inner, inner_type))).await;
            let (input, request) = read_payment_input(Some(content_type), None, body);
            assert_eq!(request.body, inner);
            assert_eq!(request.content_type.as_deref(), Some(inner_type));
            let calls = AtomicUsize::new(0);
            assert_eq!(
                satoshis_paid(decide_input(input, &store, &calls).await),
                PRICE
            );
        }

        /// A request whose own body is multipart and whose payment rides in
        /// the header (the form a client that sends every payment in the
        /// header writes): the header is read, the body handed on as it came.
        #[tokio::test]
        async fn a_header_payment_on_a_multipart_request_hands_the_request_on_intact() {
            let prefix = issued_prefix().await;
            let content_type = "multipart/form-data; boundary=XyZb0undary";
            let body =
                b"--XyZb0undary\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZb0undary--\r\n"
                    .to_vec();
            let (input, request) = read_payment_input(
                Some(content_type.to_string()),
                header_for(&prefix),
                body.clone(),
            );
            assert_eq!(request.body, body);
            assert_eq!(request.content_type.as_deref(), Some(content_type));
            let calls = AtomicUsize::new(0);
            let store = TestPrefixes::default();
            assert_eq!(
                satoshis_paid(decide_input(input, &store, &calls).await),
                PRICE
            );
        }

        /// A multipart request with no payment part and no header is the
        /// request's own multipart: the 402 challenge, the body as it came.
        #[tokio::test]
        async fn a_multipart_request_with_no_payment_is_challenged_and_kept_whole() {
            let content_type = "multipart/form-data; boundary=XyZb0undary";
            let body =
                b"--XyZb0undary\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZb0undary--\r\n"
                    .to_vec();
            let (input, request) =
                read_payment_input(Some(content_type.to_string()), None, body.clone());
            assert_eq!(request.body, body);
            assert_eq!(request.content_type.as_deref(), Some(content_type));
            let calls = AtomicUsize::new(0);
            let decision = decide_input(input, &TestPrefixes::default(), &calls).await;
            assert!(
                matches!(decision, PaymentDecision::Challenge { .. }),
                "{decision:?}"
            );
        }

        /// A multipart request with no payment part is no payment, as the
        /// reference's door reads it (`multipartPayment.ts:117-147`,
        /// `MissingMultipartPayment`; `index.ts:266`): the 402 challenge,
        /// the body as it came, also for a form with no part at all.
        #[tokio::test]
        async fn a_multipart_request_with_no_payment_part_gets_the_402() {
            let boundary = "----BsvPayment00112233445566778899aabbccddeeff";
            let content_type = format!("multipart/form-data; boundary={boundary}");
            for body in [
                format!("--{boundary}--\r\n").into_bytes(),
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"body\"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--{boundary}--\r\n").into_bytes(),
            ] {
                let (input, request) =
                    read_payment_input(Some(content_type.clone()), None, body.clone());
                assert_eq!(request.body, body);
                let calls = AtomicUsize::new(0);
                let decision = decide_input(input, &TestPrefixes::default(), &calls).await;
                assert!(
                    matches!(decision, PaymentDecision::Challenge { .. }),
                    "{decision:?}: {}",
                    String::from_utf8_lossy(&body)
                );
            }
        }

        /// One payment source: a payment both in the header and in a part is
        /// refused, as is a multipart body that is not the form, before the
        /// prefix and the wallet.
        #[tokio::test]
        async fn a_second_payment_source_or_a_malformed_multipart_is_400_before_the_wallet() {
            let (prefix, content_type, body, store) = paid_multipart(None).await;
            let (input, _) =
                read_payment_input(Some(content_type.clone()), header_for(&prefix), body);
            let calls = AtomicUsize::new(0);
            assert_eq!(
                decide_input(input, &store, &calls).await,
                PaymentDecision::MalformedMultipart(
                    crate::middleware::multipart::MultipartFault::TwoPayments
                )
            );
            let (input, _) =
                read_payment_input(Some(content_type), None, b"--elsewhere\r\n\r\n".to_vec());
            assert_eq!(
                decide_input(input, &store, &calls).await,
                PaymentDecision::MalformedMultipart(
                    crate::middleware::multipart::MultipartFault::NotOpened
                )
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert!(!store.is_consumed(&prefix));
        }

        /// A multipart body is read by the boundary its content type names,
        /// and the body must open with it: a header naming a boundary the
        /// body does not open with is 400 `ERR_MALFORMED_PAYMENT`, before the
        /// prefix and the wallet. The rule of a multipart request signed by
        /// its media type alone (its body opens with its boundary) is held
        /// here and by the auth layer
        /// (`a_multipart_request_signed_by_its_media_type_alone_is_refused_when_the_body_does_not_open_with_its_boundary`),
        /// each for a host that calls the other or not. Signed whole, the
        /// changed boundary fails the signature
        /// (`a_multipart_request_signed_whole_by_bsv_rs_auth_fetch_authenticates`).
        #[tokio::test]
        async fn a_multipart_body_that_does_not_open_with_the_header_boundary_is_400_before_the_wallet(
        ) {
            let (prefix, _, body, store) = paid_multipart(None).await;
            for content_type in [
                "multipart/form-data; boundary=Changed",
                // A boundary the true one begins with.
                "multipart/form-data; boundary=----BsvPayment",
            ] {
                let (input, request) =
                    read_payment_input(Some(content_type.to_string()), None, body.clone());
                assert_eq!(request.body, body);
                let calls = AtomicUsize::new(0);
                let decision = decide_input(input, &store, &calls).await;
                assert_eq!(
                    decision,
                    PaymentDecision::MalformedMultipart(
                        crate::middleware::multipart::MultipartFault::NotOpened
                    ),
                    "{content_type}"
                );
                assert_eq!(
                    wire_class(&decision),
                    Some((400, "ERR_MALFORMED_PAYMENT")),
                    "{content_type}"
                );
                assert_eq!(calls.load(Ordering::SeqCst), 0);
            }
            assert!(!store.is_consumed(&prefix));
        }

        /// The payment part is read under the door's figure: a part longer
        /// than the figure's base64 and the room for its other members is
        /// not judged (413), before it is parsed, the prefix and the wallet.
        #[tokio::test]
        async fn a_payment_part_past_the_figure_is_413_before_it_is_parsed() {
            let long = "A".repeat(PAYMENT_PART_LIMIT + 1);
            let (content_type, body) = reference_multipart(&long, None);
            let (input, _) = read_payment_input(Some(content_type), None, body);
            let calls = AtomicUsize::new(0);
            assert_eq!(
                decide_input(input, &TestPrefixes::default(), &calls).await,
                PaymentDecision::SizeNotJudged {
                    size: None,
                    budget: crate::DEFAULT_PAYMENT_BYTES_LIMIT as u64
                }
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }

        /// The status, code, members and sentence the door answers for
        /// `decision`.
        fn answer(decision: PaymentDecision) -> (u16, String, Vec<String>, String) {
            match door_reply(decision, Transports::HeaderAndMultipart) {
                DoorReply::Reply { status, body, .. } => {
                    let mut members: Vec<String> =
                        body.as_object().unwrap().keys().cloned().collect();
                    members.sort();
                    (
                        status,
                        body["code"].as_str().unwrap_or_default().to_string(),
                        members,
                        body["description"].as_str().unwrap_or_default().to_string(),
                    )
                }
                _ => panic!("the decision has no reply"),
            }
        }

        /// Each fault of a multipart payment body is answered with its own
        /// sentence, 400 `ERR_MALFORMED_PAYMENT` and the members `status`,
        /// `code` and `description`, before the prefix and the wallet.
        #[tokio::test]
        async fn each_multipart_fault_is_answered_with_its_own_sentence() {
            let b = "XyZ";
            let ct = format!("multipart/form-data; boundary={b}");
            let prefix = issued_prefix().await;
            let payment = header_for(&prefix).unwrap();
            let part = |name: &str, content: &str| {
                format!(
                    "--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{content}\r\n"
                )
            };
            let close = format!("--{b}--\r\n");
            let form = |parts: &[String]| [parts.concat(), close.clone()].concat().into_bytes();
            let (long_ct, long_body) =
                reference_multipart(&"A".repeat(PAYMENT_PART_LIMIT + 1), None);
            let (both_ct, both_body) = reference_multipart(&payment, None);
            let cases: Vec<(String, Option<String>, Vec<u8>, &str)> = vec![
                (
                    "multipart/form-data".into(),
                    None,
                    form(&[part("x-bsv-payment", &payment)]),
                    "The multipart body's content type names no boundary.",
                ),
                (
                    "multipart/form-data; boundary=Other".into(),
                    None,
                    form(&[part("x-bsv-payment", &payment)]),
                    "The multipart body does not open with the boundary its content type names.",
                ),
                (
                    ct.clone(),
                    None,
                    form(&[part("x-bsv-payment", &payment), part("body", "hi"), part("z", "1")]),
                    "The multipart body has a third part: a payment form holds the part x-bsv-payment and at most the part body.",
                ),
                (
                    ct.clone(),
                    None,
                    form(&[part("x-bsv-payment", &payment), part("z", "1")]),
                    "The multipart body has a part named other than x-bsv-payment and body.",
                ),
                (
                    ct.clone(),
                    None,
                    form(&[part("z", "1"), part("x-bsv-payment", &payment)]),
                    "The multipart body has a part named other than x-bsv-payment and body.",
                ),
                (
                    ct.clone(),
                    None,
                    form(&[part("x-bsv-payment", &payment), part("x-bsv-payment", &payment)]),
                    "The multipart body names a part twice: a payment form holds one part x-bsv-payment and at most one part body.",
                ),
                (
                    ct.clone(),
                    None,
                    format!("--{b}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"").into_bytes(),
                    "A part of the multipart body has headers that do not end in a blank line.",
                ),
                (
                    ct.clone(),
                    None,
                    [
                        format!("--{b}\r\nContent-Disposition: form-data; name=\"").into_bytes(),
                        vec![0xff],
                        format!("\"\r\n\r\n{payment}\r\n{close}").into_bytes(),
                    ]
                    .concat(),
                    "A part of the multipart body has headers that are not UTF-8 text.",
                ),
                (
                    ct.clone(),
                    None,
                    form(&[format!("--{b}\r\nContent-Type: text/plain\r\n\r\nhi\r\n")]),
                    "A part of the multipart body has no form-data name.",
                ),
                (
                    ct.clone(),
                    None,
                    format!("--{b}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"\r\n\r\n{payment}").into_bytes(),
                    "A part of the multipart body is not closed by the boundary its content type names.",
                ),
                (
                    ct.clone(),
                    None,
                    [form(&[part("x-bsv-payment", &payment)]), b"after".to_vec()].concat(),
                    "The multipart body has bytes after its closing boundary.",
                ),
                (
                    ct.clone(),
                    None,
                    [
                        format!("--{b}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"\r\n\r\n").into_bytes(),
                        vec![0xff],
                        format!("\r\n{close}").into_bytes(),
                    ]
                    .concat(),
                    "The multipart part x-bsv-payment is not UTF-8 text.",
                ),
                (
                    long_ct,
                    Some(payment.clone()),
                    long_body,
                    "The multipart part x-bsv-payment is longer than this host reads, and the X-BSV-Payment header carries a payment as well: send one payment.",
                ),
                (
                    both_ct,
                    Some(payment.clone()),
                    both_body,
                    MALFORMED_MULTIPART,
                ),
            ];
            let store = TestPrefixes::default();
            let calls = AtomicUsize::new(0);
            for (content_type, header, body, sentence) in cases {
                let (input, _) = read_payment_input(Some(content_type), header, body);
                let decision = decide_input(input, &store, &calls).await;
                assert_eq!(
                    answer(decision),
                    (
                        400,
                        "ERR_MALFORMED_PAYMENT".to_string(),
                        vec![
                            "code".to_string(),
                            "description".to_string(),
                            "status".to_string()
                        ],
                        sentence.to_string()
                    ),
                    "{sentence}"
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert!(!store.is_consumed(&prefix));
        }

        /// Every answer of the door keeps its status, its code and its
        /// members.
        #[test]
        fn every_answer_keeps_its_status_code_and_members() {
            let d = || "d".to_string();
            const PLAIN: &[&str] = &["code", "description", "status"];
            const RETRYABLE: &[&str] = &["code", "description", "retryable", "status"];
            let rows: Vec<(PaymentDecision, u16, &str, &[&str])> = vec![
                (
                    PaymentDecision::Misconfigured,
                    500,
                    "ERR_SERVER_MISCONFIGURED",
                    PLAIN,
                ),
                (
                    PaymentDecision::Challenge {
                        price: 1,
                        derivation_prefix: d(),
                    },
                    402,
                    "ERR_PAYMENT_REQUIRED",
                    &["code", "description", "satoshisRequired", "status"],
                ),
                (
                    PaymentDecision::ChallengeUnavailable,
                    503,
                    "ERR_PAYMENT_UNAVAILABLE",
                    RETRYABLE,
                ),
                (
                    PaymentDecision::MalformedHeader,
                    400,
                    "ERR_MALFORMED_PAYMENT",
                    PLAIN,
                ),
                (
                    PaymentDecision::InvalidPrefix,
                    400,
                    "ERR_INVALID_DERIVATION_PREFIX",
                    PLAIN,
                ),
                (
                    PaymentDecision::ReplayedPrefix,
                    409,
                    "ERR_PAYMENT_REPLAYED",
                    PLAIN,
                ),
                (
                    PaymentDecision::PrefixUsedByAnotherTransaction,
                    400,
                    "ERR_INVALID_DERIVATION_PREFIX",
                    PLAIN,
                ),
                (
                    PaymentDecision::PrefixStoreUnavailable { detail: d() },
                    503,
                    "ERR_PAYMENT_UNAVAILABLE",
                    RETRYABLE,
                ),
                (
                    PaymentDecision::WalletRejected {
                        txid: d(),
                        derivation_prefix: d(),
                        derivation_suffix: d(),
                        sender_identity_key: d(),
                    },
                    409,
                    "ERR_PAYMENT_REPLAYED",
                    &[
                        "code",
                        "derivationPrefix",
                        "derivationSuffix",
                        "description",
                        "senderIdentityKey",
                        "status",
                        "txid",
                    ],
                ),
                (
                    PaymentDecision::InternalizeError,
                    400,
                    "ERR_PAYMENT_FAILED",
                    PLAIN,
                ),
                (
                    PaymentDecision::NotCovered { description: d() },
                    400,
                    "ERR_INVALID_PAYMENT",
                    PLAIN,
                ),
                (
                    PaymentDecision::InvalidPayment { description: d() },
                    400,
                    "ERR_INVALID_PAYMENT",
                    PLAIN,
                ),
                (
                    PaymentDecision::ServerFault { description: d() },
                    500,
                    "ERR_PAYMENT_INTERNAL",
                    PLAIN,
                ),
                (
                    PaymentDecision::HeaderServiceUnavailable { description: d() },
                    503,
                    "ERR_HEADER_SERVICE_UNAVAILABLE",
                    RETRYABLE,
                ),
                (
                    PaymentDecision::SizeNotJudged {
                        size: None,
                        budget: 1,
                    },
                    413,
                    "ERR_PAYMENT_SIZE",
                    &["budget", "code", "description"],
                ),
            ];
            for (decision, status, code, members) in rows {
                let label = format!("{decision:?}");
                let (s, c, m, _) = answer(decision);
                let members: Vec<String> = members.iter().map(|m| m.to_string()).collect();
                assert_eq!((s, c.as_str(), m), (status, code, members), "{label}");
            }
        }
    }
}

#[cfg(test)]
#[path = "payment_heap_tests.rs"]
mod heap_tests;
