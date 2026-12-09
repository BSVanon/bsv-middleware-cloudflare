//! # BSV Auth Cloudflare
//!
//! Authentication and payment middleware for Cloudflare Workers using BSV blockchain.
//!
//! This crate provides BRC-103/104 authentication and BRC-29 payment middleware for
//! Cloudflare Workers, allowing you to build authenticated and paid APIs with
//! BSV blockchain-based identity and payments.
//!
//! ## Shape (0.4.0)
//!
//! The rules (BRC-103/104 message build and verify, BRC-29 derivation and
//! payment verification, the SPV decision through a header-service trait,
//! the single-use store traits, the session lane, refund signing) are
//! [`bsv_middleware_core`], re-exported here as [`core`]. This crate is the
//! Workers adapter: `worker::Request` in, the core's data through, HTTP out;
//! KV, Durable Object and D1 implementations of the core's traits; the
//! URL-configured header service; CORS. Every 0.3 item keeps its name, path
//! and signature.
//!
//! ## Features
//!
//! - **BRC-103/104 Mutual Authentication**: Cryptographic authentication using BSV keys
//! - **BRC-29 Payment Verification**: Accept BSV payments for API access
//! - **Replay Protection**: per-request auth nonces and payment derivation
//!   prefixes bind their first txid through [`PaymentPrefixStore`]
//!   (a hardening divergence from the TS reference middleware — see
//!   [`middleware::auth`] for the precise residual window under Cloudflare KV)
//! - **Payment verification before internalize**: [`verify_brc29_payment`]
//!   checks that a BRC-29 payment output pays this server's derived key the
//!   quoted amount inside a complete BEEF proof, merkle roots against your own
//!   header service (required: no service, no verdict;
//!   [`verify_brc29_payment_structural_only`] is the named opt-out without
//!   SPV), for callers running their own payment flow
//! - **Atomic payment-nonce claims on D1** (feature `d1-claims`):
//!   `claim_payment_nonce` / `release_payment_nonce`, a globally
//!   consistent put-if-absent for callers outside the stock middleware
//! - **Cloudflare KV Storage**: Session and payment storage in Cloudflare KV
//! - **CORS Handling**: Built-in CORS support for browser clients
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use bsv_middleware_cloudflare::{
//!     middleware::{AuthMiddlewareOptions, PaymentMiddlewareOptions, process_auth, process_payment_with_storage, AuthResult, PaymentResult},
//!     KvPrefixStore, KvSessionStorage,
//!     utils::handle_cors_preflight,
//! };
//! use worker::*;
//!
//! #[event(fetch)]
//! pub async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
//!     // Handle CORS preflight
//!     if req.method() == Method::Options {
//!         return handle_cors_preflight();
//!     }
//!
//!     // Get server key from secrets
//!     let server_key = env.secret("SERVER_PRIVATE_KEY")?.to_string();
//!
//!     // Process authentication
//!     let auth_options = AuthMiddlewareOptions {
//!         server_private_key: server_key.clone(),
//!         allow_unauthenticated: false,
//!         ..Default::default()
//!     };
//!
//!     let auth_result = process_auth(req, &env, &auth_options).await
//!         .map_err(|e| Error::from(e.to_string()))?;
//!
//!     let (auth_context, req, _session, _body) = match auth_result {
//!         AuthResult::Authenticated { context, request, session, body } => (context, request, session, body),
//!         AuthResult::Response(response) => return Ok(response),
//!     };
//!
//!     // Process payment (if needed) with an explicit prefix store. KV retains a consistency window; D1PrefixStore is exact.
//!     let payment_options = PaymentMiddlewareOptions::new(
//!         server_key,
//!         |_req| 100, // 100 satoshis per request
//!     );
//!     let session_storage = KvSessionStorage::new(env.kv("AUTH_SESSIONS")?, "auth", 3600);
//!
//!     let payment_result = process_payment_with_storage(&req, &auth_context, &payment_options, &KvPrefixStore(&session_storage)).await
//!         .map_err(|e| Error::from(e.to_string()))?;
//!
//!     match payment_result {
//!         PaymentResult::Free | PaymentResult::Verified(_) => {}
//!         PaymentResult::Required(response) => return Ok(response),
//!         PaymentResult::Failed(response) => return Ok(response),
//!     };
//!
//!     // Handle your business logic here...
//!     Response::from_json(&serde_json::json!({
//!         "message": "Hello!",
//!         "identity": auth_context.identity_key,
//!     }))
//! }
//! ```
//!
//! ## Configuration
//!
//! ### Wrangler Configuration
//!
//! Add the following to your `wrangler.toml`:
//!
//! ```toml
//! [[kv_namespaces]]
//! binding = "AUTH_SESSIONS"
//! id = "your-kv-id-here"
//!
//! [[kv_namespaces]]
//! binding = "PAYMENTS"
//! id = "your-payments-kv-id-here"
//! ```
//!
//! ### Secrets
//!
//! Set the server private key secret:
//!
//! ```bash
//! wrangler secret put SERVER_PRIVATE_KEY
//! ```
//!
//! The secret should be a 64-character hexadecimal string representing a
//! secp256k1 private key.
//!
//! ## BRC Standards
//!
//! This crate implements:
//! - **BRC-103**: Peer-to-peer mutual authentication
//! - **BRC-29**: Direct payment protocol
//! - **BRC-104**: HTTP headers for authenticated requests

pub mod client;
pub mod env;
pub mod error;
pub mod middleware;
#[cfg(feature = "d1-claims")]
pub mod payment_claims;
pub mod payment_verify;
#[cfg(feature = "refund")]
pub mod refund;
pub mod storage;
pub mod transport;
pub mod types;
pub mod utils;

#[cfg(test)]
mod api_surface_tests;

// Re-exports for convenient access
/// The runtime-free rules this crate adapts: `bsv_middleware_core`, as a
/// module, so an adopter can reach the words and the traits without a second
/// dependency line (`bsv_middleware_cloudflare::core::PaymentVerdict`).
pub use bsv_middleware_core as core;
/// The auth layer's bounds on request bodies: the figures a host names to
/// the `process_auth*_with_body_bounds` entry points ([`BodyBounds`]), the
/// defaults the entry points without the suffix apply, the refusal and its
/// three codes.
pub use bsv_middleware_core::body_bound::{
    BodyBounds, BodyRefusal, DEFAULT_BODY_DEADLINE, DEFAULT_MAX_HELD_BODY_BYTES,
    DEFAULT_MAX_REQUEST_BODY_BYTES, ERR_AUTH_BODIES_FULL, ERR_AUTH_BODY_TIMEOUT,
    ERR_AUTH_BODY_TOO_LARGE,
};
pub use bsv_middleware_core::{
    payment_subject_txid, HeaderService, PaymentFault, PaymentPrefixStore, PaymentVerdict,
    PrefixClaim, UnverifiableReason, VerifiedPayment,
};
pub use client::{ClientSessionSnapshot, WorkerStorageClient};
pub use env::payment_work_limit;
pub use error::{AuthCloudflareError, Result};
pub use middleware::auth::{
    add_cors_headers, add_lane_cors_headers, mint_attested_lane, process_auth, process_auth_do,
    process_auth_do_with_body_bounds, process_auth_lane, process_auth_lane_with_body_bounds,
    process_auth_lane_with_storage, process_auth_lane_with_storage_with_body_bounds,
    process_auth_with_body_bounds, process_auth_with_storage,
    process_auth_with_storage_with_body_bounds, request_presents_lane, seal_lane_response,
    seal_lane_response_text, sign_json_response, sign_response, AuthMiddlewareOptions, AuthResult,
    AuthSession, LaneAuth, LaneAuthResult, SessionLaneOptions,
};
pub use middleware::multipart::{split_multipart_payment, MultipartPayment, PaymentPart};
#[allow(deprecated)]
pub use middleware::payment::{
    add_payment_headers, payment_headers, process_payment_with_storage,
    process_payment_with_storage_and_body, process_payment_with_storage_signed,
    process_payment_with_storage_signed_and_body, PaymentMiddlewareOptions, PaymentRequestBody,
    PaymentResult, PAYMENT_NONCE_SCOPE,
};
pub use middleware::session_lane;
#[cfg(feature = "d1-claims")]
pub use payment_claims::{
    claim_payment_nonce, claim_payment_prefix, payment_prefix_gate, release_payment_nonce,
    release_payment_prefix, D1PrefixStore, FaultPosture, PrefixGate, PAYMENT_CLAIMS_MIGRATION,
    PAYMENT_CLAIMS_SCHEMA,
};
pub use payment_verify::{
    accept_verdict, expected_brc29_locking_script, verify_brc29_payment,
    verify_brc29_payment_budgeted, verify_brc29_payment_budgeted_with_limits,
    verify_brc29_payment_budgeted_with_memory_limit, verify_brc29_payment_output,
    verify_brc29_payment_source, verify_brc29_payment_source_with_limits,
    verify_brc29_payment_source_with_memory_limit, verify_brc29_payment_structural_only,
    verify_brc29_payment_verdict, verify_brc29_payment_verified,
    verify_brc29_payment_with_header_lookup, PaymentVerifyError, UrlHeaderService,
    DEFAULT_CHAINTRACKS_URL, DEFAULT_PAYMENT_BYTES_LIMIT, DEFAULT_STACK_MEMORY_LIMIT,
    ERR_PAYMENT_MEMORY, ERR_PAYMENT_SIZE, ERR_PAYMENT_WORK, ERR_SUBJECT_NOT_DETERMINED,
    ERR_SUBJECT_NOT_LAST,
};
pub use storage::do_session::{AuthSessionStore, DoSessionStorage};
pub use storage::{
    KvPaymentStorage, KvPrefixStore, KvSessionStorage, LaneVerdict, LaneVerifyAsk,
    SessionNonceStore, SessionStorage,
};
pub use transport::{auth_headers, CloudflareTransport, HttpRequestData, HttpResponseData};
pub use types::{AuthContext, BsvPayment, PaymentContext};

/// Initialize the panic hook for better error messages in WASM.
///
/// Call this at the start of your worker to get better panic messages.
pub fn init_panic_hook() {
    #[cfg(target_arch = "wasm32")]
    console_error_panic_hook::set_once();
}
