//! The door the reference's own client drives (`../reference-client.mjs`).
//!
//! `ROLE = "door"`: this crate's auth door (`process_auth`, sessions in the
//! `AUTH_SESSIONS` KV) in front of its stock payment door
//! (`process_payment_with_storage_signed_and_body`, prefixes in `PREFIXES`),
//! at 100 satoshis a request. The door's wallet is a remote storage server at
//! `https://storage.test`, reached through the outbound service (the
//! `storage` Worker). Each route names the stub storage's answer through the
//! payment's label:
//! - `/paid`: newly accepted;
//! - `/paid-not-accepted`: `accepted: false`;
//! - `/paid-wallet-error`: a JSON-RPC error (the wallet throws);
//! - `/paid-merge`: `accepted: true, isMerge: true` (the wallet already holds
//!   the transaction);
//! - `/paid-store-down`: the prefix store faults on every claim.
//!
//! Each route keeps its prefixes in KV (`KvPrefixStore`); under `/d1/` the
//! same routes keep them in D1 (`D1PrefixStore`, the `CLAIMS` binding).
//!
//! A served request answers 200, signed, with the payment's satoshis and the
//! request's own payload as the handler reads it.
//!
//! `ROLE = "storage"`: a stub wallet storage server behind this crate's auth
//! door: `makeAvailable`, `findOrInsertUser`, and `internalizeAction`
//! answered by the payment's first label. It holds no coins and checks
//! nothing: it stands where a wallet would.

use bsv_middleware_cloudflare::{
    process_auth, process_payment_with_storage_signed_and_body, sign_json_response,
    AuthMiddlewareOptions, AuthResult, D1PrefixStore, KvPrefixStore, KvSessionStorage,
    PaymentMiddlewareOptions, PaymentResult, PAYMENT_CLAIMS_SCHEMA,
};
use bsv_middleware_core::{PaymentPrefixStore, PrefixClaim, StoreError};
use serde_json::{json, Value};
use worker::{event, Context, Env, Request, Response, Result};

const PRICE: u64 = 100;

/// A test key: one byte written 32 times, as hex. The door's is 0x11, the
/// stub storage's 0x22: test keys that hold nothing.
fn test_key(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

/// A prefix store whose every claim faults: the store unavailable.
struct Down;

impl PaymentPrefixStore for Down {
    async fn claim_prefix(
        &self,
        _prefix: &str,
        _txid: &str,
        _agent: &str,
    ) -> std::result::Result<PrefixClaim, StoreError> {
        Err(StoreError::new("the store is down"))
    }
    async fn release_prefix(
        &self,
        _prefix: &str,
        _txid: &str,
    ) -> std::result::Result<(), StoreError> {
        Err(StoreError::new("the store is down"))
    }
}

fn auth_options(key: &str) -> AuthMiddlewareOptions {
    AuthMiddlewareOptions {
        server_private_key: key.to_string(),
        ..Default::default()
    }
}

fn to_worker(e: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError(e.to_string())
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let role = env.var("ROLE").map(|v| v.to_string()).unwrap_or_default();
    if role == "storage" {
        storage(req, &env).await
    } else {
        door(req, &env).await
    }
}

async fn door(req: Request, env: &Env) -> Result<Response> {
    let (context, request, session, body) =
        match process_auth(req, env, &auth_options(&test_key(0x11)))
            .await
            .map_err(to_worker)?
        {
            AuthResult::Response(response) => return Ok(response),
            AuthResult::Authenticated {
                context,
                request,
                session,
                body,
            } => (context, request, session, body),
        };
    let Some(session) = session else {
        return Response::error("no session", 500);
    };
    let path = request.path();
    let (d1, route) = match path.strip_prefix("/d1") {
        Some(route) => (true, route.to_string()),
        None => (false, path.clone()),
    };
    let label = match route.as_str() {
        "/paid" => "accept",
        "/paid-not-accepted" => "not-accepted",
        "/paid-wallet-error" => "wallet-error",
        "/paid-merge" => "merge",
        "/paid-store-down" => "accept",
        _ => return Response::error("no such route", 404),
    };
    let options = PaymentMiddlewareOptions::with_storage_url(
        test_key(0x11),
        |_: &Request| PRICE,
        "https://storage.test".to_string(),
    )
    .with_labels(vec![label.to_string()]);
    let sessions = KvSessionStorage::new(env.kv("PREFIXES")?, "prefix", 3600);
    let store = KvPrefixStore(&sessions);
    let (result, payload) = if route == "/paid-store-down" {
        process_payment_with_storage_signed_and_body(
            &request, body, &context, &options, &Down, &session,
        )
        .await
    } else if d1 {
        let db = env.d1("CLAIMS")?;
        db.exec(PAYMENT_CLAIMS_SCHEMA).await?;
        process_payment_with_storage_signed_and_body(
            &request,
            body,
            &context,
            &options,
            &D1PrefixStore(&db),
            &session,
        )
        .await
    } else {
        process_payment_with_storage_signed_and_body(
            &request, body, &context, &options, &store, &session,
        )
        .await
    }
    .map_err(to_worker)?;
    match result {
        PaymentResult::Required(response) | PaymentResult::Failed(response) => Ok(response),
        PaymentResult::Free => Response::error("not free", 500),
        PaymentResult::Verified(paid) => sign_json_response(
            &json!({
                "paid": paid.satoshis_paid,
                "body": String::from_utf8_lossy(&payload.body),
                "contentType": payload.content_type,
            }),
            200,
            &[(
                "x-bsv-payment-satoshis-paid".to_string(),
                paid.satoshis_paid.to_string(),
            )],
            &session,
        )
        .map_err(to_worker),
    }
}

async fn storage(req: Request, env: &Env) -> Result<Response> {
    let (session, body) = match process_auth(req, env, &auth_options(&test_key(0x22)))
        .await
        .map_err(to_worker)?
    {
        AuthResult::Response(response) => return Ok(response),
        AuthResult::Authenticated { session, body, .. } => (session, body),
    };
    let Some(session) = session else {
        return Response::error("no session", 500);
    };
    let call: Value = serde_json::from_slice(&body).map_err(to_worker)?;
    let id = call["id"].clone();
    let answer = match call["method"].as_str().unwrap_or_default() {
        "makeAvailable" => json!({ "jsonrpc": "2.0", "id": id, "result": { "chain": "main" } }),
        "findOrInsertUser" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": { "user": { "userId": 1 }, "isNew": false, "userId": 1 } })
        }
        "internalizeAction" => match call["params"][1]["labels"][0].as_str() {
            Some("not-accepted") => {
                json!({ "jsonrpc": "2.0", "id": id, "result": { "accepted": false } })
            }
            Some("wallet-error") => json!({
                "jsonrpc": "2.0", "id": id,
                "error": { "code": -32000, "message": "the stub storage refuses this payment" }
            }),
            Some("merge") => {
                json!({ "jsonrpc": "2.0", "id": id, "result": { "accepted": true, "isMerge": true } })
            }
            _ => {
                json!({ "jsonrpc": "2.0", "id": id, "result": { "accepted": true, "isMerge": false } })
            }
        },
        other => json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": -32601, "message": format!("no method {other}") }
        }),
    };
    sign_json_response(&answer, 200, &[], &session).map_err(to_worker)
}
