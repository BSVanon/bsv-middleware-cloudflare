//! Cloudflare Workers transport implementation for BRC-103/104.
//!
//! This module provides utilities for extracting and constructing BRC-104
//! authenticated HTTP requests and responses in Cloudflare Workers. The
//! wire shapes (header names, the signed request and response payloads, the
//! header pairs a message is sent as) are `bsv_middleware_core::brc104`,
//! re-exported here at their 0.3 paths; what stays is the reading of a
//! `worker::Request` into them.

use crate::error::{AuthCloudflareError, Result};
use bsv_middleware_core::body_bound::{
    declared_length, BodyBounds, BodyLedger, BodyRefusal, BoundedBody,
};
use bsv_sdk::auth::types::{AuthMessage, MessageType, AUTH_VERSION};
use bsv_sdk::primitives::{from_base64, PublicKey};
use futures::future::Either;
use futures::{Stream, StreamExt};
use std::future::Future;
use worker::{Headers, Request};

pub use bsv_middleware_core::brc104::{auth_headers, HttpRequestData, HttpResponseData};
use bsv_middleware_core::brc104::{
    build_request_payload, message_to_headers, request_payload_digest,
    signable_request_header_forms, signable_request_headers,
};

/// The isolate's count of the request-body bytes the auth layer holds at
/// this moment: one `static` per isolate, shared by every request it serves.
pub(crate) fn isolate_bodies() -> &'static BodyLedger {
    static BODIES: BodyLedger = BodyLedger::new();
    &BODIES
}

/// A body read under the bounds, or the refusal to answer with.
pub(crate) type BodyRead = std::result::Result<BoundedBody<'static>, BodyRefusal>;

/// The ONE bounded reader of a request's body, under the host's `bounds`
/// (`budget` = `bounds.max_request_body_bytes`, `total` =
/// `bounds.max_held_body_bytes`). First the declared length
/// (`content_length`): over `budget`, the body is refused and `open` is never
/// called, so nothing is read; the declared length charges nothing. Then the
/// body is opened and read as it arrives, each chunk pushed through
/// [`BoundedBody`], which charges it to `ledger` under `total` before it keeps
/// it, keeps at most `budget` + 1 bytes and is refused once it holds one byte
/// past `budget` or a chunk would pass the total; no chunk is pulled after
/// that. The whole read races `deadline` (the host's `bounds.body_deadline`
/// as a timer): a body that has not ended when it fires is refused
/// [`BodyRefusal::TimedOut`], `now_ms` timing the wait for its line. `open`
/// answers `None` for a request with no body. A read that fails is a
/// transport fault (`Err`). Every refusal and fault gives the body's charge
/// back as the body is dropped.
pub(crate) async fn read_bounded<S, E, F, D, C>(
    ledger: &'static BodyLedger,
    content_length: Option<&str>,
    bounds: BodyBounds,
    deadline: D,
    now_ms: C,
    open: F,
) -> Result<BodyRead>
where
    F: FnOnce() -> Result<Option<S>>,
    S: Stream<Item = std::result::Result<Vec<u8>, E>>,
    E: std::fmt::Display,
    D: Future<Output = ()>,
    C: Fn() -> u64,
{
    let mut body = match BoundedBody::admit(
        ledger,
        declared_length(content_length),
        bounds.max_request_body_bytes,
        bounds.max_held_body_bytes,
    ) {
        Ok(body) => body,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some(stream) = open()? else {
        return Ok(Ok(body));
    };
    let started = now_ms();
    let ended = {
        let reading = async {
            futures::pin_mut!(stream);
            while let Some(chunk) = stream.next().await {
                let chunk =
                    chunk.map_err(|e| AuthCloudflareError::TransportError(e.to_string()))?;
                if let Err(refusal) = body.push(&chunk) {
                    return Ok(Some(refusal));
                }
            }
            Ok(None)
        };
        futures::pin_mut!(reading);
        futures::pin_mut!(deadline);
        match futures::future::select(reading, deadline).await {
            Either::Left((ended, _)) => Some(ended),
            Either::Right(((), _)) => None,
        }
    };
    match ended {
        Some(Ok(None)) => Ok(Ok(body)),
        Some(Ok(Some(refusal))) => Ok(Err(refusal)),
        Some(Err(fault)) => Err(fault),
        None => Ok(Err(BodyRefusal::TimedOut {
            held: body.len() as u64,
            waited_ms: now_ms().saturating_sub(started),
            deadline_ms: u64::try_from(bounds.body_deadline.as_millis()).unwrap_or(u64::MAX),
        })),
    }
}

/// The Worker's timer for a body's deadline (`setTimeout`, through
/// `worker::Delay`), at most `i32::MAX` milliseconds, the most it takes.
fn body_timer(deadline: std::time::Duration) -> worker::Delay {
    worker::Delay::from(deadline.min(std::time::Duration::from_millis(i32::MAX as u64)))
}

/// The Worker's clock in milliseconds, for a body's wait.
fn worker_now_ms() -> u64 {
    worker::Date::now().as_millis()
}

/// A body's bytes as text, decoded as a Worker's `Request.text()` decodes
/// them: UTF-8, a leading byte-order mark dropped, an invalid sequence
/// replaced by U+FFFD.
pub(crate) fn body_text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes))
}

/// Transport utilities for Cloudflare Workers.
///
/// This provides static methods for working with BRC-104 authenticated
/// HTTP requests in Cloudflare Workers.
pub struct CloudflareTransport;

impl CloudflareTransport {
    /// Checks if the request has BRC-104 auth headers.
    pub fn has_auth_headers(req: &Request) -> bool {
        req.headers()
            .get(auth_headers::REQUEST_ID)
            .ok()
            .flatten()
            .is_some()
            || req
                .headers()
                .get(auth_headers::MESSAGE_TYPE)
                .ok()
                .flatten()
                .is_some()
    }

    /// Checks if this is a handshake request (POST to /.well-known/auth).
    pub fn is_handshake_request(req: &Request) -> bool {
        req.path().ends_with("/.well-known/auth")
    }

    /// Extracts the identity key from request headers.
    pub fn get_identity_key(req: &Request) -> Result<String> {
        req.headers()
            .get(auth_headers::IDENTITY_KEY)
            .ok()
            .flatten()
            .ok_or_else(|| {
                AuthCloudflareError::InvalidAuthentication("Missing identity key header".into())
            })
    }

    /// Extracts the request ID from headers.
    pub fn get_request_id(req: &Request) -> Result<[u8; 32]> {
        let request_id_str = req
            .headers()
            .get(auth_headers::REQUEST_ID)
            .ok()
            .flatten()
            .ok_or_else(|| {
                AuthCloudflareError::InvalidAuthentication("Missing request ID header".into())
            })?;

        let bytes = from_base64(&request_id_str).map_err(|e| {
            AuthCloudflareError::InvalidAuthentication(format!("Invalid request ID: {}", e))
        })?;

        if bytes.len() != 32 {
            return Err(AuthCloudflareError::InvalidAuthentication(
                "Request ID must be 32 bytes".into(),
            ));
        }

        let mut request_id = [0u8; 32];
        request_id.copy_from_slice(&bytes);
        Ok(request_id)
    }

    /// Builds an AuthMessage from a Cloudflare Worker request.
    ///
    /// For handshake messages, the body is parsed as JSON.
    /// For general messages, the body is included as payload with HTTP metadata.
    ///
    /// Returns `(AuthMessage, Vec<u8>)` where the second element is the raw request
    /// body bytes. For General messages this is the body consumed during auth payload
    /// construction. For handshake messages this is empty (handshake body is protocol JSON).
    ///
    /// The body is read by the auth layer's bounded reader at
    /// `DEFAULT_MAX_REQUEST_BODY_BYTES`, under the isolate's total of
    /// `DEFAULT_MAX_HELD_BODY_BYTES` and within `DEFAULT_BODY_DEADLINE`; a
    /// body refused under them is
    /// `Err(AuthCloudflareError::TransportError(..))` carrying the refusal's
    /// description.
    pub async fn extract_auth_message(req: &mut Request) -> Result<(AuthMessage, Vec<u8>)> {
        let body = Self::read_body_at_defaults(req).await?;
        let (message, body, _) = Self::message_from_body(req, false, body)?;
        Ok((message, body.map(BoundedBody::into_vec).unwrap_or_default()))
    }

    /// Extract a message and one owned body, hashing its signed frame incrementally.
    /// General messages have no payload copy; verify the returned digest.
    ///
    /// The one digest is the LAST candidate of
    /// [`Self::extract_auth_message_digests`]: for a `multipart/form-data`
    /// content type with parameters whose body opens with the boundary it
    /// names, the content type by its media type alone; otherwise the content
    /// type whole. A multipart request whose client signed the content type
    /// whole (as the reference's client and bsv-rs's `AuthFetch` sign it)
    /// does not verify against it when its body opens with its boundary. A
    /// host that verifies by itself calls
    /// [`Self::extract_auth_message_digests`] and tries every candidate;
    /// [`process_auth`](crate::process_auth) and its twins remain the
    /// documented way and try them all.
    ///
    /// The body is read as [`Self::extract_auth_message`] reads it.
    pub async fn extract_auth_message_digest(
        req: &mut Request,
    ) -> Result<(AuthMessage, Vec<u8>, Option<[u8; 32]>)> {
        let body = Self::read_body_at_defaults(req).await?;
        let (message, body, digests) = Self::message_from_body(req, true, body)?;
        Ok((
            message,
            body.map(BoundedBody::into_vec).unwrap_or_default(),
            Self::one_digest(&digests),
        ))
    }

    /// Extract a message and one owned body, with EVERY candidate digest of
    /// its signed frame, in order: the content type whole first
    /// ([`signable_request_header_forms`]); then, for a `multipart/form-data`
    /// content type with parameters and only where the body opens with the
    /// boundary it names, the content type by its media type alone
    /// ([`signable_request_headers`]). A request whose content type is not
    /// multipart has one candidate. A host that verifies by itself accepts
    /// the message when its signature verifies against any candidate, as
    /// [`process_auth`](crate::process_auth) does. A handshake message has
    /// none.
    ///
    /// The body is read as [`Self::extract_auth_message`] reads it.
    pub async fn extract_auth_message_digests(
        req: &mut Request,
    ) -> Result<(AuthMessage, Vec<u8>, Vec<[u8; 32]>)> {
        let body = Self::read_body_at_defaults(req).await?;
        let (message, body, digests) = Self::message_from_body(req, true, body)?;
        Ok((
            message,
            body.map(BoundedBody::into_vec).unwrap_or_default(),
            digests,
        ))
    }

    /// The one digest [`Self::extract_auth_message_digest`] answers: the
    /// last candidate.
    pub(crate) fn one_digest(digests: &[[u8; 32]]) -> Option<[u8; 32]> {
        digests.last().copied()
    }

    /// Read the request's body with [`read_bounded`], the ONE bounded
    /// reader: the declared length (`Content-Length`) first, then the body as
    /// it arrives from the request's stream, each chunk charged to the
    /// isolate's one count, under the host's `bounds` and within its deadline.
    pub(crate) async fn read_body(req: &mut Request, bounds: BodyBounds) -> Result<BodyRead> {
        let content_length = req.headers().get("content-length").ok().flatten();
        read_bounded(
            isolate_bodies(),
            content_length.as_deref(),
            bounds,
            body_timer(bounds.body_deadline),
            worker_now_ms,
            || match req.stream() {
                Ok(stream) => Ok(Some(stream)),
                Err(e @ worker::Error::BodyUsed) => {
                    Err(AuthCloudflareError::TransportError(e.to_string()))
                }
                // A request with no body reads as an empty body.
                Err(_) => Ok(None),
            },
        )
        .await
    }

    /// [`Self::read_body`] at the default figures, a refusal as a transport `Err`.
    async fn read_body_at_defaults(req: &mut Request) -> Result<BoundedBody<'static>> {
        Self::read_body(req, BodyBounds::default())
            .await?
            .map_err(|refusal| AuthCloudflareError::TransportError(refusal.to_string()))
    }

    /// Build the BRC-103 message from the request's headers and its body,
    /// already read under the bounds. A general message keeps the body (still
    /// counted) for the host; any other message type's body is parsed and let go.
    pub(crate) fn message_from_body(
        req: &Request,
        digest_only: bool,
        body: BoundedBody<'static>,
    ) -> Result<(AuthMessage, Option<BoundedBody<'static>>, Vec<[u8; 32]>)> {
        let mut digests = Vec::new();
        // Extract header values first before consuming the body
        let version = req
            .headers()
            .get(auth_headers::VERSION)
            .ok()
            .flatten()
            .unwrap_or_else(|| AUTH_VERSION.to_string());

        let identity_key_hex = req
            .headers()
            .get(auth_headers::IDENTITY_KEY)
            .ok()
            .flatten()
            .ok_or_else(|| {
                AuthCloudflareError::InvalidAuthentication("Missing identity key header".into())
            })?;

        let message_type_str = req
            .headers()
            .get(auth_headers::MESSAGE_TYPE)
            .ok()
            .flatten()
            .unwrap_or_else(|| "general".to_string());

        let nonce = req.headers().get(auth_headers::NONCE).ok().flatten();
        let initial_nonce = req
            .headers()
            .get(auth_headers::INITIAL_NONCE)
            .ok()
            .flatten();
        let your_nonce = req.headers().get(auth_headers::YOUR_NONCE).ok().flatten();
        let sig_str = req.headers().get(auth_headers::SIGNATURE).ok().flatten();
        let certs_json = req
            .headers()
            .get(auth_headers::REQUESTED_CERTIFICATES)
            .ok()
            .flatten();

        // Get request metadata for general messages
        let method = req.method().to_string();
        let full_url = req.url().map_err(|e| {
            AuthCloudflareError::TransportError(format!("Failed to parse URL: {}", e))
        })?;
        let request_id = Self::get_request_id(req).unwrap_or([0u8; 32]);

        // Parse identity key
        let identity_key = read_identity_key(&identity_key_hex)?;

        // Parse message type
        let message_type = MessageType::from_str(&message_type_str).ok_or_else(|| {
            AuthCloudflareError::InvalidAuthentication(format!(
                "Invalid message type: {}",
                message_type_str
            ))
        })?;

        // Build base message
        let mut msg = AuthMessage::new(message_type, identity_key);
        msg.version = version;
        msg.nonce = nonce;
        msg.initial_nonce = initial_nonce;
        msg.your_nonce = your_nonce;

        // Parse signature
        if let Some(sig) = sig_str {
            msg.signature = hex::decode(&sig).or_else(|_| from_base64(&sig)).ok();
        }

        // Parse requested certificates
        if let Some(json) = certs_json {
            msg.requested_certificates = serde_json::from_str(&json).ok();
        }

        // Handle body based on message type
        let raw_body_bytes;
        if message_type == MessageType::General {
            // For general messages, build payload from HTTP request;
            // the raw body bytes pass through to handlers.

            let search = full_url
                .query()
                .map(|q| format!("?{}", q))
                .unwrap_or_default();

            // Build payload with HTTP metadata
            if digest_only {
                digests = Self::request_digests(
                    &request_id,
                    &method,
                    full_url.path(),
                    &search,
                    req.headers(),
                    body.bytes(),
                )?;
            } else {
                // The headers the request signs: bsv-rs's list
                // (`signable_request_headers`), a signed name given twice
                // refused as the request reader refuses it.
                let signable_headers = signable_request_headers(req.headers())
                    .map_err(|e| AuthCloudflareError::InvalidAuthentication(e.to_string()))?;
                let payload = build_request_payload(
                    &request_id,
                    &method,
                    full_url.path(),
                    &search,
                    &signable_headers,
                    body.bytes(),
                );
                msg.payload = Some(payload);
            }
            raw_body_bytes = Some(body);
        } else {
            // For handshake messages, body is JSON (not passed through)
            raw_body_bytes = None;

            let body_text = body_text(body.bytes());

            if !body_text.is_empty() {
                // Parse as JSON and merge fields
                if let Ok(json_msg) = serde_json::from_str::<AuthMessage>(&body_text) {
                    // Merge fields from JSON body
                    if json_msg.nonce.is_some() {
                        msg.nonce = json_msg.nonce;
                    }
                    if json_msg.initial_nonce.is_some() {
                        msg.initial_nonce = json_msg.initial_nonce;
                    }
                    if json_msg.your_nonce.is_some() {
                        msg.your_nonce = json_msg.your_nonce;
                    }
                    if json_msg.signature.is_some() {
                        msg.signature = json_msg.signature;
                    }
                    if json_msg.certificates.is_some() {
                        msg.certificates = json_msg.certificates;
                    }
                    if json_msg.requested_certificates.is_some() {
                        msg.requested_certificates = json_msg.requested_certificates;
                    }
                }
            }
        }

        Ok((msg, raw_body_bytes, digests))
    }

    /// The digests of the signed frame a general request may carry, from
    /// the request's own method, path, query, headers and body: each a form
    /// the door verifies the message's signature against, in order. A
    /// signed header name given twice is `InvalidAuthentication`, in the
    /// words of bsv-rs's request reader.
    pub(crate) fn request_digests<I, K, V>(
        request_id: &[u8; 32],
        method: &str,
        path: &str,
        search: &str,
        headers: I,
        body: &[u8],
    ) -> Result<Vec<[u8; 32]>>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let headers: Vec<(String, String)> = headers
            .into_iter()
            .map(|(key, value)| (key.as_ref().to_string(), value.as_ref().to_string()))
            .collect();
        let mut forms =
            signable_request_header_forms(headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .map_err(|e| AuthCloudflareError::InvalidAuthentication(e.to_string()))?;
        // The second form (a multipart content type by its media type alone)
        // is read only for a body that opens with the boundary the content
        // type names; otherwise the request is judged by the first alone.
        let opens_with_boundary = headers.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("content-type")
                && crate::middleware::multipart::opens_with_boundary(value, body)
        });
        if !opens_with_boundary {
            forms.truncate(1);
        }
        Ok(forms
            .iter()
            .map(|signable| {
                request_payload_digest(request_id, method, path, search, signable, body)
            })
            .collect())
    }

    /// Builds response headers from an AuthMessage
    /// (`bsv_middleware_core::brc104::message_to_headers`).
    pub fn message_to_headers(message: &AuthMessage) -> Vec<(String, String)> {
        message_to_headers(message)
    }

    /// Creates Worker response headers from a list of header pairs.
    pub fn create_headers(pairs: &[(String, String)]) -> Headers {
        let headers = Headers::new();
        for (key, value) in pairs {
            let _ = headers.set(key, value);
        }
        headers
    }
}

/// Reads the `x-bsv-auth-identity-key` header in the reference's one form
/// (bsv-blockchain/ts-stack `57c5f130`,
/// `packages/middleware/auth-express-middleware/src/index.ts`,
/// `isCompressedPublicKey`): `02` or `03` and the x coordinate as 64 hex
/// digits, either case, of a point on the curve written as the key writes
/// itself. Every other text is refused as the door's malformed message.
pub(crate) fn read_identity_key(value: &str) -> Result<PublicKey> {
    let invalid = || {
        AuthCloudflareError::InvalidAuthentication(
            "Invalid identity key: a compressed public key (02 or 03 and 64 hex digits) is required"
                .into(),
        )
    };
    let bytes = value.as_bytes();
    if bytes.len() != 66
        || !(value.starts_with("02") || value.starts_with("03"))
        || !bytes.iter().all(u8::is_ascii_hexdigit)
    {
        return Err(invalid());
    }
    let key = PublicKey::from_hex(value).map_err(|_| invalid())?;
    if key.to_hex() != value.to_ascii_lowercase() {
        return Err(invalid());
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_middleware_core::brc104::{build_request_payload, write_varint};

    /// The identity-key header is read in the reference's one form: `02` or
    /// `03` and the x coordinate as 64 hex digits, a point on the curve
    /// written as the key writes itself (either case). A hybrid (`06`,
    /// `07`), an uncompressed (`04`), an odd-length or an x at or past the
    /// field prime is refused before any session is asked, though the
    /// library's lenient reader takes each of them.
    #[test]
    fn the_identity_key_header_is_read_in_the_compressed_form_alone() {
        let key = PublicKey::from_private_key(
            &bsv_sdk::primitives::PrivateKey::from_hex(&format!("{:064x}", 7)).unwrap(),
        );
        let compressed = key.to_hex();
        assert_eq!(read_identity_key(&compressed).unwrap().to_hex(), compressed);
        assert_eq!(
            read_identity_key(&compressed.to_uppercase())
                .unwrap()
                .to_hex(),
            compressed
        );
        let uncompressed = key.to_hex_uncompressed();
        let hybrid = format!(
            "{}{}",
            if key.y_is_even() { "06" } else { "07" },
            &uncompressed[2..]
        );
        // An x past the prime: a small x on the curve, written plus p.
        let small = (1u32..=0x3d0)
            .find(|x| PublicKey::from_hex(&format!("02{x:064x}")).is_ok())
            .expect("a small x on the curve");
        let past_p = format!(
            "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffe{:08x}",
            0xffff_fc2f_u32 + small
        );
        for lenient in [&uncompressed, &hybrid, &past_p] {
            assert!(PublicKey::from_hex(lenient).is_ok(), "{lenient}");
        }
        let odd = compressed[1..].to_string();
        for refused in [
            uncompressed.as_str(),
            hybrid.as_str(),
            past_p.as_str(),
            &compressed[..65],
            odd.as_str(),
            "",
            "02aa",
        ] {
            assert!(
                matches!(
                    read_identity_key(refused),
                    Err(AuthCloudflareError::InvalidAuthentication(_))
                ),
                "{refused}"
            );
        }
    }

    // ===========================================
    // Varint encoding tests
    // ===========================================

    #[test]
    fn test_varint_zero() {
        assert_eq!(write_varint(0), vec![0x00]);
    }

    #[test]
    fn test_varint_single_byte_small() {
        assert_eq!(write_varint(1), vec![0x01]);
        assert_eq!(write_varint(100), vec![100]);
        assert_eq!(write_varint(252), vec![252]);
    }

    #[test]
    fn test_varint_boundary_252() {
        // 252 should still be single byte
        assert_eq!(write_varint(252), vec![252]);
    }

    #[test]
    fn test_varint_two_byte() {
        // 253 is the boundary for 2-byte encoding
        assert_eq!(write_varint(253), vec![0xFD, 253, 0]);
        assert_eq!(write_varint(256), vec![0xFD, 0, 1]);
        assert_eq!(write_varint(0xFFFF), vec![0xFD, 0xFF, 0xFF]);
    }

    #[test]
    fn test_varint_four_byte() {
        // 0x10000 is the boundary for 4-byte encoding
        assert_eq!(write_varint(0x10000), vec![0xFE, 0, 0, 1, 0]);
        assert_eq!(
            write_varint(0xFFFFFFFF_i64),
            vec![0xFE, 0xFF, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn test_varint_eight_byte() {
        // Values >= 0x100000000 use 8-byte encoding
        let result = write_varint(0x100000000_i64);
        assert_eq!(result.len(), 9);
        assert_eq!(result[0], 0xFF);
        assert_eq!(result[1..], [0, 0, 0, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn test_varint_negative_is_empty_marker() {
        // -1 means "empty/missing" in the protocol
        let result = write_varint(-1);
        assert_eq!(result.len(), 9);
        assert!(result.iter().all(|&b| b == 0xFF));
    }

    // ===========================================
    // Response payload serialization tests
    // ===========================================

    #[test]
    fn test_response_payload_empty_body() {
        let response_data = HttpResponseData {
            request_id: [0u8; 32],
            status: 200,
            headers: vec![],
            body: vec![],
        };
        let payload = response_data.to_payload();

        // 32 bytes request_id + varint(200) + varint(0) headers + varint(-1) empty body
        assert!(payload.len() > 32);

        // First 32 bytes are request_id
        assert_eq!(&payload[0..32], &[0u8; 32]);

        // Status 200 as varint: 0xFD, 200, 0 (since 200 < 253, it's single byte)
        assert_eq!(payload[32], 200);

        // Headers count: 0
        assert_eq!(payload[33], 0);

        // Body: empty marker (-1) = 9 bytes of 0xFF
        assert_eq!(&payload[34..43], &[0xFF; 9]);
    }

    #[test]
    fn test_response_payload_with_body() {
        let body = b"Hello, World!";
        let response_data = HttpResponseData {
            request_id: [1u8; 32],
            status: 200,
            headers: vec![],
            body: body.to_vec(),
        };
        let payload = response_data.to_payload();

        // First 32 bytes are request_id
        assert_eq!(&payload[0..32], &[1u8; 32]);

        // Status: 200 (single byte varint)
        assert_eq!(payload[32], 200);

        // Headers count: 0
        assert_eq!(payload[33], 0);

        // Body length: 13 (single byte varint)
        assert_eq!(payload[34], 13);

        // Body content
        assert_eq!(&payload[35..48], body);
    }

    #[test]
    fn test_response_payload_with_headers() {
        let response_data = HttpResponseData {
            request_id: [0u8; 32],
            status: 404,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: vec![],
        };
        let payload = response_data.to_payload();

        // Verify request_id
        assert_eq!(&payload[0..32], &[0u8; 32]);

        // Status: 404 is > 253 so it's 0xFD + 2 bytes LE
        assert_eq!(payload[32], 0xFD);
        assert_eq!(payload[33], 0x94); // 404 & 0xFF = 148 = 0x94
        assert_eq!(payload[34], 0x01); // 404 >> 8 = 1

        // Headers count: 1
        assert_eq!(payload[35], 1);

        // Key: "content-type" (12 bytes)
        assert_eq!(payload[36], 12);
        assert_eq!(&payload[37..49], b"content-type");

        // Value: "application/json" (16 bytes)
        assert_eq!(payload[49], 16);
        assert_eq!(&payload[50..66], b"application/json");
    }

    #[test]
    fn test_response_payload_status_codes() {
        // Test various status codes encode correctly
        for status in [200u16, 201, 204, 400, 401, 402, 404, 500] {
            let response_data = HttpResponseData {
                request_id: [0u8; 32],
                status,
                headers: vec![],
                body: vec![],
            };
            let payload = response_data.to_payload();
            // Should produce valid payload for any status code
            assert!(payload.len() >= 32 + 1 + 1 + 9); // min: request_id + status + headers + body
        }
    }

    // ===========================================
    // Request payload serialization tests
    // ===========================================

    #[test]
    fn test_request_payload_get_request() {
        let request_id = [42u8; 32];
        let payload = build_request_payload(&request_id, "GET", "/api/data", "", &[], &[]);

        // Check request_id
        assert_eq!(&payload[0..32], &[42u8; 32]);

        // Check method: "GET" = 3 bytes
        assert_eq!(payload[32], 3); // length varint
        assert_eq!(&payload[33..36], b"GET");

        // Check path: "/api/data" = 9 bytes
        assert_eq!(payload[36], 9);
        assert_eq!(&payload[37..46], b"/api/data");

        // Check search: empty = varint(-1)
        assert_eq!(&payload[46..55], &[0xFF; 9]);
    }

    #[test]
    fn test_request_payload_post_with_body() {
        let request_id = [0u8; 32];
        let body = b"{\"key\":\"value\"}";
        let payload = build_request_payload(&request_id, "POST", "/api/create", "", &[], body);

        // Should contain the body
        assert!(payload.len() > 32 + 4 + 11); // request_id + method + path min
                                              // Body should be in the payload (not as -1 empty marker)
        let payload_str = String::from_utf8_lossy(&payload);
        assert!(payload_str.contains("key"));
    }

    #[test]
    fn test_request_payload_with_query_params() {
        let request_id = [0u8; 32];
        let payload =
            build_request_payload(&request_id, "GET", "/search", "?q=test&page=1", &[], &[]);

        // Verify search string is included (not -1 empty marker)
        let payload_str = String::from_utf8_lossy(&payload);
        assert!(payload_str.contains("q=test"));
    }

    #[test]
    fn test_request_payload_with_headers() {
        let request_id = [0u8; 32];
        let headers = vec![
            ("x-bsv-test".to_string(), "value1".to_string()),
            ("authorization".to_string(), "Bearer token".to_string()),
        ];
        let payload = build_request_payload(&request_id, "GET", "/api", "", &headers, &[]);

        let payload_str = String::from_utf8_lossy(&payload);
        assert!(payload_str.contains("x-bsv-test"));
        assert!(payload_str.contains("value1"));
        assert!(payload_str.contains("authorization"));
    }

    // ===========================================
    // message_to_headers tests
    // ===========================================

    #[test]
    fn test_message_to_headers_initial_response() {
        let pk = bsv_sdk::primitives::PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let identity_key = pk.public_key();

        let mut msg = AuthMessage::new(MessageType::InitialResponse, identity_key.clone());
        msg.nonce = Some("server-nonce".to_string());
        msg.initial_nonce = Some("server-nonce".to_string());
        msg.your_nonce = Some("client-nonce".to_string());
        msg.signature = Some(vec![0xDE, 0xAD, 0xBE, 0xEF]);

        let headers = CloudflareTransport::message_to_headers(&msg);

        // Should include version, identity_key, message_type, nonce, initial_nonce, your_nonce, signature
        let header_map: std::collections::HashMap<&str, &str> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        assert_eq!(header_map[auth_headers::VERSION], AUTH_VERSION);
        assert_eq!(
            header_map[auth_headers::IDENTITY_KEY],
            identity_key.to_hex()
        );
        assert_eq!(header_map[auth_headers::MESSAGE_TYPE], "initialResponse");
        assert_eq!(header_map[auth_headers::NONCE], "server-nonce");
        assert_eq!(header_map[auth_headers::INITIAL_NONCE], "server-nonce");
        assert_eq!(header_map[auth_headers::YOUR_NONCE], "client-nonce");
        assert_eq!(header_map[auth_headers::SIGNATURE], "deadbeef");
    }

    #[test]
    fn test_message_to_headers_general() {
        let pk = bsv_sdk::primitives::PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let identity_key = pk.public_key();

        let msg = AuthMessage::new(MessageType::General, identity_key);
        let headers = CloudflareTransport::message_to_headers(&msg);

        let header_map: std::collections::HashMap<&str, &str> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        assert_eq!(header_map[auth_headers::MESSAGE_TYPE], "general");
        // Nonce/your_nonce should not be present since they're None
        assert!(!header_map.contains_key(auth_headers::NONCE));
        assert!(!header_map.contains_key(auth_headers::YOUR_NONCE));
    }

    #[test]
    fn test_message_to_headers_excludes_none_fields() {
        let pk = bsv_sdk::primitives::PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let msg = AuthMessage::new(MessageType::General, pk.public_key());
        let headers = CloudflareTransport::message_to_headers(&msg);

        // Only version, identity_key, message_type should be present
        assert_eq!(headers.len(), 3);
    }

    // ===========================================
    // Header constant tests
    // ===========================================

    #[test]
    fn test_auth_header_constants() {
        // Verify header names match BRC-104 spec exactly
        assert_eq!(auth_headers::VERSION, "x-bsv-auth-version");
        assert_eq!(auth_headers::IDENTITY_KEY, "x-bsv-auth-identity-key");
        assert_eq!(auth_headers::NONCE, "x-bsv-auth-nonce");
        assert_eq!(auth_headers::INITIAL_NONCE, "x-bsv-auth-initial-nonce");
        assert_eq!(auth_headers::YOUR_NONCE, "x-bsv-auth-your-nonce");
        assert_eq!(auth_headers::SIGNATURE, "x-bsv-auth-signature");
        assert_eq!(auth_headers::MESSAGE_TYPE, "x-bsv-auth-message-type");
        assert_eq!(auth_headers::REQUEST_ID, "x-bsv-auth-request-id");
        assert_eq!(
            auth_headers::REQUESTED_CERTIFICATES,
            "x-bsv-auth-requested-certificates"
        );
    }

    // ===========================================
    // HttpRequestData tests
    // ===========================================

    #[test]
    fn test_http_request_data_url() {
        let data = HttpRequestData {
            request_id: [0u8; 32],
            method: "GET".to_string(),
            path: "/api/data".to_string(),
            search: "?page=1".to_string(),
            headers: vec![],
            body: vec![],
        };
        assert_eq!(data.url(), "/api/data?page=1");
    }

    #[test]
    fn test_http_request_data_url_no_search() {
        let data = HttpRequestData {
            request_id: [0u8; 32],
            method: "GET".to_string(),
            path: "/api/data".to_string(),
            search: "".to_string(),
            headers: vec![],
            body: vec![],
        };
        assert_eq!(data.url(), "/api/data");
    }
}

/// [`read_bounded`] with a deadline that never fires and a clock at zero,
/// for the tests that are not about the deadline.
#[cfg(test)]
pub(crate) async fn read_untimed<S, E, F>(
    ledger: &'static BodyLedger,
    content_length: Option<&str>,
    bounds: BodyBounds,
    open: F,
) -> Result<BodyRead>
where
    F: FnOnce() -> Result<Option<S>>,
    S: Stream<Item = std::result::Result<Vec<u8>, E>>,
    E: std::fmt::Display,
{
    read_bounded(
        ledger,
        content_length,
        bounds,
        futures::future::pending(),
        || 0,
        open,
    )
    .await
}

/// The ONE bounded reader, driven natively over small figures: what it reads,
/// where it stops, what it pulls, and the count it keeps.
#[cfg(test)]
mod body_bound_tests {
    use super::*;
    use futures::executor::block_on;
    use futures::stream;
    use std::cell::Cell;
    use std::rc::Rc;

    const FIGURE: u64 = 1024;
    const PLENTY: u64 = 1 << 20;
    /// A host's figures: the bound and a total well above it.
    const BOUNDS: BodyBounds = BodyBounds::new(FIGURE, PLENTY);

    /// A count of its own, so the tests never share one.
    fn ledger() -> &'static BodyLedger {
        Box::leak(Box::new(BodyLedger::new()))
    }

    /// `body` in chunks of `size`, adding each chunk's bytes to `pulled` as
    /// the reader pulls it.
    fn chunks(
        body: &[u8],
        size: usize,
        pulled: Rc<Cell<usize>>,
    ) -> impl Stream<Item = std::result::Result<Vec<u8>, String>> {
        let parts: Vec<Vec<u8>> = body.chunks(size).map(<[u8]>::to_vec).collect();
        stream::iter(parts).map(move |chunk| {
            pulled.set(pulled.get() + chunk.len());
            Ok(chunk)
        })
    }

    fn body_of(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn exactly_the_figure_is_read_and_handed_over_unchanged() {
        let body = body_of(FIGURE as usize);
        for size in [1, 7, 512, 1024, 4096] {
            for declared in [None, Some("1024")] {
                let count = ledger();
                let pulled = Rc::new(Cell::new(0));
                let read = block_on(read_untimed(count, declared, BOUNDS, || {
                    Ok(Some(chunks(&body, size, pulled.clone())))
                }))
                .unwrap()
                .unwrap();
                assert!(read.capacity() <= FIGURE as usize + 1);
                assert_eq!(count.held(), read.len() as u64, "charged as it arrived");
                assert_eq!(read.into_vec(), body, "chunks of {size}");
                assert_eq!(pulled.get(), body.len());
                assert_eq!(count.held(), 0, "handed over: released");
            }
        }
    }

    #[test]
    fn one_byte_over_is_refused_after_at_most_the_figure_plus_one_pulled() {
        let body = body_of(FIGURE as usize + 1);
        let refusal = BodyRefusal::TooLarge {
            size: None,
            budget: FIGURE,
        };
        let count = ledger();
        let pulled = Rc::new(Cell::new(0));
        let read = block_on(read_untimed(count, None, BOUNDS, || {
            Ok(Some(chunks(&body, 1, pulled.clone())))
        }))
        .unwrap();
        assert_eq!(read.unwrap_err(), refusal);
        assert_eq!(pulled.get(), FIGURE as usize + 1);
        assert_eq!(count.held(), 0);
        // Larger chunks: nothing is pulled after the chunk that crosses.
        let longer = body_of(4 * FIGURE as usize);
        for size in [7, 100, 1000, 1025, 5000] {
            let count = ledger();
            let pulled = Rc::new(Cell::new(0));
            let read = block_on(read_untimed(count, None, BOUNDS, || {
                Ok(Some(chunks(&longer, size, pulled.clone())))
            }))
            .unwrap();
            assert_eq!(read.unwrap_err(), refusal, "chunks of {size}");
            let crossing = (FIGURE as usize + 1).div_ceil(size) * size;
            assert_eq!(pulled.get(), crossing.min(longer.len()), "chunks of {size}");
            assert_eq!(count.held(), 0);
        }
    }

    #[test]
    fn a_declared_length_over_the_figure_is_refused_with_nothing_read() {
        let count = ledger();
        let opened = Cell::new(false);
        let read = block_on(read_untimed(count, Some("1025"), BOUNDS, || {
            opened.set(true);
            Ok(Some(chunks(&body_of(1025), 1, Rc::default())))
        }))
        .unwrap();
        assert_eq!(
            read.unwrap_err(),
            BodyRefusal::TooLarge {
                size: Some(1025),
                budget: FIGURE
            }
        );
        assert!(!opened.get(), "the body was never opened");
        assert_eq!(count.held(), 0);
    }

    #[test]
    fn a_chunk_that_would_pass_the_total_ends_the_read_with_503_and_gives_its_charge_back() {
        let count = ledger();
        let total = 2000;
        let earlier = block_on(read_untimed(
            count,
            Some("1000"),
            BodyBounds::new(FIGURE, total),
            || Ok(Some(chunks(&body_of(1000), 64, Rc::default()))),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(count.held(), 1000);
        // 15 chunks of 64 fit (1,960 held), the 16th (41 bytes) would pass.
        let pulled = Rc::new(Cell::new(0));
        let refused = block_on(read_untimed(
            count,
            Some("1001"),
            BodyBounds::new(FIGURE, total),
            || Ok(Some(chunks(&body_of(1001), 64, pulled.clone()))),
        ))
        .unwrap()
        .unwrap_err();
        assert_eq!(
            refused,
            BodyRefusal::BodiesFull {
                held: 1960,
                total: 2000
            }
        );
        assert_eq!(refused.status(), 503);
        assert_eq!(refused.retry_after_seconds(), Some(2));
        assert_eq!(pulled.get(), 1001, "no chunk after the one refused");
        assert_eq!(count.held(), 1000, "the refused body's charge given back");
        drop(earlier);
        let later = block_on(read_untimed(
            count,
            Some("1001"),
            BodyBounds::new(FIGURE, total),
            || Ok(Some(chunks(&body_of(1001), 64, Rc::default()))),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(later.bytes(), &body_of(1001)[..]);
        drop(later);
        assert_eq!(count.held(), 0);
    }

    #[test]
    fn the_count_is_released_on_success_refusal_error_and_a_dropped_read() {
        // Success: handed over.
        let count = ledger();
        let read = block_on(read_untimed(count, None, BOUNDS, || {
            Ok(Some(chunks(&body_of(300), 50, Rc::default())))
        }))
        .unwrap()
        .unwrap();
        assert!(count.held() >= 300);
        let _bytes = read.into_vec();
        assert_eq!(count.held(), 0);
        // A refusal.
        let read = block_on(read_untimed(count, None, BOUNDS, || {
            Ok(Some(chunks(&body_of(2000), 50, Rc::default())))
        }))
        .unwrap();
        assert!(read.is_err());
        assert_eq!(count.held(), 0);
        // An error from the body's stream: a transport fault.
        let failing = stream::iter(vec![
            Ok(vec![1u8; 100]),
            Err("the stream failed".to_string()),
        ]);
        let read = block_on(read_untimed(count, Some("200"), BOUNDS, || {
            Ok(Some(failing))
        }));
        assert!(
            matches!(read, Err(AuthCloudflareError::TransportError(m)) if m == "the stream failed")
        );
        assert_eq!(count.held(), 0);
        // An error opening the body.
        let read = block_on(read_untimed(count, Some("200"), BOUNDS, || {
            Err::<Option<stream::Empty<std::result::Result<Vec<u8>, String>>>, _>(
                AuthCloudflareError::TransportError("Body has already been read".into()),
            )
        }));
        assert!(read.is_err());
        assert_eq!(count.held(), 0);
        // A read dropped part way (the request went away): one chunk, then
        // nothing more arrives; the future is polled once and dropped.
        let stalled = stream::iter(vec![Ok::<_, String>(vec![1u8; 100])]).chain(stream::pending());
        let mut reading = Box::pin(read_untimed(count, Some("500"), BOUNDS, || {
            Ok(Some(stalled))
        }));
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(std::future::Future::poll(reading.as_mut(), &mut cx).is_pending());
        assert_eq!(
            count.held(),
            100,
            "the bytes that arrived, not the declared 500"
        );
        drop(reading);
        assert_eq!(count.held(), 0);
    }

    /// Poll a read once, as the runtime would when something arrives.
    fn poll_once<F: Future>(read: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        let waker = futures::task::noop_waker();
        read.poll(&mut std::task::Context::from_waker(&waker))
    }

    type Chunks = futures::channel::mpsc::UnboundedSender<std::result::Result<Vec<u8>, String>>;
    type Arriving = futures::channel::mpsc::UnboundedReceiver<std::result::Result<Vec<u8>, String>>;

    /// A body the test feeds chunk by chunk, and ends by dropping the sender.
    fn arriving() -> (Chunks, Arriving) {
        futures::channel::mpsc::unbounded()
    }

    /// A deadline the test fires, and a clock the test sets.
    fn deadline() -> (
        futures::channel::oneshot::Sender<()>,
        impl Future<Output = ()>,
    ) {
        let (fire, fired) = futures::channel::oneshot::channel::<()>();
        (fire, futures::FutureExt::map(fired, |_| ()))
    }

    #[test]
    fn a_declared_length_within_the_figure_charges_nothing_at_admission() {
        let count = ledger();
        let (send, body) = arriving();
        let mut reading = Box::pin(read_untimed(count, Some("1024"), BOUNDS, || Ok(Some(body))));
        assert!(poll_once(reading.as_mut()).is_pending());
        assert_eq!(count.held(), 0, "admitted at the figure, nothing charged");
        send.unbounded_send(Ok(vec![1u8; 100])).unwrap();
        assert!(poll_once(reading.as_mut()).is_pending());
        assert_eq!(count.held(), 100, "charged as it arrives");
        drop(send);
        let read = match poll_once(reading.as_mut()) {
            std::task::Poll::Ready(read) => read.unwrap(),
            std::task::Poll::Pending => panic!("the body ended"),
        };
        assert_eq!(read.expect("served").into_vec(), vec![1u8; 100]);
        drop(reading);
        assert_eq!(count.held(), 0);
    }

    #[test]
    fn bodies_that_declare_the_figure_and_send_nothing_do_not_stop_another_body() {
        let count = ledger();
        let bounds = BodyBounds::new(FIGURE, 2 * FIGURE);
        let mut silent = Vec::new();
        let mut senders = Vec::new();
        for _ in 0..3 {
            let (send, body) = arriving();
            let mut reading =
                Box::pin(read_untimed(count, Some("1024"), bounds, || Ok(Some(body))));
            assert!(poll_once(reading.as_mut()).is_pending());
            silent.push(reading);
            senders.push(send);
        }
        assert_eq!(
            count.held(),
            0,
            "three declared the figure, none sent a byte"
        );
        let body = body_of(FIGURE as usize);
        let served = block_on(read_untimed(count, Some("1024"), bounds, || {
            Ok(Some(chunks(&body, 256, Rc::default())))
        }))
        .unwrap()
        .expect("read and served while the three are open");
        assert_eq!(served.into_vec(), body);
        assert_eq!(count.held(), 0);
        drop(silent);
        drop(senders);
        assert_eq!(count.held(), 0);
    }

    #[test]
    fn a_body_that_stops_arriving_is_ended_at_the_deadline_with_its_charge_given_back() {
        let count = ledger();
        let bounds = BOUNDS.with_body_deadline(std::time::Duration::from_millis(250));
        let clock = Cell::new(1_000u64);
        let (fire, at_deadline) = deadline();
        let (send, body) = arriving();
        let mut reading = Box::pin(read_bounded(
            count,
            Some("500"),
            bounds,
            at_deadline,
            || clock.get(),
            || Ok(Some(body)),
        ));
        // The read starts at 1,000; chunks keep arriving, and the deadline
        // covers the whole read, not each chunk.
        assert!(poll_once(reading.as_mut()).is_pending());
        for at in [1_050, 1_150] {
            clock.set(at);
            send.unbounded_send(Ok(vec![2u8; 50])).unwrap();
            assert!(poll_once(reading.as_mut()).is_pending());
        }
        assert_eq!(count.held(), 100);
        clock.set(1_250);
        fire.send(()).unwrap();
        let refused = match poll_once(reading.as_mut()) {
            std::task::Poll::Ready(read) => read.unwrap().unwrap_err(),
            std::task::Poll::Pending => panic!("ended at the deadline"),
        };
        assert_eq!(
            refused,
            BodyRefusal::TimedOut {
                held: 100,
                waited_ms: 250,
                deadline_ms: 250
            }
        );
        assert_eq!(count.held(), 0, "its charge given back");
        assert_eq!(refused.status(), 408);
        assert_eq!(
            refused.to_json().to_string(),
            r#"{"code":"ERR_AUTH_BODY_TIMEOUT","description":"This request's body did not arrive within 0.25 seconds, the longest this host waits for one: a bound of this host."}"#
        );
        assert_eq!(
            refused.log_line(),
            "auth.body_refused code=ERR_AUTH_BODY_TIMEOUT held=100 waited=250"
        );
        drop(send);
    }

    #[test]
    fn a_body_that_completes_just_inside_the_deadline_is_served() {
        let count = ledger();
        let bounds = BOUNDS.with_body_deadline(std::time::Duration::from_millis(250));
        let (fire, at_deadline) = deadline();
        let (send, body) = arriving();
        let mut reading = Box::pin(read_bounded(
            count,
            None,
            bounds,
            at_deadline,
            || 0,
            || Ok(Some(body)),
        ));
        assert!(poll_once(reading.as_mut()).is_pending());
        let whole = body_of(600);
        for part in whole.chunks(200) {
            send.unbounded_send(Ok(part.to_vec())).unwrap();
        }
        // The body's end arrives, and the deadline fires, before the read is
        // next polled: the body had ended inside the deadline.
        drop(send);
        fire.send(()).unwrap();
        let read = match poll_once(reading.as_mut()) {
            std::task::Poll::Ready(read) => read.unwrap().expect("served"),
            std::task::Poll::Pending => panic!("the body ended"),
        };
        assert_eq!(count.held(), 600);
        assert_eq!(read.into_vec(), whole);
        assert_eq!(count.held(), 0);
    }

    #[test]
    fn a_request_with_no_body_reads_as_an_empty_body() {
        let count = ledger();
        let read = block_on(read_untimed(count, None, BOUNDS, || {
            Ok(None::<stream::Empty<std::result::Result<Vec<u8>, String>>>)
        }))
        .unwrap()
        .unwrap();
        assert!(read.is_empty());
        drop(read);
        assert_eq!(count.held(), 0);
    }

    #[test]
    fn body_text_decodes_as_request_text_does() {
        assert_eq!(body_text(b"{\"a\":1}"), "{\"a\":1}");
        assert_eq!(body_text(b"\xEF\xBB\xBF{}"), "{}");
        assert_eq!(body_text(b"a\xFFb"), "a\u{FFFD}b");
        assert_eq!(body_text(b""), "");
    }

    /// The transport's public readers go through the same reader, at the
    /// default figures, before the message is built.
    #[test]
    fn the_transport_reads_through_the_one_reader() {
        let whole = include_str!("cloudflare.rs");
        let src = &whole[..whole.find("#[cfg(test)]").unwrap()];
        let flat: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(!flat.contains(".bytes().await"), "no whole-body read");
        assert!(!flat.contains(".text().await"), "no whole-text read");
        for name in [
            "pub async fn extract_auth_message(",
            "pub async fn extract_auth_message_digest(",
            "pub async fn extract_auth_message_digests(",
        ] {
            let from = &src[src.find(name).unwrap()..];
            let body = &from[..from.find("\n    }\n").unwrap()];
            let read = body
                .find("Self::read_body_at_defaults(req).await?")
                .expect(name);
            let build = body.find("Self::message_from_body(").expect(name);
            assert!(read < build, "{name}: the read comes first");
        }
        assert!(src.contains("Self::read_body(req, BodyBounds::default())"));
        assert_eq!(src.matches("BoundedBody::admit(").count(), 1, "one reader");
        assert_eq!(src.matches("req.stream()").count(), 1, "one stream taken");
    }
}
