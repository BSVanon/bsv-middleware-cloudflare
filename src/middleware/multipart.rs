//! Multipart form-data payment transport for BRC-29.
//!
//! When a BSV payment transaction is above the x402 helper's 8,192-byte payment JSON threshold,
//! the client sends it as a `multipart/form-data` body part instead. This module
//! provides [`prepare_multipart_payment`] which agents call after auth verification
//! and before payment processing.
//!
//! The multipart body contains two named parts:
//! - `x-bsv-payment`: payment JSON (same format as the header value)
//! - `body`: the original request payload with its own Content-Type
//!
//! Auth verification is unaffected: it operates on the raw multipart body bytes
//! before this extraction happens.

use crate::error::{AuthCloudflareError, Result};
use worker::Request;

/// A parsed multipart body part.
struct MultipartPart {
    #[allow(dead_code)]
    content_type: Option<String>,
    bytes: Vec<u8>,
}

/// Authenticated payload and an optional payment retaining the original body.
pub struct MultipartPayment {
    /// The handler's payload. Non-multipart requests return their body here.
    pub body: Vec<u8>,
    /// Payment JSON held by span in the original authenticated body.
    pub payment: Option<PaymentPart>,
}

/// One owned multipart body and the transaction's base64 span, without a BEEF copy.
pub struct PaymentPart {
    bytes: Vec<u8>,
    transaction_span: std::ops::Range<usize>,
    prefix: String,
    suffix: String,
}

impl PaymentPart {
    /// BRC-29 derivation prefix.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }
    /// BRC-29 derivation suffix.
    pub fn suffix(&self) -> &str {
        &self.suffix
    }
    /// Borrow the transaction's base64 bytes exactly as received in the payment
    /// JSON. Decode these BEEF bytes for internalization after verification.
    /// This slice borrows the original authenticated body without copying.
    pub fn encoded_transaction(&self) -> &[u8] {
        &self.bytes[self.transaction_span.clone()]
    }
    /// Decode bounded chunks directly into the reader, never a whole decoded BEEF.
    ///
    /// This source is the payment part alone: a verifying door counts its
    /// decoded bytes as it pulls them and reads no further than its figure
    /// ([`DEFAULT_PAYMENT_BYTES_LIMIT`](crate::DEFAULT_PAYMENT_BYTES_LIMIT)
    /// unless the host names another) plus one byte; the request's other
    /// parts keep whatever the host allows. At the default figure the source
    /// hands out exactly the figure's bytes and then one byte, so a door
    /// reading it pulls at most the figure plus one byte of the payment.
    pub fn transaction(&self) -> PaymentTransaction<'_> {
        PaymentTransaction {
            encoded: self.encoded_transaction(),
            decoded: Vec::new(),
            handed: 0,
        }
    }
}

/// Base64 source borrowed from an authenticated payment part.
pub struct PaymentTransaction<'a> {
    encoded: &'a [u8],
    /// Decoded bytes not yet handed out: at most one group of 4,096
    /// characters' worth (3,072 bytes).
    decoded: Vec<u8>,
    /// Decoded bytes handed out so far.
    handed: usize,
}

/// Characters of base64 decoded at a time: 3,072 bytes.
const BASE64_GROUP: usize = 4096;

impl bsv_middleware_core::AsyncByteSource for PaymentTransaction<'_> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        use base64::Engine;
        if self.decoded.is_empty() {
            if self.encoded.is_empty() {
                return Ok(None);
            }
            let n = self.encoded.len().min(BASE64_GROUP);
            self.decoded = base64::engine::general_purpose::STANDARD
                .decode(&self.encoded[..n])
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            self.encoded = &self.encoded[n..];
        }
        // The default figure falls on a chunk's end, and the byte past it is
        // a chunk of its own: a door at that figure pulls it and no more.
        let limit = crate::DEFAULT_PAYMENT_BYTES_LIMIT;
        let n = match self.handed {
            handed if handed < limit => self.decoded.len().min(limit - handed),
            handed if handed == limit => 1,
            _ => self.decoded.len(),
        };
        let rest = self.decoded.split_off(n);
        let chunk = std::mem::replace(&mut self.decoded, rest);
        self.handed += chunk.len();
        Ok(Some(chunk))
    }
}

/// Split after authentication. The original body moves into the payment part.
/// The x402 helper switches to this format above 8,192 bytes of payment JSON.
pub fn split_multipart_payment(req: &Request, body: Vec<u8>) -> Result<MultipartPayment> {
    let content_type = req
        .headers()
        .get("content-type")
        .map_err(|e| AuthCloudflareError::TransportError(e.to_string()))?
        .unwrap_or_default();
    split_content_type(&content_type, body)
}

fn malformed(message: impl Into<String>) -> AuthCloudflareError {
    AuthCloudflareError::MalformedPayment(message.into())
}

fn split_content_type(content_type: &str, bytes: Vec<u8>) -> Result<MultipartPayment> {
    if !content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("multipart/form-data")
    {
        return Ok(MultipartPayment {
            body: bytes,
            payment: None,
        });
    }
    let boundary = extract_boundary(content_type)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| malformed("multipart boundary missing"))?;
    let parts = multipart_spans(&bytes, &boundary)?;
    let mut payment_span = None;
    let mut body_span = None;
    for (name, span) in parts {
        let target = match name.as_str() {
            "x-bsv-payment" => &mut payment_span,
            "body" => &mut body_span,
            _ => return Err(malformed("unexpected multipart part")),
        };
        if target.replace(span).is_some() {
            return Err(malformed("duplicate multipart part"));
        }
    }
    let body = body_span.map(|s| bytes[s].to_vec()).unwrap_or_default();
    let span = payment_span.ok_or_else(|| malformed("x-bsv-payment part missing"))?;
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Fields<'a> {
        derivation_prefix: String,
        derivation_suffix: String,
        #[serde(borrow)]
        transaction: &'a str,
    }
    // Borrowed str rejects JSON escapes in transaction instead of allocating it.
    let fields: Fields<'_> = serde_json::from_slice(&bytes[span])
        .map_err(|e| malformed(format!("payment JSON: {e}")))?;
    let start = fields.transaction.as_ptr() as usize - bytes.as_ptr() as usize;
    let end = start + fields.transaction.len();
    // Validate before exposing a source: malformed payment bytes remain
    // payer-side at any figure a host names. Every group is checked, each
    // into one buffer of a group's decoded bytes, so the source's own decode
    // never meets a malformed group, however far a door reads.
    use base64::Engine;
    let encoded = fields.transaction.as_bytes();
    if !encoded.len().is_multiple_of(4) {
        return Err(malformed("invalid transaction base64 length"));
    }
    let mut group = [0u8; BASE64_GROUP / 4 * 3];
    for (i, chunk) in encoded.chunks(BASE64_GROUP).enumerate() {
        if i * BASE64_GROUP + chunk.len() < encoded.len() && chunk.contains(&b'=') {
            return Err(malformed("base64 padding before end"));
        }
        base64::engine::general_purpose::STANDARD
            .decode_slice(chunk, &mut group)
            .map_err(|e| malformed(format!("transaction base64: {e}")))?;
    }
    let prefix = fields.derivation_prefix;
    let suffix = fields.derivation_suffix;
    Ok(MultipartPayment {
        body,
        payment: Some(PaymentPart {
            bytes,
            transaction_span: start..end,
            prefix,
            suffix,
        }),
    })
}

fn multipart_spans(body: &[u8], boundary: &str) -> Result<Vec<(String, std::ops::Range<usize>)>> {
    let first = format!("--{boundary}\r\n");
    if !body.starts_with(first.as_bytes()) {
        return Err(malformed("initial multipart boundary missing"));
    }
    let marker = format!("\r\n--{boundary}");
    let mut pos = first.len();
    let mut parts = Vec::new();
    loop {
        let header_end = find_bytes(body, b"\r\n\r\n", pos)
            .ok_or_else(|| malformed("multipart headers truncated"))?;
        let headers = std::str::from_utf8(&body[pos..header_end])
            .map_err(|_| malformed("invalid multipart headers"))?;
        let name =
            extract_part_name(headers).ok_or_else(|| malformed("multipart part name missing"))?;
        let start = header_end + 4;
        let mut search = start;
        let next = loop {
            let next = find_bytes(body, marker.as_bytes(), search)
                .ok_or_else(|| malformed("multipart closing boundary missing"))?;
            let tail = next + marker.len();
            if body.get(tail..tail + 2) == Some(b"\r\n") || body.get(tail..tail + 2) == Some(b"--")
            {
                break next;
            }
            search = next + 1;
        };
        parts.push((name, start..next));
        let tail = next + marker.len();
        if body.get(tail..tail + 2) == Some(b"--") {
            if !matches!(&body[tail + 2..], b"" | b"\r\n") {
                return Err(malformed("bytes after closing multipart boundary"));
            }
            return Ok(parts);
        }
        pos = tail + 2;
    }
}

// ─── Public API ──────────────────────────────────────────────────────

/// Prepare payment extraction for a request that may use multipart transport.
///
/// If the request `Content-Type` is `multipart/form-data`:
/// 1. Parses the body to extract the `x-bsv-payment` part (payment JSON)
/// 2. Returns `(body_bytes, Some(payment_json))`: the clean payload and payment string
///
/// If the request is NOT multipart, returns `(body, None)`.
///
/// Call this after auth verification and before payment processing:
///
/// ```rust,ignore
/// let (auth_context, req, session, request_body) = match auth_result { ... };
/// let (request_body, multipart_payment) = prepare_multipart_payment(&req, request_body)?;
/// // Use multipart_payment.or_else(|| header read) for payment extraction
/// ```
#[deprecated(note = "use split_multipart_payment to retain one body and stream the transaction")]
pub fn prepare_multipart_payment(
    req: &Request,
    body: Vec<u8>,
) -> Result<(Vec<u8>, Option<String>)> {
    let content_type = req
        .headers()
        .get("content-type")
        .ok()
        .flatten()
        .unwrap_or_default();

    if !content_type.starts_with("multipart/form-data") {
        return Ok((body, None));
    }

    let boundary = extract_boundary(&content_type).ok_or_else(|| {
        AuthCloudflareError::TransportError(
            "Multipart Content-Type missing boundary parameter".into(),
        )
    })?;

    let parts = parse_multipart(&body, &boundary)?;

    // Extract payment JSON from the x-bsv-payment part.
    let mut payment_json = None;
    for (name, part) in &parts {
        if name == "x-bsv-payment" {
            let json = String::from_utf8(part.bytes.clone()).map_err(|_| {
                AuthCloudflareError::MalformedPayment(
                    "x-bsv-payment multipart part is not valid UTF-8".into(),
                )
            })?;
            payment_json = Some(json);
            break;
        }
    }

    // Return clean body bytes from the "body" part.
    for (name, part) in parts {
        if name == "body" {
            return Ok((part.bytes, payment_json));
        }
    }

    // No body part: return empty (payment-only request).
    Ok((Vec::new(), payment_json))
}

// ─── Multipart Parser ────────────────────────────────────────────────

/// Extract the boundary string from a multipart/form-data Content-Type.
///
/// `multipart/form-data; boundary=----Bsv123` → `Some("----Bsv123")`
fn extract_boundary(content_type: &str) -> Option<String> {
    for segment in content_type.split(';') {
        let trimmed = segment.trim();
        if let Some(value) = trimmed.strip_prefix("boundary=") {
            return Some(value.trim_matches('"').to_string());
        }
    }
    None
}

/// Parse a multipart/form-data body into named parts.
///
/// Minimal RFC 7578 parser for a fixed 2-part format. Splits by boundary,
/// extracts Content-Disposition name and Content-Type for each part.
/// No streaming, no external crates: works in CF Workers Wasm.
fn parse_multipart(body: &[u8], boundary: &str) -> Result<Vec<(String, MultipartPart)>> {
    let delimiter = format!("--{}", boundary);
    let delimiter_bytes = delimiter.as_bytes();

    let mut parts = Vec::new();
    let mut search_from = 0;

    // Find and skip the first delimiter.
    let mut pos = match find_bytes(body, delimiter_bytes, search_from) {
        Some(p) => p + delimiter_bytes.len(),
        None => {
            return Err(AuthCloudflareError::TransportError(
                "Multipart body: initial boundary not found".into(),
            ))
        }
    };

    // Skip \r\n after first delimiter.
    if body.get(pos..pos + 2) == Some(b"\r\n") {
        pos += 2;
    }

    loop {
        // Check for closing delimiter (--boundary--).
        if pos + 2 <= body.len() && &body[pos..pos + 2] == b"--" {
            break;
        }

        // Find end of part headers (\r\n\r\n).
        let header_end = match find_bytes(body, b"\r\n\r\n", pos) {
            Some(p) => p,
            None => break,
        };

        // Parse part headers.
        let header_text = String::from_utf8_lossy(&body[pos..header_end]);
        let name = extract_part_name(&header_text);
        let content_type = extract_part_content_type(&header_text);

        // Part body starts after \r\n\r\n.
        let body_start = header_end + 4;

        // Find the next delimiter to determine where this part's body ends.
        search_from = body_start;
        let next_delim = find_bytes(body, delimiter_bytes, search_from);

        let body_end = match next_delim {
            Some(p) => {
                // Strip trailing \r\n before delimiter.
                if p >= 2 && &body[p - 2..p] == b"\r\n" {
                    p - 2
                } else {
                    p
                }
            }
            None => body.len(),
        };

        if let Some(name) = name {
            parts.push((
                name,
                MultipartPart {
                    content_type,
                    bytes: body[body_start..body_end].to_vec(),
                },
            ));
        }

        // Advance past the next delimiter.
        match next_delim {
            Some(p) => {
                pos = p + delimiter_bytes.len();
                // Skip \r\n after delimiter.
                if body.get(pos..pos + 2) == Some(b"\r\n") {
                    pos += 2;
                }
            }
            None => break,
        }
    }

    Ok(parts)
}

/// Find a byte pattern in a slice starting from `start`.
fn find_bytes(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + start)
}

/// Extract the `name` value from a Content-Disposition header line.
///
/// `Content-Disposition: form-data; name="x-bsv-payment"` → `Some("x-bsv-payment")`
fn extract_part_name(headers: &str) -> Option<String> {
    for line in headers.lines() {
        let lower = line.to_lowercase();
        if !lower.starts_with("content-disposition:") {
            continue;
        }
        // Try name="quoted"
        if let Some(idx) = line.find("name=\"") {
            let start = idx + 6;
            if let Some(end) = line[start..].find('"') {
                return Some(line[start..start + end].to_string());
            }
        }
        // Try name=unquoted
        if let Some(idx) = line.find("name=") {
            let start = idx + 5;
            let end = line[start..]
                .find([';', ' ', '\r'])
                .unwrap_or(line.len() - start);
            return Some(line[start..start + end].to_string());
        }
    }
    None
}

/// Extract Content-Type from part headers (case-insensitive).
fn extract_part_content_type(headers: &str) -> Option<String> {
    for line in headers.lines() {
        let lower = line.to_lowercase();
        if lower.starts_with("content-type:") {
            return Some(line["content-type:".len()..].trim().to_string());
        }
    }
    None
}

// ─── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_boundary_standard() {
        let ct = "multipart/form-data; boundary=----BsvPayment123";
        assert_eq!(extract_boundary(ct), Some("----BsvPayment123".into()));
    }

    #[test]
    fn test_extract_boundary_quoted() {
        let ct = "multipart/form-data; boundary=\"----BsvPayment123\"";
        assert_eq!(extract_boundary(ct), Some("----BsvPayment123".into()));
    }

    #[test]
    fn test_extract_boundary_missing() {
        assert_eq!(extract_boundary("application/json"), None);
        assert_eq!(extract_boundary("multipart/form-data"), None);
    }

    #[test]
    fn test_extract_part_name() {
        assert_eq!(
            extract_part_name("Content-Disposition: form-data; name=\"x-bsv-payment\""),
            Some("x-bsv-payment".into())
        );
        assert_eq!(
            extract_part_name("content-disposition: form-data; name=\"body\""),
            Some("body".into())
        );
    }

    #[test]
    fn test_extract_part_content_type() {
        assert_eq!(
            extract_part_content_type("Content-Type: application/json"),
            Some("application/json".into())
        );
        assert_eq!(
            extract_part_content_type("content-type: audio/wav"),
            Some("audio/wav".into())
        );
        assert_eq!(extract_part_content_type("X-Custom: foo"), None);
    }

    #[test]
    fn test_parse_multipart_two_parts() {
        let boundary = "----BsvBoundary";
        let body = "------BsvBoundary\r\n\
             Content-Disposition: form-data; name=\"x-bsv-payment\"\r\n\
             Content-Type: application/json\r\n\
             \r\n\
             {\"derivationPrefix\":\"abc\",\"derivationSuffix\":\"def\",\"transaction\":\"dHg=\"}\r\n\
             ------BsvBoundary\r\n\
             Content-Disposition: form-data; name=\"body\"\r\n\
             Content-Type: application/json\r\n\
             \r\n\
             {\"prompt\":\"hello\"}\r\n\
             ------BsvBoundary--\r\n";

        let parts = parse_multipart(body.as_bytes(), boundary).unwrap();
        assert_eq!(parts.len(), 2);

        assert_eq!(parts[0].0, "x-bsv-payment");
        assert_eq!(parts[0].1.content_type.as_deref(), Some("application/json"));
        let payment_str = std::str::from_utf8(&parts[0].1.bytes).unwrap();
        assert!(payment_str.contains("derivationPrefix"));

        assert_eq!(parts[1].0, "body");
        let body_str = std::str::from_utf8(&parts[1].1.bytes).unwrap();
        assert!(body_str.contains("prompt"));
    }

    #[test]
    fn test_parse_multipart_binary_body() {
        let boundary = "bsv123";
        let payment_json =
            r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"dHg="}"#;
        let audio_bytes: Vec<u8> = vec![0xFF, 0xFE, 0x00, 0x01, 0x02, 0x03];

        let mut body = Vec::new();
        body.extend_from_slice(b"--bsv123\r\n");
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"x-bsv-payment\"\r\n");
        body.extend_from_slice(b"Content-Type: application/json\r\n");
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(payment_json.as_bytes());
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(b"--bsv123\r\n");
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"body\"\r\n");
        body.extend_from_slice(b"Content-Type: audio/wav\r\n");
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&audio_bytes);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(b"--bsv123--\r\n");

        let parts = parse_multipart(&body, boundary).unwrap();
        assert_eq!(parts.len(), 2);

        assert_eq!(parts[0].0, "x-bsv-payment");
        assert_eq!(
            std::str::from_utf8(&parts[0].1.bytes).unwrap(),
            payment_json
        );

        assert_eq!(parts[1].0, "body");
        assert_eq!(parts[1].1.bytes, audio_bytes);
        assert_eq!(parts[1].1.content_type.as_deref(), Some("audio/wav"));
    }

    #[test]
    fn test_parse_multipart_no_body_part() {
        let boundary = "b";
        let body = b"--b\r\n\
            Content-Disposition: form-data; name=\"x-bsv-payment\"\r\n\
            \r\n\
            {\"tx\":\"data\"}\r\n\
            --b--\r\n";

        let parts = parse_multipart(body, boundary).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].0, "x-bsv-payment");
    }

    #[test]
    fn test_parse_multipart_missing_boundary() {
        let result = parse_multipart(b"no boundary here", "missing");
        assert!(result.is_err());
    }

    #[test]
    fn test_find_bytes_basic() {
        let haystack = b"hello world";
        assert_eq!(find_bytes(haystack, b"world", 0), Some(6));
        assert_eq!(find_bytes(haystack, b"hello", 0), Some(0));
        assert_eq!(find_bytes(haystack, b"xyz", 0), None);
        assert_eq!(find_bytes(haystack, b"hello", 1), None);
    }

    #[test]
    fn test_find_bytes_with_offset() {
        let haystack = b"abcabcabc";
        assert_eq!(find_bytes(haystack, b"abc", 0), Some(0));
        assert_eq!(find_bytes(haystack, b"abc", 1), Some(3));
        assert_eq!(find_bytes(haystack, b"abc", 4), Some(6));
        assert_eq!(find_bytes(haystack, b"abc", 7), None);
    }

    /// Round-trip test: build multipart bytes in the same format as the Rust client
    /// (the client's multipart body builder) and verify the parser extracts correctly.
    #[test]
    fn test_roundtrip_client_format() {
        let boundary = "----BsvPayment00a1b2c3d4e5f678";
        let payment_json =
            r#"{"derivationPrefix":"pfx","derivationSuffix":"sfx","transaction":"AQAAAA=="}"#;
        let original_body =
            br#"{"model":"gpt-5-nano","messages":[{"role":"user","content":"hello"}]}"#;
        let original_ct = "application/json";

        // Build multipart body in client format (mirrors the client's build_multipart_body)
        let mut buf = Vec::new();
        buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        buf.extend_from_slice(b"Content-Disposition: form-data; name=\"x-bsv-payment\"\r\n");
        buf.extend_from_slice(b"Content-Type: application/json\r\n");
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(payment_json.as_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        buf.extend_from_slice(b"Content-Disposition: form-data; name=\"body\"\r\n");
        buf.extend_from_slice(format!("Content-Type: {original_ct}\r\n").as_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(original_body);
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        // Parse with server parser
        let parts = parse_multipart(&buf, boundary).unwrap();
        assert_eq!(parts.len(), 2);

        // Verify payment part
        assert_eq!(parts[0].0, "x-bsv-payment");
        assert_eq!(
            std::str::from_utf8(&parts[0].1.bytes).unwrap(),
            payment_json
        );

        // Verify body part
        assert_eq!(parts[1].0, "body");
        assert_eq!(parts[1].1.bytes, original_body);
        assert_eq!(parts[1].1.content_type.as_deref(), Some(original_ct));
    }

    /// Round-trip test with binary body (e.g., audio for whisper-agent).
    #[test]
    fn test_roundtrip_binary_body() {
        let boundary = "----BsvPaymentdeadbeefcafe1234";
        let payment_json =
            r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"dHg="}"#;
        let audio_bytes: Vec<u8> = (0..256).map(|i| i as u8).collect();

        let mut buf = Vec::new();
        buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        buf.extend_from_slice(b"Content-Disposition: form-data; name=\"x-bsv-payment\"\r\n");
        buf.extend_from_slice(b"Content-Type: application/json\r\n");
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(payment_json.as_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        buf.extend_from_slice(b"Content-Disposition: form-data; name=\"body\"\r\n");
        buf.extend_from_slice(b"Content-Type: audio/wav\r\n");
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(&audio_bytes);
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        let parts = parse_multipart(&buf, boundary).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(
            std::str::from_utf8(&parts[0].1.bytes).unwrap(),
            payment_json
        );
        assert_eq!(parts[1].1.bytes, audio_bytes);
    }
    // Exact wire shape of x402 lib/payment.py::build_multipart_body.
    fn helper_body(payment: &str, payload: Option<&[u8]>) -> (String, Vec<u8>) {
        let boundary = "----BsvPayment0123456789abcdef";
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"\r\nContent-Type: application/json\r\n\r\n{payment}\r\n").into_bytes();
        if let Some(payload) = payload.filter(|p| !p.is_empty()) {
            body.extend(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"body\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
            body.extend(payload);
            body.extend(b"\r\n");
        }
        body.extend(format!("--{boundary}--\r\n").as_bytes());
        (format!("multipart/form-data; boundary={boundary}"), body)
    }

    #[tokio::test]
    async fn helper_exact_shape_retains_one_body_and_streams_base64() {
        use base64::Engine;
        use bsv_middleware_core::AsyncByteSource;
        let raw: Vec<u8> = (0..20_000).map(|i| (i % 256) as u8).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
        // Deliberately reorder the JSON fields.
        let payment = format!(
            r#"{{"transaction":"{encoded}","derivationSuffix":"s","derivationPrefix":"p"}}"#
        );
        assert!(payment.len() > 8192);
        for payload in [None, Some(&b"\xff\x00binary"[..])] {
            let (ct, bytes) = helper_body(&payment, payload);
            let original = bytes.as_ptr();
            let split = split_content_type(&ct, bytes).unwrap();
            assert_eq!(split.body, payload.unwrap_or_default());
            let part = split.payment.unwrap();
            assert_eq!(
                part.bytes.as_ptr(),
                original,
                "the original body moves without cloning"
            );
            assert_eq!((part.prefix(), part.suffix()), ("p", "s"));
            assert_eq!(part.encoded_transaction(), encoded.as_bytes());
            assert_eq!(
                part.encoded_transaction().as_ptr(),
                part.bytes[part.transaction_span.clone()].as_ptr()
            );
            let mut source = part.transaction();
            let mut decoded = Vec::new();
            while let Some(chunk) = source.next_chunk().await.unwrap() {
                assert!(chunk.len() <= 3072);
                decoded.extend(chunk);
            }
            assert_eq!(decoded, raw);
        }
    }

    #[test]
    fn malformed_payment_stays_payer_side() {
        for json in [
            r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"AA\u0041="}"#,
            r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"!!!!"}"#,
            r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"AA==AAAA"}"#,
            r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"AA==","transaction":"AA=="}"#,
        ] {
            let (ct, body) = helper_body(json, None);
            assert!(matches!(
                split_content_type(&ct, body),
                Err(AuthCloudflareError::MalformedPayment(_))
            ));
        }
    }

    const LIMIT: usize = crate::DEFAULT_PAYMENT_BYTES_LIMIT;

    /// The conformance vector `exact-amount`: its terms, its BEEF and a
    /// service answering its root.
    fn exact_amount() -> (serde_json::Value, Vec<u8>) {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../../conformance/brc29-payment-vectors.json"))
                .unwrap();
        let case = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "exact-amount")
            .unwrap()
            .clone();
        let beef = hex::decode(case["transaction"]["beef_hex"].as_str().unwrap()).unwrap();
        (case, beef)
    }

    fn payment_json(case: &serde_json::Value, transaction: &str) -> String {
        serde_json::json!({
            "derivationPrefix": case["derivation_prefix"],
            "derivationSuffix": case["derivation_suffix"],
            "transaction": transaction,
        })
        .to_string()
    }

    /// A source that counts the bytes a door pulls from it.
    struct Counting<S> {
        inner: S,
        pulled: usize,
    }
    impl<S: bsv_middleware_core::AsyncByteSource> bsv_middleware_core::AsyncByteSource for Counting<S> {
        async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            let chunk = self.inner.next_chunk().await?;
            if let Some(bytes) = &chunk {
                self.pulled += bytes.len();
            }
            Ok(chunk)
        }
    }

    /// The product's own part keeps whatever the host allows: a part three
    /// times the payment limit beside a small payment, which verifies.
    #[tokio::test]
    async fn a_large_product_part_and_a_small_payment_verify() {
        use base64::Engine;
        let (case, beef) = exact_amount();
        let root = case["header_service"]["lookup"]["merkle_root"]
            .as_str()
            .unwrap()
            .to_string();
        let service = bsv_middleware_core::LookupFn(|_: u32| {
            let root = root.clone();
            async move { Ok(Some(bsv_middleware_core::MerkleRoot::new(root))) }
        });
        let payment = payment_json(
            &case,
            &base64::engine::general_purpose::STANDARD.encode(&beef),
        );
        let product = vec![0x5a; 3 * LIMIT];
        let (ct, body) = helper_body(&payment, Some(&product[..]));
        let split = split_content_type(&ct, body).unwrap();
        assert_eq!(split.body, product);
        let part = split.payment.unwrap();
        let mut source = Counting {
            inner: part.transaction(),
            pulled: 0,
        };
        let verified = bsv_middleware_core::verify_brc29_payment_stream_with_limits(
            case["server_private_key"].as_str().unwrap(),
            case["sender_identity_key"].as_str().unwrap(),
            part.prefix(),
            part.suffix(),
            &mut source,
            case["output_index"].as_u64().unwrap() as usize,
            case["required_satoshis"].as_u64().unwrap(),
            Some(&service),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            verified.satoshis,
            case["required_satoshis"].as_u64().unwrap()
        );
        assert_eq!(source.pulled, beef.len());
    }

    /// A payment part over the limit is refused after exactly the limit plus
    /// one decoded bytes of that part; a host that names a larger figure
    /// reads it on.
    #[tokio::test]
    async fn a_payment_part_over_the_limit_is_read_to_the_limit_plus_one() {
        use base64::Engine;
        let (case, _) = exact_amount();
        let encoded = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 2 * LIMIT]);
        let (ct, body) = helper_body(&payment_json(&case, &encoded), Some(&b"product"[..]));
        let part = split_content_type(&ct, body).unwrap().payment.unwrap();
        let terms = (
            case["server_private_key"].as_str().unwrap(),
            case["sender_identity_key"].as_str().unwrap(),
        );
        let mut source = Counting {
            inner: part.transaction(),
            pulled: 0,
        };
        let word = bsv_middleware_core::verify_brc29_payment_stream_with_limits(
            terms.0,
            terms.1,
            part.prefix(),
            part.suffix(),
            &mut source,
            0,
            1000,
            Some(&bsv_middleware_core::NoService),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(word.is_size_decline(), "{word:?}");
        assert_eq!(source.pulled, LIMIT + 1);
        let error = crate::verify_brc29_payment_source_with_limits(
            terms.0,
            terms.1,
            part.prefix(),
            part.suffix(),
            &mut part.transaction(),
            0,
            1000,
            Some("https://headers.example.com"),
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.response_class(), (413, crate::ERR_PAYMENT_SIZE));
        let body = error.size_decline_body().unwrap();
        assert_eq!(body["budget"], LIMIT as u64);
        assert!(body.get("size").is_none(), "{body}");

        // A figure the host names above the part: the reader reads it (these
        // zeros are no BEEF, the payer's refusal), past the default figure.
        let clean = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 2 * LIMIT]);
        let (ct, body) = helper_body(&payment_json(&case, &clean), None);
        let part = split_content_type(&ct, body).unwrap().payment.unwrap();
        let mut source = Counting {
            inner: part.transaction(),
            pulled: 0,
        };
        let word = bsv_middleware_core::verify_brc29_payment_stream_with_limits(
            terms.0,
            terms.1,
            part.prefix(),
            part.suffix(),
            &mut source,
            0,
            1000,
            Some(&bsv_middleware_core::NoService),
            None,
            None,
            Some(3 * LIMIT),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(
            matches!(
                &word,
                bsv_middleware_core::PaymentVerdict::Unverifiable {
                    reason: bsv_middleware_core::UnverifiableReason::InvalidBeef { .. }
                }
            ),
            "{word:?}"
        );
        assert_eq!(source.pulled, 2 * LIMIT);
    }

    /// A malformed encoding is the payer's 400 at any figure a host names:
    /// the split refuses a character no base64 carries wherever it falls,
    /// inside the groups a door at the default decodes or past them, so a
    /// door that reads past the default never meets a malformed group.
    #[tokio::test]
    async fn a_malformed_encoding_is_the_payers_400_at_any_figure() {
        use base64::Engine;
        let (case, _) = exact_amount();
        let clean = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 2 * LIMIT]);
        // The first group, the group holding the default's byte plus one,
        // and a group past every group a door at the default decodes.
        let at_default = LIMIT / (BASE64_GROUP / 4 * 3) * BASE64_GROUP;
        for at in [8, at_default + 8, clean.len() - 8] {
            let mut encoded = clean.clone();
            encoded.replace_range(at..at + 1, "!");
            let (ct, body) = helper_body(&payment_json(&case, &encoded), Some(&b"product"[..]));
            let error = match split_content_type(&ct, body) {
                Err(error) => error,
                Ok(_) => panic!("{at}: the split admits a malformed encoding"),
            };
            assert!(
                matches!(error, AuthCloudflareError::MalformedPayment(_)),
                "{at}: {error:?}"
            );
            assert_eq!(error.status_code(), 400, "{at}");
            assert_eq!(error.error_code(), "ERR_MALFORMED_PAYMENT", "{at}");
        }

        // The same part well formed, at a figure the host names above it: the
        // source decodes every group without a fault, past the default, and
        // the reader judges the bytes (these zeros are no BEEF, the payer's
        // refusal), never a source fault.
        let (ct, body) = helper_body(&payment_json(&case, &clean), None);
        let part = split_content_type(&ct, body).unwrap().payment.unwrap();
        let error = crate::verify_brc29_payment_source_with_limits(
            case["server_private_key"].as_str().unwrap(),
            case["sender_identity_key"].as_str().unwrap(),
            part.prefix(),
            part.suffix(),
            &mut part.transaction(),
            0,
            1000,
            Some("https://headers.example.com"),
            None,
            None,
            Some(3 * LIMIT),
        )
        .await
        .unwrap_err();
        assert!(!error.is_server_side(), "{error:?}");
        assert_eq!(error.response_class().0, 400, "{error:?}");
    }

    #[test]
    fn binary_boundary_near_match_and_truncation() {
        let json = r#"{"derivationPrefix":"p","derivationSuffix":"s","transaction":"AA=="}"#;
        let payload = b"\r\n------BsvPayment0123456789abcdefX\xff";
        let (ct, body) = helper_body(json, Some(payload));
        assert_eq!(split_content_type(&ct, body.clone()).unwrap().body, payload);
        assert!(split_content_type(&ct, body[..body.len() - 8].to_vec()).is_err());
    }
}
