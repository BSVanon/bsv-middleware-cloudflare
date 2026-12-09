//! Multipart form-data payment transport for BRC-29.
//!
//! When a BSV payment transaction is above the x402 helper's 8,192-byte payment JSON threshold,
//! the client sends it as a `multipart/form-data` body part instead. This module
//! provides [`split_multipart_payment`] which agents call after auth verification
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
    /// decoded bytes (the figure is measured on the decoded transaction, not
    /// on the part's base64) as it pulls them and reads no further than its figure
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

/// What is wrong with a multipart payment body. Each fault is answered 400
/// `ERR_MALFORMED_PAYMENT` with its own sentence ([`Self::sentence`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MultipartFault {
    /// The content type names no boundary.
    NoBoundary,
    /// The body does not open with the boundary its content type names.
    NotOpened,
    /// A part's headers do not end in a blank line.
    HeadersUnended,
    /// A part's headers are not UTF-8 text.
    HeadersNotText,
    /// A part has no form-data name.
    NoName,
    /// A part is not closed by the boundary.
    NotClosed,
    /// Bytes follow the closing boundary.
    AfterClose,
    /// A third part.
    ThirdPart,
    /// A part named other than `x-bsv-payment` and `body`.
    OtherName,
    /// A part named twice.
    NamedTwice,
    /// No part named `x-bsv-payment`.
    NoPaymentPart,
    /// The form has no part.
    NoPart,
    /// The payment part is not UTF-8 text.
    PaymentNotText,
    /// The payment part is not the payment's JSON object.
    PaymentNotJson,
    /// The payment part's transaction is not valid base64.
    TransactionNotBase64,
    /// A payment in the `x-bsv-payment` header and one in a part.
    TwoPayments,
    /// A payment part longer than the door reads, beside a payment in the
    /// `x-bsv-payment` header.
    PartTooLongBesideHeader,
}

impl MultipartFault {
    /// The `description` of the fault's 400 `ERR_MALFORMED_PAYMENT`.
    pub(crate) const fn sentence(self) -> &'static str {
        match self {
            Self::NoBoundary => "The multipart body's content type names no boundary.",
            Self::NotOpened => {
                "The multipart body does not open with the boundary its content type names."
            }
            Self::HeadersUnended => {
                "A part of the multipart body has headers that do not end in a blank line."
            }
            Self::HeadersNotText => {
                "A part of the multipart body has headers that are not UTF-8 text."
            }
            Self::NoName => "A part of the multipart body has no form-data name.",
            Self::NotClosed => {
                "A part of the multipart body is not closed by the boundary its content type names."
            }
            Self::AfterClose => "The multipart body has bytes after its closing boundary.",
            Self::ThirdPart => "The multipart body has a third part: a payment form holds the part x-bsv-payment and at most the part body.",
            Self::OtherName => {
                "The multipart body has a part named other than x-bsv-payment and body."
            }
            Self::NamedTwice => "The multipart body names a part twice: a payment form holds one part x-bsv-payment and at most one part body.",
            Self::NoPaymentPart => "The multipart body has no part named x-bsv-payment.",
            Self::NoPart => "The multipart body has no part.",
            Self::PaymentNotText => "The multipart part x-bsv-payment is not UTF-8 text.",
            Self::PaymentNotJson => "The multipart part x-bsv-payment is not a JSON object of derivationPrefix, derivationSuffix and transaction.",
            Self::TransactionNotBase64 => {
                "The transaction of the multipart part x-bsv-payment is not valid base64."
            }
            Self::TwoPayments => "The multipart payment is malformed: send one payment, either in the X-BSV-Payment header or as the multipart part x-bsv-payment beside the part body.",
            Self::PartTooLongBesideHeader => "The multipart part x-bsv-payment is longer than this host reads, and the X-BSV-Payment header carries a payment as well: send one payment.",
        }
    }

    /// The part refused when the form has read `read` parts before it, its
    /// name `name`: a third part, a name given twice, or another name.
    fn of_part(read: usize, name: &str) -> Self {
        if read >= 2 {
            Self::ThirdPart
        } else if name == "x-bsv-payment" || name == "body" {
            Self::NamedTwice
        } else {
            Self::OtherName
        }
    }
}

fn malformed(fault: MultipartFault) -> AuthCloudflareError {
    AuthCloudflareError::MalformedPayment(fault.sentence().into())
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
        .ok_or_else(|| malformed(MultipartFault::NoBoundary))?;
    let mut payment_span = None;
    let mut body_span = None;
    for (read, part) in multipart_parts(&bytes, &boundary)
        .map_err(malformed)?
        .enumerate()
    {
        let (name, _, span) = part.map_err(malformed)?;
        let target = match name.as_str() {
            "x-bsv-payment" => &mut payment_span,
            "body" => &mut body_span,
            _ => return Err(malformed(MultipartFault::of_part(read, &name))),
        };
        if read >= 2 || target.is_some() {
            return Err(malformed(MultipartFault::of_part(read, &name)));
        }
        *target = Some(span);
    }
    let body = body_span.map(|s| bytes[s].to_vec()).unwrap_or_default();
    let span = payment_span.ok_or_else(|| malformed(MultipartFault::NoPaymentPart))?;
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
        .map_err(|_| malformed(MultipartFault::PaymentNotJson))?;
    let start = fields.transaction.as_ptr() as usize - bytes.as_ptr() as usize;
    let end = start + fields.transaction.len();
    // Validate before exposing a source: malformed payment bytes remain
    // payer-side at any figure a host names. Every group is checked, each
    // into one buffer of a group's decoded bytes, so the source's own decode
    // never meets a malformed group, however far a door reads.
    use base64::Engine;
    let encoded = fields.transaction.as_bytes();
    if !encoded.len().is_multiple_of(4) {
        return Err(malformed(MultipartFault::TransactionNotBase64));
    }
    let mut group = [0u8; BASE64_GROUP / 4 * 3];
    for (i, chunk) in encoded.chunks(BASE64_GROUP).enumerate() {
        if i * BASE64_GROUP + chunk.len() < encoded.len() && chunk.contains(&b'=') {
            return Err(malformed(MultipartFault::TransactionNotBase64));
        }
        base64::engine::general_purpose::STANDARD
            .decode_slice(chunk, &mut group)
            .map_err(|_| malformed(MultipartFault::TransactionNotBase64))?;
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

/// What a paid request's multipart body holds for the payment door.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MultipartRead {
    /// No part is named `x-bsv-payment` (or the form has no part): the
    /// multipart is the request's own.
    NoPayment,
    /// The payment part's JSON, and the request's own payload: the part
    /// `body` and its content type (empty and none when there is no such
    /// part).
    Payment {
        json: String,
        body: Vec<u8>,
        content_type: Option<String>,
    },
    /// The payment part is longer than the door reads.
    TooLong,
    /// The body is not the two-part form: a part named other than
    /// `x-bsv-payment` or `body`, a part named twice, a third part, or
    /// broken framing; the fault says which.
    Malformed(MultipartFault),
}

/// Reads the two-part form (`x-bsv-payment`, then `body` when the request
/// has one) of a `multipart/form-data` body whose content type is
/// `content_type`. The payment part is read only when it is at most `limit`
/// bytes.
pub(crate) fn read_multipart_payment(
    content_type: &str,
    body: &[u8],
    limit: usize,
) -> MultipartRead {
    let Some(boundary) = extract_boundary(content_type).filter(|b| !b.is_empty()) else {
        return MultipartRead::Malformed(MultipartFault::NoBoundary);
    };
    // A form with no part at all carries no payment, as the reference's
    // door reads it (`multipartPayment.ts:130`).
    if body == format!("--{boundary}--\r\n").as_bytes() {
        return MultipartRead::NoPayment;
    }
    let parts = match multipart_parts(body, &boundary) {
        Ok(parts) => parts,
        Err(fault) => return MultipartRead::Malformed(fault),
    };
    // Each part is judged as it is read. Once the payment part is read, the
    // first part the two-part form refuses (a third part, a name other than
    // the two, a name given twice) is refused there; one seen before the
    // payment part refuses the payment part when it comes. A form with no
    // payment part is the request's own.
    let mut payment = None;
    let mut payload = None;
    let mut refused = None;
    for (read, part) in parts.enumerate() {
        let (name, content_type, span) = match part {
            Ok(part) => part,
            Err(fault) => return MultipartRead::Malformed(fault),
        };
        match name.as_str() {
            "x-bsv-payment" if payment.is_none() && refused.is_none() => payment = Some(span),
            "body" if payload.is_none() => payload = Some((content_type, span)),
            _ if payment.is_some() => {
                return MultipartRead::Malformed(MultipartFault::of_part(read, &name))
            }
            "x-bsv-payment" => {
                return MultipartRead::Malformed(refused.unwrap_or(MultipartFault::NamedTwice))
            }
            _ => {
                refused.get_or_insert(MultipartFault::of_part(read, &name));
            }
        }
    }
    let Some(span) = payment else {
        return MultipartRead::NoPayment;
    };
    if span.len() > limit {
        return MultipartRead::TooLong;
    }
    let Ok(json) = String::from_utf8(body[span].to_vec()) else {
        return MultipartRead::Malformed(MultipartFault::PaymentNotText);
    };
    let (body, content_type) = match payload {
        Some((content_type, span)) => (body[span].to_vec(), content_type),
        None => (Vec::new(), None),
    };
    MultipartRead::Payment {
        json,
        body,
        content_type,
    }
}

/// One part's name, content type and span.
type Part = (String, Option<String>, std::ops::Range<usize>);

/// Where the delimiter that opens a body leaves it.
enum Opening {
    /// A first part follows, its headers from this offset.
    Parts(usize),
    /// The closing delimiter, then nothing but one optional line break: a
    /// form with no part.
    Empty,
}

/// The ONE comparison of a body's opening with `boundary`, used by the auth
/// layer ([`opens_with_boundary`]) and by every parts' reader: `--`, the
/// boundary, then EITHER a line break (a first part follows) OR the closing
/// `--` followed by nothing but one optional line break to the body's end.
/// Anything else opens nothing. An empty boundary opens nothing.
fn opening(body: &[u8], boundary: &str) -> Option<Opening> {
    if boundary.is_empty() {
        return None;
    }
    let rest = body
        .strip_prefix(b"--")?
        .strip_prefix(boundary.as_bytes())?;
    if rest.starts_with(b"\r\n") {
        return Some(Opening::Parts(body.len() - rest.len() + 2));
    }
    matches!(rest, b"--" | b"--\r\n").then_some(Opening::Empty)
}

/// The parts of a body that opens with a first part, read one at a time:
/// a reader that refuses a part stops there and reads no part after it.
fn multipart_parts<'a>(
    body: &'a [u8],
    boundary: &str,
) -> std::result::Result<Parts<'a>, MultipartFault> {
    let pos = match opening(body, boundary) {
        Some(Opening::Parts(pos)) => pos,
        Some(Opening::Empty) => return Err(MultipartFault::NoPart),
        None => return Err(MultipartFault::NotOpened),
    };
    Ok(Parts {
        body,
        marker: format!("\r\n--{boundary}").into_bytes(),
        pos: Some(pos),
    })
}

/// The reader of [`multipart_parts`]: each item is the next part or what
/// ended the reading; after an error or the closing delimiter, nothing.
struct Parts<'a> {
    body: &'a [u8],
    marker: Vec<u8>,
    /// The next part's headers start here; `None` once the reading ended.
    pos: Option<usize>,
}

impl Iterator for Parts<'_> {
    type Item = std::result::Result<Part, MultipartFault>;

    fn next(&mut self) -> Option<Self::Item> {
        let pos = self.pos.take()?;
        let read = self.read_from(pos);
        if let Ok((_, Some(next))) = &read {
            self.pos = Some(*next);
        }
        Some(read.map(|(part, _)| part))
    }
}

impl Parts<'_> {
    /// The part whose headers start at `pos`, and where the next part's
    /// headers start (`None` after the closing delimiter).
    fn read_from(&self, pos: usize) -> std::result::Result<(Part, Option<usize>), MultipartFault> {
        let body = self.body;
        let marker = self.marker.as_slice();
        let header_end =
            find_bytes(body, b"\r\n\r\n", pos).ok_or(MultipartFault::HeadersUnended)?;
        let headers = std::str::from_utf8(&body[pos..header_end])
            .map_err(|_| MultipartFault::HeadersNotText)?;
        let name = extract_part_name(headers).ok_or(MultipartFault::NoName)?;
        #[cfg(test)]
        tests::PARTS_READ.with(|n| n.set(n.get() + 1));
        let content_type = extract_part_content_type(headers);
        let start = header_end + 4;
        let mut search = start;
        let next = loop {
            let next = find_bytes(body, marker, search).ok_or(MultipartFault::NotClosed)?;
            let tail = next + marker.len();
            if body.get(tail..tail + 2) == Some(b"\r\n") || body.get(tail..tail + 2) == Some(b"--")
            {
                break next;
            }
            search = next + 1;
        };
        let part = (name, content_type, start..next);
        let tail = next + marker.len();
        if body.get(tail..tail + 2) == Some(b"--") {
            if !matches!(&body[tail + 2..], b"" | b"\r\n") {
                return Err(MultipartFault::AfterClose);
            }
            return Ok((part, None));
        }
        Ok((part, Some(tail + 2)))
    }
}

// ─── Multipart Parser ────────────────────────────────────────────────

/// Whether `body` opens with the boundary `content_type` names, by the one
/// comparison every parts' reader holds: `--`, the boundary, then EITHER a
/// line break (a first part follows) OR the closing `--` followed by nothing
/// but one optional line break to the body's end (a form with no part). A
/// content type naming no boundary (or an empty one) opens no body.
pub(crate) fn opens_with_boundary(content_type: &str, body: &[u8]) -> bool {
    extract_boundary(content_type).is_some_and(|boundary| opening(body, &boundary).is_some())
}

/// Extract the boundary string from a multipart/form-data Content-Type.
///
/// `multipart/form-data; boundary=----Bsv123` → `Some("----Bsv123")`
///
/// A parameter's name is compared with white space trimmed on both sides,
/// in any letter case. A content type that gives the boundary parameter
/// twice, whose quoted value holds `;`, `"` or `\`, or whose value carries a
/// quote at one end only or inside a value that is not quoted, names no
/// boundary.
fn extract_boundary(content_type: &str) -> Option<String> {
    let mut boundary = None;
    for segment in content_type.split(';') {
        let Some((name, value)) = segment.trim().split_once('=') else {
            continue;
        };
        let value = match value.strip_prefix('"') {
            Some(quoted) => {
                let inner = quoted.strip_suffix('"')?;
                if inner.contains(['"', '\\']) {
                    return None;
                }
                inner
            }
            None if value.contains('"') => return None,
            None => value,
        };
        if name.trim().eq_ignore_ascii_case("boundary") {
            if boundary.is_some() {
                return None;
            }
            boundary = Some(value.to_string());
        }
    }
    boundary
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

/// Extract the `name` parameter's value from a Content-Disposition header
/// line, read as a parameter (`; name=...`), never inside another parameter
/// such as `filename`.
///
/// `Content-Disposition: form-data; name="x-bsv-payment"` → `Some("x-bsv-payment")`
fn extract_part_name(headers: &str) -> Option<String> {
    for line in headers.lines() {
        let lower = line.to_lowercase();
        if !lower.starts_with("content-disposition:") {
            continue;
        }
        for param in line["content-disposition:".len()..].split(';').skip(1) {
            let Some((key, value)) = param.split_once('=') else {
                continue;
            };
            if !key.trim().eq_ignore_ascii_case("name") {
                continue;
            }
            let value = value.trim_matches([' ', '\r', '\t']);
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            return Some(value.to_string());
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

    /// A part as the parts' reader reads it, its bytes copied.
    struct MultipartPart {
        content_type: Option<String>,
        bytes: Vec<u8>,
    }

    /// Every part of `body`, through the parts' reader.
    fn parse_multipart(body: &[u8], boundary: &str) -> Result<Vec<(String, MultipartPart)>> {
        multipart_parts(body, boundary)
            .map_err(malformed)?
            .map(|part| {
                part.map_err(malformed).map(|(name, content_type, span)| {
                    (
                        name,
                        MultipartPart {
                            content_type,
                            bytes: body[span].to_vec(),
                        },
                    )
                })
            })
            .collect()
    }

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

    /// A part's name is its disposition's `name` parameter, never the text
    /// after `name=` inside another parameter such as `filename`.
    #[test]
    fn a_part_name_is_read_as_the_name_parameter_alone() {
        assert_eq!(
            extract_part_name("Content-Disposition: form-data; filename=\"a.txt\"; name=\"body\""),
            Some("body".into())
        );
        assert_eq!(
            extract_part_name("Content-Disposition: form-data; filename=\"x-bsv-payment\""),
            None
        );
        assert_eq!(
            extract_part_name("Content-Disposition: form-data; NAME=body; filename=b"),
            Some("body".into())
        );
        assert_eq!(
            extract_part_name("Content-Disposition: form-data; filename=a; name=x-bsv-payment"),
            Some("x-bsv-payment".into())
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

    /// The split reads a body by the boundary its content type names, and
    /// the body must open with it: a header naming a boundary the body does
    /// not open with is a malformed payment. The rule of a multipart request
    /// signed by its media type alone (its body opens with its boundary) is
    /// held here and by the auth layer, each for a host that calls the other
    /// or not.
    #[test]
    fn a_body_that_does_not_open_with_the_header_boundary_is_not_split() {
        let (content_type, bytes) = helper_body(
            r#"{"transaction":"","derivationPrefix":"p","derivationSuffix":"s"}"#,
            None,
        );
        assert!(split_content_type(&content_type, bytes.clone()).is_ok());
        for changed in [
            "multipart/form-data; boundary=Changed",
            "multipart/form-data; boundary=----BsvPayment",
        ] {
            assert!(
                matches!(
                    split_content_type(changed, bytes.clone()),
                    Err(AuthCloudflareError::MalformedPayment(_))
                ),
                "{changed}"
            );
            assert_eq!(
                read_multipart_payment(changed, &bytes, usize::MAX),
                MultipartRead::Malformed(MultipartFault::NotOpened),
                "{changed}"
            );
        }
    }

    /// The boundary parameter is read by its name in any letter case; a
    /// content type that gives it twice, or whose quoted value holds `;`,
    /// `"` or `\`, names no boundary, and its body is not read.
    #[test]
    fn a_boundary_given_twice_or_quoted_with_a_separator_names_none() {
        let (content_type, bytes) = helper_body(
            r#"{"transaction":"","derivationPrefix":"p","derivationSuffix":"s"}"#,
            Some(b"payload"),
        );
        let boundary = content_type
            .strip_prefix("multipart/form-data; boundary=")
            .unwrap();
        for refused in [
            format!("multipart/form-data; Boundary=c; boundary={boundary}"),
            format!("multipart/form-data; boundary={boundary}; BOUNDARY={boundary}"),
            format!("multipart/form-data; boundary=\"{boundary};c\""),
            format!("multipart/form-data; boundary=\"{boundary}\\c\""),
        ] {
            assert_eq!(extract_boundary(&refused), None, "{refused}");
            assert!(
                matches!(
                    split_content_type(&refused, bytes.clone()),
                    Err(AuthCloudflareError::MalformedPayment(_))
                ),
                "{refused}"
            );
            assert_eq!(
                read_multipart_payment(&refused, &bytes, usize::MAX),
                MultipartRead::Malformed(MultipartFault::NoBoundary),
                "{refused}"
            );
        }
        for read in [
            format!("multipart/form-data; Boundary={boundary}"),
            format!("multipart/form-data; charset=utf-8; boundary=\"{boundary}\"; x=y"),
        ] {
            assert_eq!(extract_boundary(&read).as_deref(), Some(boundary), "{read}");
            let split = split_content_type(&read, bytes.clone()).unwrap();
            assert_eq!(split.body, b"payload", "{read}");
            assert!(split.payment.is_some(), "{read}");
            assert!(
                matches!(
                    read_multipart_payment(&read, &bytes, usize::MAX),
                    MultipartRead::Payment { .. }
                ),
                "{read}"
            );
        }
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

    thread_local! {
        /// Parts whose headers the reader has read on this thread.
        pub(super) static PARTS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    const TRUE_BOUNDARY: &str = "----BsvPayment0123456789abcdef";

    /// A header boundary that is a proper prefix of the body's own opens
    /// nothing, and no reader reads the body by it: after the delimiter the
    /// body carries a line break (a first part follows) or the closing `--`
    /// and nothing more but one line break (a form with no part).
    #[test]
    fn a_boundary_that_is_a_proper_prefix_of_the_bodys_opens_nothing_and_reads_nothing() {
        let (content_type, bytes) = helper_body(
            r#"{"transaction":"","derivationPrefix":"p","derivationSuffix":"s"}"#,
            Some(b"payload"),
        );
        assert!(opens_with_boundary(&content_type, &bytes));
        let mut prefixes: Vec<String> = (1..TRUE_BOUNDARY.len())
            .map(|n| TRUE_BOUNDARY[..n].to_string())
            .collect();
        prefixes.extend(["-", "--", "---", "----"].map(String::from));
        let mut changed = TRUE_BOUNDARY.to_string();
        changed.pop();
        changed.push('X');
        prefixes.push(changed);
        for boundary in &prefixes {
            for header in [
                format!("multipart/form-data; boundary={boundary}"),
                format!("multipart/form-data; boundary=\"{boundary}\""),
            ] {
                assert!(!opens_with_boundary(&header, &bytes), "{header}");
                assert!(
                    matches!(
                        split_content_type(&header, bytes.clone()),
                        Err(AuthCloudflareError::MalformedPayment(_))
                    ),
                    "{header}"
                );
                assert_eq!(
                    read_multipart_payment(&header, &bytes, usize::MAX),
                    MultipartRead::Malformed(MultipartFault::NotOpened),
                    "{header}"
                );
            }
        }
        // The true boundary: it opens the body and the parts are read.
        let split = split_content_type(&content_type, bytes.clone()).unwrap();
        assert_eq!(split.body, b"payload");
        assert!(split.payment.is_some());
        assert!(matches!(
            read_multipart_payment(&content_type, &bytes, usize::MAX),
            MultipartRead::Payment { .. }
        ));
    }

    /// A form with no part (`--b--`, with or without its line break) opens
    /// with its boundary and is read as before; a closing delimiter followed
    /// by anything more opens nothing.
    #[test]
    fn a_closing_delimiter_opens_a_form_only_at_the_bodys_end() {
        let header = "multipart/form-data; boundary=b";
        assert!(opens_with_boundary(header, b"--b--\r\n"));
        assert!(opens_with_boundary(header, b"--b--"));
        assert_eq!(
            read_multipart_payment(header, b"--b--\r\n", usize::MAX),
            MultipartRead::NoPayment
        );
        assert_eq!(
            read_multipart_payment(header, b"--b--", usize::MAX),
            MultipartRead::Malformed(MultipartFault::NoPart)
        );
        for empty in [&b"--b--\r\n"[..], b"--b--"] {
            assert!(split_content_type(header, empty.to_vec()).is_err());
        }
        for more in [
            &b"--b--x"[..],
            b"--b--\r\nx",
            b"--b--\r\n\r\n",
            b"--b---",
            b"--b--\n",
            b"--b-- \r\n",
            b"--b--\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n",
        ] {
            let shown = String::from_utf8_lossy(more);
            assert!(!opens_with_boundary(header, more), "{shown}");
            assert!(
                split_content_type(header, more.to_vec()).is_err(),
                "{shown}"
            );
            assert_eq!(
                read_multipart_payment(header, more, usize::MAX),
                MultipartRead::Malformed(MultipartFault::NotOpened),
                "{shown}"
            );
        }
    }

    /// The boundary parameter's name is compared with white space trimmed
    /// on both sides; a value with a quote at one end only, or a quote
    /// inside a value that is not quoted, names no boundary.
    #[test]
    fn the_boundary_parameter_is_read_exactly() {
        let (content_type, bytes) = helper_body(
            r#"{"transaction":"","derivationPrefix":"p","derivationSuffix":"s"}"#,
            Some(b"payload"),
        );
        let b = TRUE_BOUNDARY;
        for read in [
            format!("multipart/form-data; boundary ={b}"),
            format!("multipart/form-data;  boundary\t={b} "),
            content_type.clone(),
        ] {
            assert_eq!(extract_boundary(&read).as_deref(), Some(b), "{read}");
            assert!(opens_with_boundary(&read, &bytes), "{read}");
            assert_eq!(
                split_content_type(&read, bytes.clone()).unwrap().body,
                b"payload"
            );
        }
        for refused in [
            format!("multipart/form-data; boundary =evil; boundary={b}"),
            format!("multipart/form-data; boundary={b}; boundary =evil"),
            format!("multipart/form-data; boundary={b}\""),
            format!("multipart/form-data; boundary=\"{b}"),
            format!("multipart/form-data; boundary={b}\"x"),
            format!("multipart/form-data; boundary=a\"{b}"),
        ] {
            assert_eq!(extract_boundary(&refused), None, "{refused}");
            assert!(!opens_with_boundary(&refused, &bytes), "{refused}");
            assert!(
                matches!(
                    split_content_type(&refused, bytes.clone()),
                    Err(AuthCloudflareError::MalformedPayment(_))
                ),
                "{refused}"
            );
            assert_eq!(
                read_multipart_payment(&refused, &bytes, usize::MAX),
                MultipartRead::Malformed(MultipartFault::NoBoundary),
                "{refused}"
            );
        }
    }

    /// A body of the two parts followed by very many small parts: each
    /// reader refuses it at the first part the two-part form refuses, and
    /// reads no part after it.
    #[test]
    fn the_parts_reader_stops_at_the_first_part_it_refuses() {
        let b = TRUE_BOUNDARY;
        let payment = r#"{"transaction":"","derivationPrefix":"p","derivationSuffix":"s"}"#;
        let many = 100_000;
        let part = |name: &str, data: &str| {
            format!("--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{data}\r\n")
        };
        let header = format!("multipart/form-data; boundary={b}");
        for (lead, refused_at) in [
            (vec![part("x-bsv-payment", payment), part("body", "1")], 3),
            (vec![part("x-bsv-payment", payment), part("z", "1")], 2),
            (
                vec![
                    part("x-bsv-payment", payment),
                    part("x-bsv-payment", payment),
                ],
                2,
            ),
            (vec![part("body", "1"), part("x-bsv-payment", payment)], 3),
        ] {
            let mut body = lead.concat();
            for _ in 0..many {
                body.push_str(&part("p", ""));
            }
            body.push_str(&format!("--{b}--\r\n"));
            let bytes = body.into_bytes();
            PARTS_READ.with(|n| n.set(0));
            assert!(matches!(
                split_content_type(&header, bytes.clone()),
                Err(AuthCloudflareError::MalformedPayment(_))
            ));
            assert_eq!(PARTS_READ.with(|n| n.get()), refused_at, "split");
            PARTS_READ.with(|n| n.set(0));
            assert!(matches!(
                read_multipart_payment(&header, &bytes, usize::MAX),
                MultipartRead::Malformed(_)
            ));
            assert_eq!(PARTS_READ.with(|n| n.get()), refused_at, "door");
        }
        // A form with no payment part is the request's own, read to its end
        // and handed on, as before.
        let mut own = String::new();
        for _ in 0..1000 {
            own.push_str(&part("p", ""));
        }
        own.push_str(&format!("--{b}--\r\n"));
        assert_eq!(
            read_multipart_payment(&header, own.as_bytes(), usize::MAX),
            MultipartRead::NoPayment
        );
        // A part that is not the form's before the payment part: refused.
        let late = [
            part("z", "1"),
            part("x-bsv-payment", payment),
            format!("--{b}--\r\n"),
        ]
        .concat();
        assert_eq!(
            read_multipart_payment(&header, late.as_bytes(), usize::MAX),
            MultipartRead::Malformed(MultipartFault::OtherName)
        );
    }

    /// Each fault of a multipart payment body is answered by
    /// `split_multipart_payment` with its own sentence, 400
    /// `ERR_MALFORMED_PAYMENT` and the members `status`, `code` and
    /// `description`.
    #[test]
    fn each_multipart_fault_has_its_own_sentence() {
        let b = "XyZ";
        let ct = format!("multipart/form-data; boundary={b}");
        let part = |name: &str, content: &str| {
            format!("--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{content}\r\n")
        };
        let close = format!("--{b}--\r\n");
        let payment =
            r#"{"derivationPrefix":"AA==","derivationSuffix":"AA==","transaction":"AAAA"}"#;
        let cases: Vec<(String, Vec<u8>, &str)> = vec![
            (
                "multipart/form-data".into(),
                [part("x-bsv-payment", payment), close.clone()].concat().into_bytes(),
                "The multipart body's content type names no boundary.",
            ),
            (
                "multipart/form-data; boundary=Other".into(),
                [part("x-bsv-payment", payment), close.clone()].concat().into_bytes(),
                "The multipart body does not open with the boundary its content type names.",
            ),
            (
                ct.clone(),
                [part("x-bsv-payment", payment), part("body", "hi"), part("z", "1"), close.clone()]
                    .concat()
                    .into_bytes(),
                "The multipart body has a third part: a payment form holds the part x-bsv-payment and at most the part body.",
            ),
            (
                ct.clone(),
                [part("x-bsv-payment", payment), part("z", "1"), close.clone()].concat().into_bytes(),
                "The multipart body has a part named other than x-bsv-payment and body.",
            ),
            (
                ct.clone(),
                [part("x-bsv-payment", payment), part("x-bsv-payment", payment), close.clone()]
                    .concat()
                    .into_bytes(),
                "The multipart body names a part twice: a payment form holds one part x-bsv-payment and at most one part body.",
            ),
            (
                ct.clone(),
                [part("body", "hi"), close.clone()].concat().into_bytes(),
                "The multipart body has no part named x-bsv-payment.",
            ),
            (
                ct.clone(),
                format!("--{b}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"").into_bytes(),
                "A part of the multipart body has headers that do not end in a blank line.",
            ),
            (
                ct.clone(),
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
                [format!("--{b}\r\nContent-Type: text/plain\r\n\r\nhi\r\n"), close.clone()].concat().into_bytes(),
                "A part of the multipart body has no form-data name.",
            ),
            (
                ct.clone(),
                format!("--{b}\r\nContent-Disposition: form-data; name=\"x-bsv-payment\"\r\n\r\n{payment}").into_bytes(),
                "A part of the multipart body is not closed by the boundary its content type names.",
            ),
            (
                ct.clone(),
                [part("x-bsv-payment", payment), close.clone(), "after".into()].concat().into_bytes(),
                "The multipart body has bytes after its closing boundary.",
            ),
            (
                ct.clone(),
                [part("x-bsv-payment", "{}"), close.clone()].concat().into_bytes(),
                "The multipart part x-bsv-payment is not a JSON object of derivationPrefix, derivationSuffix and transaction.",
            ),
            (
                ct.clone(),
                [
                    part("x-bsv-payment", &payment.replace("AAAA", "AAA")),
                    close.clone(),
                ]
                .concat()
                .into_bytes(),
                "The transaction of the multipart part x-bsv-payment is not valid base64.",
            ),
        ];
        for (content_type, body, sentence) in cases {
            let Err(error) = split_content_type(&content_type, body) else {
                panic!("{sentence}: no fault");
            };
            assert_eq!(error.to_string(), sentence);
            assert_eq!(error.status_code(), 400, "{sentence}");
            assert_eq!(error.error_code(), "ERR_MALFORMED_PAYMENT", "{sentence}");
            let json: serde_json::Value = serde_json::from_str(&error.to_json()).unwrap();
            let mut members: Vec<&String> = json.as_object().unwrap().keys().collect();
            members.sort();
            assert_eq!(members, ["code", "description", "status"], "{sentence}");
            assert_eq!(json["description"], sentence);
        }
    }
}
