# bsv-middleware-core

The runtime-free rules of BSV BRC-103/104 authentication and BRC-29 payment verification: what a server must
compute and decide, with no transport, no store, no clock and no network of its own. A host crate adapts these
rules to its runtime; `bsv-middleware-cloudflare` 0.8.0 is the Cloudflare Workers host.

## Install

```toml
bsv-middleware-core = "0.5.0"
```

The SDK requirement is bsv-rs 0.9.5 (caret: 0.9.5 or a later 0.9 patch, since core 0.5.0); core 0.4.0 provides a source API and an optional work limit.
Every door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400, 600 KiB) bytes of a payment, measured on the decoded transaction (below).
A script declined under a work bound the host names is the host's `Unverifiable` with
`WorkNotJudged`, naming the input and the cause: not judged (422 `ERR_PAYMENT_WORK` in the adapter).
The crates set no work bound themselves; every script is held to
`DEFAULT_STACK_MEMORY_LIMIT` (1,000,000) bytes of stack memory per stack unless the
host names another figure; bsv-rs advisory GHSA-7vx5-cf5p-5c48's ceiling for a 128 MB
isolate is 8,000,000.

A script this host declines memory for under that budget is **not judged**: the
budget is the host's memory bound, not a rule of the chain, and the answer is no
verdict on the payment. It is `Unverifiable` with
`UnverifiableReason::MemoryNotJudged { offset, txid, input, resource, budget,
attempted }`: the unproven transaction whose script was running, which is the
payment itself or one of its ancestors (bsv-rs runs the scripts of a transaction
only when it carries no merkle path of its own), and its input (from the payer's own
bytes), the resource (`Stack`, `AltStack`, `ElementSize`) and the budget in force at the door;
`PaymentVerdict::is_memory_decline()` names it. Its text (`reason.to_string()`) is
the description to give the payer, one sentence with the two ways out, the free one
first:

> Not judged: this host declined memory for the script of input 1 of transaction
> \<txid\>, an unproven transaction in this payment's BEEF (the payment itself or one
> of its ancestors). This host's memory bound is 1000000 bytes per stack: a bound of
> this host, not a rule of the chain, and no verdict on the payment. Present this
> payment again once transaction \<txid\> has its proof, or pay with other coins.

The adapter answers it 422 `ERR_PAYMENT_MEMORY`. The reference verifier runs under no
such ceiling and names no budget here. A host on the core answers and counts these
declines from the typed reason, with the adapter's own body and log line:

```rust,ignore
if let PaymentVerdict::Unverifiable { reason } = &verdict {
    if let UnverifiableReason::MemoryNotJudged { txid, input, resource, budget, .. } = reason {
        let at = input.map_or_else(|| "none".to_string(), |i| i.to_string());
        log::warn!("payment.not_judged code=ERR_PAYMENT_MEMORY resource={resource} txid={txid} input={at} payer={sender_identity_key}");
        // 422, before any catch-all arm; the description is the sentence above.
        let body = serde_json::json!({
            "code": "ERR_PAYMENT_MEMORY",
            "description": reason.to_string(),
            "resource": resource,
            "budget": budget,
            "txid": txid,
            "input": input,
        });
        return respond(422, body);
    }
}
```

### A payment longer than this host reads: not judged

Every verifying door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400, 600 KiB) bytes of a
payment, measured on the decoded transaction: the BEEF or transaction as bytes, never the length of an encoding
(base64, JSON, a header's value or a multipart part) that carried them. It refuses a longer one before it parses or
verifies any of it. A Worker's isolate is memory-limited, and a door bounds what it reads.
A door that takes a slice compares its length
before any reader is built; `verify_brc29_payment_stream` counts the bytes as it pulls
them from the source and pulls no further once it holds one byte past the figure, so no
reader and no tap sees a byte past it. A host that needs another figure names it with
`verify_brc29_payment_stream_with_limits` (`verify_brc29_payment_stream_with_memory_limit`
with a last `payment_bytes_limit: Option<usize>`; `None` means the default).

The reference's payment middleware (bsv-blockchain/ts-stack 57c5f13, `packages/middleware/payment-express-middleware`) names a figure for a payment carried in the body, 4 MiB of payment JSON by default (`src/index.ts:368`), refuses a larger part with 413 and the code `ERR_MALFORMED_PAYMENT`, and leaves a header-carried payment's size to the HTTP server. The status here matches the reference's (413). The code differs on purpose: `ERR_PAYMENT_SIZE`, because the payment is not judged, so it is not malformed. The default here is lower than the reference's. An ordinary payment is about a kilobyte (in 727 real payments the median was 1.2 KB and the largest 434 KB), and a host that must read a larger payment names its figure. The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.

The answer is `Unverifiable` with `UnverifiableReason::SizeNotJudged { size, budget }`
(`size` where the door knows it: a slice's length; `None` at a source door);
`PaymentVerdict::is_size_decline()` names it, and its text is the description, one
sentence:

> Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of
> a payment: a bound of this host, not a rule of the chain, and no verdict on the payment.
> Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller
> after the next block.

(With the size not known: "this payment is more than 614400 bytes, the most this host
reads of a payment", the rest the same.) The adapter answers it 413 `ERR_PAYMENT_SIZE`.
A host on the core answers and counts it beside the memory arm, before any catch-all:

```rust,ignore
if let PaymentVerdict::Unverifiable { reason } = &verdict {
    if let UnverifiableReason::SizeNotJudged { size, budget } = reason {
        let at = size.map_or_else(|| "none".to_string(), |s| s.to_string());
        log::warn!("payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size={at} budget={budget} payer={sender_identity_key}");
        let mut body = serde_json::json!({
            "code": "ERR_PAYMENT_SIZE",
            "description": reason.to_string(),
            "budget": budget,
        });
        if let Some(size) = size {
            body["size"] = serde_json::json!(size);
        }
        return respond(413, body);
    }
}
```

The SDK's `MerklePath` refuses a lone hashed leaf at a nonzero offset; the
payment refusal is payer-side and names the offset.
LOW's tower, the relay's door, Zanaadu's door and wallet-infra should follow
[the re-pin migration](CHANGELOG.md).

### A request's body: the auth layer's bounds

`body_bound` holds the rules a host's auth layer applies to a request's body before it authenticates the caller. The
figures are the host's, held in one `BodyBounds` value (`Default` is the three defaults; `BodyBounds::new`,
`with_max_request_body_bytes`, `with_max_held_body_bytes`, `with_body_deadline`):

- `DEFAULT_MAX_REQUEST_BODY_BYTES`, 8,388,608 (8 MiB, the reference auth middleware's figure): the most of one
  request's body the layer reads.
- `DEFAULT_MAX_HELD_BODY_BYTES`, 33,554,432 (32 MiB, four bodies at the bound): the most the layer holds at once in
  one isolate, each body charged as it arrives. The total bounds the bodies this layer is holding while their callers
  are not yet authenticated; it does not bound the bodies that authenticated requests' handlers are still holding,
  because a body is given back to the count when it is handed to the host, and a host bounds those by its own work.
  The total is one figure for the isolate and does not tell a known caller from an unknown one: the layer holds no
  session in the isolate, and telling them apart would cost a storage round trip before every read.
- `DEFAULT_BODY_DEADLINE`, 30 seconds (the reference auth middleware's figure): the longest the whole read of one body
  runs.

`BoundedBody::admit(&ledger, declared, budget, total)` comes first, before any byte is read: a declared length
(`declared_length(content_length)`, decimal digits only) over `budget` is `BodyRefusal::TooLarge { size: Some(..) }`.
Admission charges nothing to the isolate's `BodyLedger` and reserves nothing. `push(chunk)` then charges the chunk to
the `BodyLedger` under `total` before it keeps it (a chunk that would pass the total is not kept:
`BodyRefusal::BodiesFull`), keeps at most `budget` + 1 bytes in a buffer that grows with what has arrived, and is
`TooLarge { size: None }` once it holds one byte past `budget`; after either refusal the host pulls no further chunk.
`into_vec()` hands the bytes over and gives the charge back; dropping the value gives it back on every other path. The
host times the read against `body_deadline` and answers a body that has not ended in time with
`BodyRefusal::TimedOut { held, waited_ms, deadline_ms }`.

`BodyRefusal::status()` is 413 (`ERR_AUTH_BODY_TOO_LARGE`), 503 (`ERR_AUTH_BODIES_FULL`, with
`retry_after_seconds()`, 2) or 408 (`ERR_AUTH_BODY_TIMEOUT`); `to_json()` is the answer's body (`code`,
`description`, and for a 413 `budget` and `size` where a length was declared); `log_line()` is the one
`auth.body_refused` line. The descriptions:

- "This request's body is {size} bytes, and this host reads at most {budget} bytes of a request: a bound of this host."
- "This request's body is more than {budget} bytes, the most this host reads of a request: a bound of this host."
- "This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this
  host, not a fault of the request."
- "This request's body did not arrive within {seconds} seconds, the longest this host waits for one: a bound of this
  host."

The Workers adapter applies them at its three reads (a general message, the handshake, the session lane). The
defaults apply by themselves; to name its own figures a host calls the `_with_body_bounds` twin of its entry point:

```rust,ignore
let bounds = BodyBounds::default()
    .with_max_request_body_bytes(12 * 1024 * 1024)
    .with_max_held_body_bytes(48 * 1024 * 1024)
    .with_body_deadline(std::time::Duration::from_secs(20));
let auth = process_auth_with_body_bounds(req, &env, &auth_options, bounds).await?;
```

The reference auth middleware (bsv-blockchain/ts-stack 57c5f13) names 8 MiB for one request (`src/index.ts:52`), a
64 MiB total that each chunk is counted against as it arrives, answered 503 (`src/rawRequestBody.ts:19`, `:88-90`),
and a 30-second read answered 408 (`src/index.ts:2213`, `src/rawRequestBody.ts:101`). The bound on one request, the
deadline and the counting as a body arrives match the reference's. The total differs in figure, because a Worker's
isolate is memory-limited and serves several requests at once, and matches in the 503. The adapter's README lists
the other differences.

## Sources, multipart payments and work budgets

Core callers add `work_limit: None` to `verify_brc29_payment` and
`verify_brc29_payment_verified`. `verify_brc29_payment_stream` takes an
`AsyncByteSource`; `SliceSource` is the bounded-chunk slice wrapper.
Implement `HeaderService::mining_tip` for finality and coinbase maturity.
Missing context is a server-side `MiningContextUnavailable`, never a guessed verdict.

The adapter keeps its existing verify signatures with no budget. Read
`payment_work_limit(&env)?` once and pass it to `verify_brc29_payment_budgeted`
or `verify_brc29_payment_source`. `PAYMENT_WORK_LIMIT` is optional: absent or
blank means no bound, a positive decimal u64 bounds each unproven input,
and `0` or a non-number is `BadWorkLimit`, 500 `ERR_SERVER_MISCONFIGURED`.
A bound of `1000000` units per input is a working figure; a one-input P2PKH witness needs 490.
A resource decline is payer-side, 400 `ERR_PAYMENT_INVALID`, with the quote kept.
The bound is per input, not per request. The Worker's configured CPU cap bounds
total request work (Paid defaults to 30 seconds); this release adds no request clock.

After authentication, use `split_multipart_payment(&req, body)` and feed
`payment.transaction()` to the source verifier with `payment.prefix()` and
`payment.suffix()`. The original multipart body moves into `PaymentPart`;
only the handler payload is copied out, and base64 decodes in 3 KB chunks.
The x402 helper switches above **8,192 bytes of payment JSON**, when multipart
is advertised. It sends an `x-bsv-payment` JSON part and an optional binary
`body` part. This is the helper's threshold, replacing the design's approximate
16 KB. `prepare_multipart_payment` is removed in adapter 0.8.0: call `split_multipart_payment`.
BRC-104 authenticates the entire body before payment verification; its digest
path holds one body copy. Signed refusal payloads keep their existing shape.

`UrlHeaderService` uses `/findChainTipHeaderHex`, `/getChain`, and up to ten
`/findHeaderHexForBlockHash?hash=...` lookups to compute the tip's median time
past from its ancestry. Mainnet and testnet activation heights follow the SV
node's chain parameters. No candidate block time is guessed before CSV:
pre-CSV time locks decline without explicit context from a custom service.

The door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes of a payment. The release witness
`core/tests/stream_memory.rs` (ignored by default) runs the SDK's streaming reader alone over BEEF bodies of 16, 64 and
128 MB, and expects the door to answer each of them `SizeNotJudged` at the default.

## What it decides

**A payment check answers in six words, never a boolean:**

```rust
pub enum PaymentVerdict {
    Verified { satoshis: u64 },
    Underpaid { paid: u64, required: u64 },
    WrongScript { expected: String, actual: String },
    NoHeaderService,
    RootMismatch { height: u32, root: String },
    Unverifiable { reason: UnverifiableReason },
}
```

**The payment's bytes.** A payment of at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes is read once through the
streaming reader of bsv-rs 0.5 (0.5.0 at least; `transaction::verify_stream`), one element in hand, the scripts run; a
refusal of the bytes names the offset and the reader's kind. A longer one is `SizeNotJudged` (above). No count bound
lives here; the caller may bound work per input.

`verify_brc29_payment` runs, in order: the service gate (`None` is `NoHeaderService`, fail closed, before the bytes
are read); the reader (a valid BEEF whose unproven transactions spend the parent outputs it carries; invalid bytes
are `Unverifiable` with `InvalidBeef { offset, kind, .. }`, a refused spend `SpendRefused { txid, input, .. }`, at
the soonest fault in stream order); with no Atomic prefix, a transaction written last that no unproven entry of the
BEEF spends, by the reader's own answer (`last_entry_spend`; an entry proven by a BUMP is a mined transaction and is
not counted) (else `Unverifiable` with `SubjectNotLast { last, spent_by }`, the door's own answer: "This door judges
the transaction written last: write the payment last. The transaction written last is {last}; {spent_by}, written
before it, spends it."; the adapter's 400 `ERR_SUBJECT_NOT_LAST`; and where the reader cannot tell, a transaction
written last whose txid is also written earlier in the BEEF, `SubjectNotDetermined { last, reason }`, never an
accept: "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it:
{last}, written last, is also written before it. Write each transaction once with the payment last, or name the
payment with an Atomic prefix."; the adapter's 400 `ERR_SUBJECT_NOT_DETERMINED`); the subject's output (`WrongScript`, then `Underpaid`); a proof's presence (none
is `Unverifiable` with `NoProof { txid }`, the transaction whose proof is absent); then SPV through the header
service, each distinct root lowest height first: a root that differs from its header is `RootMismatch`; a root the
service could not answer makes the verdict `Unverifiable` with `HeaderLookupFailed { height, .. }`, a refusal (fail
closed, by the rule adopted 2026-10-08: an unchecked root is not evidence); every root matched is `Verified`.
`verify_brc29_payment_verified` answers the same with the subject's txid (`VerifiedPayment { satoshis, txid }`).

`UnverifiableReason` splits the class: `is_server_side()` is true for
`HeaderLookupFailed` and `MiningContextUnavailable` (the host's 5xx with the quote kept; the same payment retried later) and false for every
other reason (the payer's: the host's 4xx, no fields, another payment). `PaymentFault` (an `Err`) is the host's own
fault alone: the server's key does not derive. A payer's bytes never produce an `Err`.

Only `Verified` serves (`is_verified`; every other word `is_refused`). `verify_brc29_payment_structural_only` is
the named opt-out: the reader's structure with no script run, the output, the proof's presence, and the roots NOT
asked; a payment that passes is `Unverifiable` with `RootsUnchecked { satoshis, roots }` so the skip is visible; a
host that serves on that answer does so because its caller named the opt-out, never through the full check.

**The header service is a trait.** No URL lives in the core.

```rust
pub trait HeaderService {
    fn merkle_root(&self, height: u32)
        -> impl Future<Output = Result<Option<MerkleRoot>, ServiceError>>;
}
```

`Ok(Some(root))` is the header at that height, `Ok(None)` means not indexed yet, `Err` means the service could not
answer. A host implements it over whatever it has: an HTTP header service, a service binding, a cached header store,
a fixture (`LookupFn` wraps a closure).

**The stores are traits.** `PaymentPrefixStore` binds a derivation prefix to its first subject txid
permanently (M14, BRC-105). `claim_prefix` returns `PrefixClaim::{Won, Retaken, SameTransaction,
OtherTransaction, Unknown}`. Only `Won` and `Retaken` proceed to the wallet. A released record can be
re-taken only by its own txid; held and served records refuse even that txid. `release_prefix`
retains the binding forever. `Retaken` is a re-take of a released attempt answered by a store whose
re-take is exact, used by every door that shares the wallet identity: on it alone a door serves a
wallet answer of `accepted: true, isMerge: true`. Any other store answers a re-take `Won`. The adapter
provides `D1PrefixStore` (D1, answers `Retaken`) and `KvPrefixStore` (KV, answers `Won`).

**What a backend must offer.** A claim is one indivisible step against the backend: a
compare-and-set, an upsert under a unique key read back in the same transaction, or a
single-threaded actor that owns the key. No other claim of the key may come between the read that
decides a claim and the write that records it. With the feature `conformance`,
`store::conformance` is the kit that runs an implementation against its trait's laws: N claims of
one key, and N re-takes of a key claimed once and released, started together at every N from 2 to
33 by default (one winner); a release started together with N claims of its key (at most one
winner, and the record left as the winner count says); N releases started together, then N claims
(one winner); each N driven under every schedule of `conformance::schedules` (reversed, lockstep,
each claim held ahead in turn, and seeded random orders whose seed a violation names); the
sequential laws; a legacy record; and a fault that is `Err`. The kit's docs list every pair of a
trait's operations and the law that runs that pair together, or why there is none. It catches a
store whose claim or release can be interrupted between its read and its write when the claims
or releases one law starts together, under one of those poll orders at one of those N, break it
in that window; it runs no law with two releases and a claim at once, nor a release of a key no
claim holds; it does not order a backend's own I/O, and it runs on one thread. By default a
claim is held back for at most 64 passes (`HELD_PASSES`); a host raises the bounds with
`.sizes(..)`, `.held_passes(..)` and `.random(..)`. An `Err` under contention is a violation,
so a raised bound can also fail a store that never lets two claims win but answers `Err` after
waiting. The kit can show that a store races; it cannot show that a store never does. A host enables it in its development dependencies
and runs it in its own tests:

```rust,ignore
// [dev-dependencies] bsv-middleware-core = { version = "0.5.0", features = ["conformance"] }
let fail = |on: bool| store.fail(on); // the store's fault switch, if it has one
conformance::prefix_store(&store, "run-1").fault(&fail).run().await.unwrap();
```

`PaymentNonceStore` holds BRC-104 request nonces under their session; `ClaimStore` holds idempotency
keys, such as refund-once keys. Neither is for payment prefixes. All fail closed by contract:
a storage fault is an error, never a fresh claim. `MemoryStore` implements all three for tests
and single-process hosts. `PAYMENT_NONCE_SCOPE` is deprecated and retained as a legacy KV namespace.

## What else is here

- `brc29`: BRC-29 derivation (`expected_locking_script`, the sender's side, the derivation-prefix HMAC nonce)
  and the pays-us-correctly check (`verify_payment_output`). `payment_subject_txid` uses the same
  subject selection, from one parse of the bytes: the Atomic BEEF's named transaction, otherwise the last
  transaction, which no unproven entry may spend (else `SubjectNotLast`; `SubjectNotDetermined` where the reader
  cannot tell).
- `spv`: the per-root decision (`decide_root`, pinned by a table) and the loop over a proof's roots
  (`check_roots`: the first mismatch decides, the lowest unanswered height is the `HeaderLookupFailed` height).
- `brc104`: BRC-104 header names, the signed request and response payloads, the header pairs a message is sent as.
- `auth`: BRC-103 message build and verify over a `SessionBinding`: sign, verify against the SESSION's identity
  (the header is a claim), the handshake's `InitialResponse`, the signed general message that carries a response.
- `session_lane`: the MAC'd session lane (one handshake, then no wallet calls per request), pure.
- `refund` (feature `refund`): the refund key derivation and the `createAction` template signer.
- `types`: `AuthContext`, `PaymentContext`, `BsvPayment`.

## What is not here, by design

No HTTP request type, no fetch, no KV, no Durable Object, no SQL, no clock read, no logging. Every function takes
what it needs as data and answers with data; the host owns every side effect and every policy decision.

The one runtime-shaped thing in the dependency tree is the SDK's own: `bsv-rs`'s `auth` feature (the BRC-103
message types and the HMAC nonce) brings `tokio`'s sync and time primitives transitively. This crate uses none of
them, declares no executor, and its tests run on `tokio`'s current-thread runtime as a dev-dependency only.

## Conformance

`tests/conformance_brc29.rs` runs the implementation-neutral BRC-29 payment vectors
(`conformance/brc29-payment-vectors.json`, 22 cases, the stack review repository's owned file) through
`verify_brc29_payment` with a stub service, reading the file the way a second implementation does: from JSON only,
and checks the outcome as well as the word: only `Verified` serves; `spv-lookup-error` is refused as `Unverifiable`
with `fields.height` (the server's side); `spv-no-root` and `spv-incomplete-beef` are
refused as `Unverifiable` with no fields (the payer's side, the refusal naming the absent
transaction, nothing asked of the service). The copy under this crate's `conformance/` is shipped in the package so
the published crate runs the vectors on its own; the repository root's copy is pinned to the owner's bytes by
digest, and this copy byte-identical to it, by the Workers adapter's runner.

## Build

```bash
cargo test -p bsv-middleware-core --all-features
cargo clippy -p bsv-middleware-core --all-features --all-targets -- -D warnings
```

## License

MIT OR Apache-2.0.
