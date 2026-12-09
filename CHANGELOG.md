# Changelog

All notable changes to `bsv-middleware-cloudflare`. Versions below 1.0 may change public API between minor versions;
patch versions are additive unless a line below says otherwise.

## Core 0.5.0 and adapter 0.8.0 - 2026-12-09

- Both crates build on bsv-rs 0.9: the requirement is `bsv-rs = "0.9.5"` (caret, 0.9.5 or a later 0.9 patch), feature lists and Rust 1.88 unchanged; the adapter names its core exactly, `bsv-middleware-core = "=0.5.0"`. An adapter release names its core exactly: a caret requirement would let a fresh resolution take a later core, on another line of bsv-rs. Pinned by `the_adapter_names_its_core_exactly`. The public items that carry bsv-rs types are bsv-rs 0.9's, so a host moves to bsv-rs 0.9 with this release; the test Worker's lock (`tests/workerd/Cargo.lock`) resolves bsv-rs 0.9.5.
- The core's answers that differ, each as it is now (the core's changelog has them in full): the full check runs an unproven spend under bsv-rs 0.9's default evaluation mode (push-only unlocking scripts at version 1 or below alone; the Chronicle opcodes at every version); the per-stack memory budget bounds a script step's working memory as it bounds an element's storage (422 `ERR_PAYMENT_MEMORY` past it); the streaming reader judges a BEEF whatever the order of its entries, and asks the host's mining tip for a spend of a proven coinbase whichever of the two is written first; a script declined under the work bound a host names is the host's: the core's new `UnverifiableReason::WorkNotJudged { offset, txid, input, cause }`, not judged, answered 422 with the new code `ERR_PAYMENT_WORK` and one `payment.not_judged code=ERR_PAYMENT_WORK resource=Work` line, the quote kept, never 400 `ERR_PAYMENT_INVALID`; an input not judged for the payer's coin is `SpendRefused` (400) naming the cause, and for the host's tip or chain figures `MiningContextUnavailable` (503, server-side).
- The auth layer's certificate response (to a peer's `certificateRequest`) carries `initialNonce`, the session nonce, as the reference `Peer` writes it and as a bsv-rs peer requires it at intake.
- The stock payment door's output check reads a payment in one parse under bsv-rs 0.9's proportional parse budget at the core's `PAYMENT_PARSE_OVERHEAD_MULTIPLE` (96: above 68, the least multiple bsv-rs 0.9.5 states admits every element its reader admits on any target, so the budget refuses no element the reader admits); a parse of a payment at the figure holds at most 614,400 × 96 = 58,982,400 bytes, under half of a Worker isolate's 128 MB.
- A payment whose derivation prefix and suffix take the BRC-29 key id past the wallet's 800-character bound is the payer's 400: `ERR_INVALID_PAYMENT` at the stock door, read by the wallet refusal's class `InvalidParameter`.
- The auth layer authenticates a general request whose client signed a `multipart/form-data` content type whole, boundary and parameters included, as the reference (bsv-blockchain/ts-stack `authenticatedContentType`, its `AuthFetch` and express middleware) and bsv-rs 0.9's `AuthFetch` sign it, and a request whose client signed the media type alone (a row of `docs/REFERENCE-DIFFERENCES.md`): the door (`process_auth` and its twins) verifies the signature against the request's headers in the reference's form first and, for a multipart content type with parameters, by its media type alone second. Under the media type alone the signed body must open with the boundary the content type names, exactly: after `--` and the boundary the body carries a line break (a first part follows) or the closing `--` followed by nothing but one optional line break to the body's end (a form with no part); a request whose body does not (a header boundary that is a proper prefix of the body's own, for one) is refused as a signature that does not verify (401 `ERR_INVALID_AUTH`, unsigned), so a host that calls the auth layer and never reads the parts meets the rule too. The auth layer and every parts' reader of this crate (`split_multipart_payment`, the stock door's) hold this one comparison. Every other content type is read by its media type alone. `CloudflareTransport::extract_auth_message` keeps the media-type form. New: `CloudflareTransport::extract_auth_message_digests` gives every candidate digest in order, the content type whole first, then (a multipart content type with parameters, and only where the body opens with its boundary) by its media type alone; a host that verifies by itself tries each, as `process_auth` does. `extract_auth_message_digest` gives one digest, the last candidate: a host that verifies with it refuses a multipart request whose client signed the content type whole (the reference's client and bsv-rs 0.9's `AuthFetch` sign it so) when the body opens with its boundary; such a host moves to `extract_auth_message_digests`, or to `process_auth`. `bsv_middleware_core::brc104::signable_request_header_forms` gives both forms, and a door that verifies against its second reads it only for a body that opens with the boundary the content type names.
- The auth layer reads a request's signed headers, and signs a response's, by bsv-rs 0.9.5's lists (`auth::transports::signed_request_headers` and `signed_response_headers`, through the core's `brc104` functions): names ordered as the reference's `localeCompare` orders them, `x-bsv-auth*` unsigned. A request that signs a header name twice is 401 `ERR_INVALID_AUTH` in bsv-rs's words; `sign_json_response` answers an `Err` when its `extra_headers` carry a signed name twice. A header whose name begins `content-type` beyond the exact name is signed as bsv-rs 0.9.5's list signs it, a row of `docs/REFERENCE-DIFFERENCES.md`. Pinned by `a_request_signed_by_bsv_rs_auth_fetch_with_names_in_its_order_authenticates` and `a_header_whose_name_begins_content_type_is_signed_as_bsv_rs_lists_it`.
- The auth layer reads the `x-bsv-auth-identity-key` header in the reference's one form (bsv-blockchain/ts-stack `auth-express-middleware`, `isCompressedPublicKey`): `02` or `03` and the x coordinate as 64 hex digits, either case, a point on the curve written as the key writes itself. Any other text (an uncompressed `04` or hybrid `06`/`07` key, an odd length, an x at or past the field prime) is refused as a malformed message, 401 `ERR_INVALID_AUTH`, before any session is asked. A client sends its key in that form; a BRC-100 wallet's identity key is in it. Pinned by `the_identity_key_header_is_read_in_the_compressed_form_alone`.
- A certificate response a bsv-rs 0.9.5 `Peer` sends is taken by the handshake route, and the same with its fields in another order, in the 0.8 line's member names, or with a keyring entry in non-canonical base64 is refused (401). Pinned by `a_certificate_response_from_a_bsv_rs_peer_is_taken_and_its_other_forms_refused`.
- The auth layer validates a peer's certificates with bsv-rs 0.9's `validate_certificates`, which checks each certificate against the requested set and takes at most 100 in a message.
- Session nonces and derivation prefixes are issued and checked by bsv-rs 0.9's nonce helpers. Across the 0.8 and 0.9 lines of bsv-rs a door does not verify every prefix the other line issued: none issued on 0.9 is verified on 0.8, and about 1 in 256 issued on 0.8 is not verified on 0.9 (bsv-rs's public migration page, https://github.com/Calhooon/bsv-rs/blob/v0.9.5/docs/MIGRATION-0.9.md, section 5, its first row). A derivation prefix this door issued does not expire, and issuing one records nothing: the door keeps no list of the challenges it has issued, so no moment can be read at which none is outstanding. A payer whose prefix the door does not verify is answered 400 `ERR_INVALID_DERIVATION_PREFIX` with no challenge in the answer, its description: "The X-BSV-Payment-Derivation-Prefix header is not valid: ask for a new challenge by sending the request again without a payment; a payment already sent is the host's to settle or return." The payer's client asks again without a payment and is given a fresh challenge; the door has not taken the payment that payer sent, and a payer whose wallet broadcast it before the paid retry has paid an output the host's wallet has not internalized. Deploy each Worker at 100 percent at once; a host that keeps its own quote lifetime swaps when no quote it issued is alive. Session nonces are looked up by the session, not verified across the lines.
- The stock payment door's 402 names the transports the entry point that answers it reads. `process_payment_with_storage` and `process_payment_with_storage_signed`, given the request alone, read the `x-bsv-payment` header and name `header`. The new `process_payment_with_storage_and_body` and `process_payment_with_storage_signed_and_body` take the request's body as well (the bytes the auth entry points hand back), also read a payment sent in a `multipart/form-data` body in the reference's form (the part `x-bsv-payment` carrying the payment JSON, then the part `body` carrying the request's own payload with its content type), and name `header,multipart`. Beside the result they return the new `PaymentRequestBody` (`body`, `content_type`): what the host's handler reads in place of the request's body, the part `body` for a payment sent in a multipart body and the request's body as it came otherwise. One payment source: a payment both in the header and in a part, or a multipart body that is not that form with no payment header, is 400 `ERR_MALFORMED_PAYMENT` before anything is claimed; a payment part longer than the base64 of the door's figure and 4,096 bytes is 413 `ERR_PAYMENT_SIZE`, not judged; a multipart body with no part named `x-bsv-payment` is the request's own. A host whose payers' clients send a payment past 8,192 bytes of JSON, or a paid multipart request, in a multipart body calls the `_and_body` entry points and hands its handler the returned payload.
- The 402's description tells the payer each form the answer offers: at a door that reads the header alone, the reference's sentence, "A BSV payment is required. Provide the X-BSV-Payment header." (bsv-blockchain/ts-stack 57c5f13, `payment-express-middleware/src/index.ts:208`); at the `_and_body` doors, that sentence and the multipart form, the payment as the part `x-bsv-payment` and the request's body as the part `body`. Pinned by `the_402_names_each_form_it_offers` and the reference client's check.
- New page `docs/REFERENCE-DIFFERENCES.md`: one row for each place the payment door knowingly answers a situation otherwise than the reference's payment middleware (bsv-blockchain/ts-stack `57c5f130`): the situation, the reference's status and code, this door's, and the reason in one line.
- `issue_refund` (feature `refund`): a merge bsv-rs refuses while the refund's Atomic BEEF is built is `RefundError::BeefConstruction`.
- `UrlHeaderService`'s mining tip is built through bsv-rs 0.9's `ChainTip` constructor; a host's own `HeaderService::mining_tip` builds it as `ChainTip::new(height, median_time_past).with_genesis_height(..).with_csv_height(..)`.
- The stock payment door (`process_payment_with_storage` and its twins `_signed`, `_and_body`, `_signed_and_body`) takes a payment only as Atomic BEEF (BRC-95), as the reference's door does (bsv-blockchain/ts-stack 57c5f13, `payment-express-middleware/src/index.ts:105-126`, `parseAtomicPayment`): a payment with no Atomic prefix is 400 `ERR_INVALID_PAYMENT`, its description "The payment transaction is not an Atomic BEEF: send the payment as Atomic BEEF (BRC-95), the form a BRC-100 wallet's createAction returns.", before the prefix is claimed or the wallet called, the quote kept. The door hands the wallet the transaction the prefix names and its own dependency closure alone, written by bsv-rs's `Beef::to_binary_atomic`, not what else the bundle carried, and `PaymentContext::tx` is that Atomic BEEF in base64. A BRC-100 wallet's `createAction` returns Atomic BEEF, and the reference's client and the clients in use send it unchanged. Pinned by `a_payment_with_no_atomic_prefix_is_400_err_invalid_payment_before_the_prefix_and_the_wallet` and `the_wallet_is_handed_the_declared_payment_and_its_closure_alone`.
- The stock payment door's answers have the reference's statuses and codes (bsv-blockchain/ts-stack 57c5f13, `payment-express-middleware/src/index.ts`), from one table both renderers write (`wire_class`), pinned by `every_answer_has_the_references_status_and_code`: a wallet result that is not newly accepted (`accepted` not `true`, or `isMerge` present and not `false`, `index.ts:166-175`) is 409 `ERR_PAYMENT_REPLAYED` (`:306-308`), never a new challenge, its body naming the payment's `txid` and `derivationPrefix` beside the reference's members, for a payer or a host to settle it by hand; the same payment presented again is 409 `ERR_PAYMENT_REPLAYED`, "This payment was already used." (`:333-335`), before the wallet; a challenge whose derivation prefix cannot be made is 503 `ERR_PAYMENT_UNAVAILABLE` (`:210-213`); a payment whose prefix, suffix or transaction is not canonical base64 is 400 `ERR_MALFORMED_PAYMENT`, "The X-BSV-Payment header is malformed." (`:88-96`, `:447-456`), answered by the door, before the prefix is claimed; a fault of the server's own (no header service, its key does not derive) is 500 `ERR_PAYMENT_INTERNAL` (`:420-440`). The door's one 402 is the challenge to a request that carries no payment (`no_presented_payment_is_answered_a_fresh_402`). Every 503 of the door carries `retryable: true` and `Retry-After: 5`, signed where the door signs: a fault of the store that records payments, a root the header service could not check, a challenge that cannot be made. A host or a client that reads these answers: a 409 `ERR_PAYMENT_REPLAYED` asks for no new payment, and a 503 with `retryable: true` is retried with the same payment after `Retry-After`.
- The payment's figure, `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400 bytes), is measured at every door on the decoded transaction: the bytes of the BEEF or transaction the payment's `transaction` member decodes to, never the length of the `x-bsv-payment` header's value or of the multipart part as presented. The stock door computes it from the member's base64 length before decoding; the multipart part as presented is read up to the base64 of the figure and 4,096 bytes for the JSON's other members, and a longer part is 413 `ERR_PAYMENT_SIZE` with no size named. The README, the docs, `docs/REFERENCE-DIFFERENCES.md` and the doc comments say so.
- A multipart request with no part named `x-bsv-payment`, a form with no part at all (`--{boundary}--`) included, is no payment at the `_and_body` doors, as the reference's door reads it (`multipartPayment.ts:117-147`, `index.ts:266`): the 402 challenge, the body handed on as it came. Pinned by `a_multipart_request_with_no_payment_part_gets_the_402`. The README states the largest payment by each transport: 614,400 bytes of decoded transaction by multipart (the door's figure), under 96,000 bytes of decoded transaction by the header (Cloudflare's 128 KB of request headers in total, base64).
- The auth layer's handshake takes a client session nonce of 32 bytes, the form clients in use send, as it takes the canonical 48-byte form the reference's clients write; `docs/REFERENCE-DIFFERENCES.md` has a new section, "Forms this door also reads", with this row and the others where this door reads a looser form than the reference's middleware takes because clients in use send it, each withdrawn at a date the host's owner names. Pinned by `a_32_byte_and_a_48_byte_client_session_nonce_are_both_taken`.
- The reference's own client checks this repository: the CI job `reference-client` builds the door test Worker (`tests/workerd/door`: the auth door and the stock payment door, and a stub wallet storage server) and drives it in workerd with `AuthFetch` of `@bsv/sdk` 4.2.0 (the version of bsv-blockchain/ts-stack 57c5f130) and a wallet that signs and holds no coins (`tests/workerd/reference-client.mjs`): the handshake with a 32-byte and a 48-byte client nonce; the 402 and its four headers; a paid request by header and by multipart (a payment over 8,192 bytes); a payment that is not Atomic BEEF (400 `ERR_INVALID_PAYMENT`); a payment presented twice (409 `ERR_PAYMENT_REPLAYED`); a multipart request with no payment part (402); a wallet that does not accept (409, never a fresh 402); a wallet that throws (400 `ERR_PAYMENT_FAILED`); the payment store down (503 `ERR_PAYMENT_UNAVAILABLE`, `retryable`, `Retry-After`); a payment past the door's figure (413 `ERR_PAYMENT_SIZE`). After each refusal the client has made exactly one payment.
- At the verifier a host calls itself (`verify_brc29_payment*`, `verify_brc29_payment_output`, the core's `verify_payment_output` and `payment_subject_txid`), a payment BEEF with no Atomic prefix is judged by the transaction written last, and that transaction must be one no unproven entry of the same BEEF spends (no input of such an entry names it, whichever output). The door reads bsv-rs's own answer (`StreamVerifier`/`AsyncStreamVerifier::last_entry_spend` at the end of the stream, `Beef::last_entry_spend` on the output check's one parse); an entry proven by a BUMP is a mined transaction whose root the door holds to a header, and is not counted. When an unproven entry spends it, every verifying function that takes a subject from a BEEF answers the core's new `UnverifiableReason::SubjectNotLast { last, spent_by }` (the verifier's own answer; the enum takes a new reason in a minor release): `PaymentVerifyError::response_class()` answers it (400, `ERR_SUBJECT_NOT_LAST`) and `PaymentVerifyError::subject_not_last_body()` gives the same body. The description: "This door judges the transaction written last: write the payment last. The transaction written last is {last}; {spentBy}, written before it, spends it." Where the reader cannot tell whether an entry spends the transaction written last (at these doors, a transaction written last whose txid is also written earlier in the BEEF, in full or as a txid alone), every such function answers the core's new `UnverifiableReason::SubjectNotDetermined { last, reason }`, never an accept, and `response_class()` answers it (400, `ERR_SUBJECT_NOT_DETERMINED`). The description: "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: {last}, written last, is also written before it. Write each transaction once with the payment last, or name the payment with an Atomic prefix." A BEEF with an Atomic prefix is judged by the transaction the prefix names. New public items: `ERR_SUBJECT_NOT_LAST`, `ERR_SUBJECT_NOT_DETERMINED`, `PaymentVerifyError::subject_not_last_body`.
- A host that matches `PaymentVerifyError` or the core's `UnverifiableReason` (non-exhaustive) with a catch-all takes the status and the code from `PaymentVerifyError::response_class()` in that arm, so a class added later (`ERR_SUBJECT_NOT_LAST`, `ERR_SUBJECT_NOT_DETERMINED` in this release) surfaces by itself.
- The stock payment door serves a payment presented again after an attempt with it ended in a wallet error at a door of the same claim store, when the wallet answers `accepted: true, isMerge: true` and the claim store answers the core's new `PrefixClaim::Retaken` (the claim re-taken from an attempt released in that store, by whichever door of the store released it: the claim does not read the door). The payment is served once across every door of that store. `D1PrefixStore` answers `Retaken`: its claim is one D1 batch, a read, the upsert and a read, and a changed row that was there before is the re-take. `KvPrefixStore` answers a re-take `Won` (two re-takes can both win on KV), and on it, as on any fresh claim, a merge is the reference's 409 `ERR_PAYMENT_REPLAYED`; `accepted` not `true` is 409 everywhere. The rule holds where every door that shares a wallet identity (one server key) uses one claim store. A host that implements `PaymentPrefixStore` itself answers a re-take of a released record `Retaken` only when its re-take is exact and every door that shares the wallet identity claims through it, and `Won` otherwise; `payment_prefix_gate` proceeds on `Retaken` as on `Won`. `docs/REFERENCE-DIFFERENCES.md` has the row. Pinned by `a_retry_after_a_wallet_error_that_the_wallet_recorded_is_served_once`, `on_a_store_with_no_compare_and_set_a_merge_is_409`, `a_payment_served_at_one_door_and_presented_at_another_is_409`, `the_claims_sql_on_sqlite` and the reference client's merge checks.
- A wallet call that ends in an error is the reference's 400 `ERR_PAYMENT_FAILED` with the door's own description: "The payment could not be accepted. Nothing was served. Present this same payment again; if it is refused again, ask for a new challenge and pay with a new transaction. The payment already sent is the host's to settle or return." The wallet's text goes to one logged line, `payment.wallet_error txid=.. derivationPrefix=.. error=..`, never to the payer. Pinned by `a_wallet_that_throws_is_answered_the_doors_sentence_not_the_wallets_text`.
- The 409 of a payment the wallet did not take as new names the payment whole: `txid`, `derivationPrefix`, `derivationSuffix` and the payer's `senderIdentityKey`, and the door logs one line with the same four (`payment.wallet_rejected ...`), for a host to settle the payment by hand.
- A payment that carries the Atomic BEEF prefix and cannot be read (its bytes are not a BEEF the door reads, or they pass the parse budget) is 400 `ERR_INVALID_PAYMENT` with its own description, "The payment transaction carries the Atomic BEEF prefix and could not be read: its bytes are not a BEEF this door reads, or they pass the door's parse budget. Send the payment as the wallet's createAction returned it."; a payment with no Atomic prefix keeps its description.
- A multipart part's name is its disposition's `name` parameter, never text inside another parameter such as `filename`.
- The boundary parameter of a multipart content type is read exactly: its name in any letter case, compared with white space trimmed on both sides (`boundary =x` is the boundary, and a second one where another stands); a content type that gives it twice, whose quoted value holds `;`, `"` or `\`, or whose value carries a quote at one end only or inside a value that is not quoted, names no boundary, and its body is not read (`split_multipart_payment` answers `MalformedPayment`; under the media-type signing form the auth layer refuses it).
- The parts' readers read one part at a time and stop at the first part they refuse: once the payment part is read, a third part, a name other than `x-bsv-payment` and `body`, or a name given twice is refused there, and no part after it is read.
- A multipart payment body that is not the form is answered 400 `ERR_MALFORMED_PAYMENT` with a sentence that says what is wrong with the body, each fault its own, by `split_multipart_payment` and by the stock door's `_and_body` entry points: the content type names no boundary; the body does not open with the boundary its content type names; a part's headers do not end in a blank line, are not UTF-8 text, or give no form-data name; a part not closed by the boundary; bytes after the closing boundary; a form with no part; a third part; a part named other than `x-bsv-payment` and `body`; a part named twice; no part named `x-bsv-payment` (`split_multipart_payment`); a payment part that is not UTF-8 text, or not a JSON object of `derivationPrefix`, `derivationSuffix` and `transaction`, or whose transaction is not valid base64 (`split_multipart_payment`); a payment part longer than the door reads beside a payment in the `x-bsv-payment` header. A payment both in the header and in a part is answered "The multipart payment is malformed: send one payment, either in the X-BSV-Payment header or as the multipart part x-bsv-payment beside the part body." `AuthCloudflareError::MalformedPayment`'s description is the sentence it carries. Every answer keeps its status, its code and its members. Pinned by `each_multipart_fault_has_its_own_sentence`, `each_multipart_fault_is_answered_with_its_own_sentence` and `every_answer_keeps_its_status_code_and_members`.
- The unsigned entry points (`process_payment_with_storage`, `process_payment_with_storage_and_body`) say in their docs that a client that reads only BRC-104-signed answers (the reference's `AuthFetch`) cannot read their answers; such a door calls the `_signed` entry points.
- `docs/REFERENCE-DIFFERENCES.md` gains rows for the multipart forms this door reads and the reference refuses (a `body` part with no content type; other part headers, the header block's bound, the disposition's form, the boundary's form) and for the auth door's answer to an identity-key header that is not a compressed key (401 `ERR_INVALID_AUTH` here, 400 `ERR_AUTH_MALFORMED` at the reference).
- New, under the `refund` feature: `refund::issue_refund_from_payment(server_key, client_identity_key, &PaymentOutpoint { txid, vout }, payment_satoshis, satoshis, description, originator, storage_url) -> Result<RefundInfo, PaymentRefundError>`. The refund's transaction has one input, the payment's output named by its outpoint, signed by the template signer from the derivation data the storage server returns for it; it pays the client at output 0, and when the refund is less than the largest the rest returns to the server's wallet as the change the server adds. The action is labelled `refund <txid>.<vout>` (`PaymentOutpoint::refund_label`).
- The amount: `refund::largest_full_refund(payment_satoshis)` is the payment less `refund::payment_refund_fee()`, 23 satoshis (one input counted at a 106-byte unlock, the refund and one change output, at 101 satoshis per 1,000 bytes, rounded up; `REFUND_UNLOCK_BYTES`, `REFUND_FEE_RATE_SATS_PER_KB`). These are the fee model of a storage server that builds at 101 satoshis per 1,000 bytes and counts a 106-byte unlock, as the `bsv-wallet-infra-cloudflare` storage server does; the default server (`storage_url: None`) is not established to use this fee model, and a server whose fee differs answers `UnexpectedTemplate`, with nothing signed. A refund above it is `PaymentRefundError::AboveLargest { asked, largest }` before any call; a refund of 0 is `ZeroAmount` and a txid that is not 64 hex characters `InvalidOutpoint`, also before any call.
- The `createAction` request carries the options member `namedInputsOnly: true`. The template is checked to spend the named output alone; any other template is aborted (`UnexpectedTemplate`).
- The server: the refund names the payment's own output as an input, an output the server received as a wallet payment, so it needs a storage server that lets such an output be named as an input, as the `bsv-wallet-infra-cloudflare` storage server does; the default server (`storage_url: None`) is not established to. A server that refuses it answers the error of its `createAction`, `PaymentRefundError::Refund(RefundError::CreateAction(_))` with the server's words, nothing signed.
- The server's refusal of the named output is `PaymentRefundError::InputUnavailable { debug }`, the server's words in `debug` only. Before signing, the template must be the payment output alone at `payment_satoshis` and paid by `client_identity_key`, the refund at output 0, at most one more output (the server's change), and a fee of exactly `payment_refund_fee()`; any other template is aborted (`abortAction`) and answers `UnexpectedTemplate`, nothing signed or sent. Other failures before signing are `PaymentRefundError::Refund(RefundError)`, as `issue_refund` answers them.
- After signing, the signed transaction is read back and the AtomicBEEF is built before `processAction`; when either does not check, the action is aborted and the answer is `NotSent { txid, debug }`. A failed `processAction` call is `ProcessAction { txid, debug }`, and an answer that lists the refund as `failed` is `SendFailed { txid, debug }`. `PaymentRefundError::txid()` gives the txid of every error after signing. `Ok` means the calls were made and the signed refund was handed to the server; it does not say what became of it.
- New: `refund::refund_status(server_key, &PaymentOutpoint, refund_txid, storage_url) -> Result<RefundStatus, PaymentRefundError>` reads the refund by `listActions` under its label: `Taken` (`unproven` or `completed`), `NotTaken` (`sending`), `Failed` (`failed`; answered only by a server that lists failed actions), `Unknown` (any other status) or `Missing` (no listed action with that txid; `listActions` may leave out a failed action and one not yet processed). No answer is final. A refund is retried only through `issue_refund_from_payment`, on the same output. `RefundStatus` is `#[non_exhaustive]`. Each call makes three calls to the server, which reads through the wallet's live actions to answer `listActions`: read it when needed, not on a schedule.
- A refund is retried only through `issue_refund_from_payment`, on the same output, never from other coins.
- `issue_refund`, `RefundInfo` and `RefundError` keep their shapes.
- Migration: a lock move to adapter 0.8.0 / core 0.5.0 and bsv-rs 0.9.5, with the `ChainTip` constructor above where a host builds one, and a caller of the core's `brc104::signable_request_headers` or `signable_response_headers` handles their `Err` (a signed name given twice). The deprecated `prepare_multipart_payment` is removed: call `split_multipart_payment` after authentication. A host that keeps the header-only entry point (`process_payment_with_storage` or `process_payment_with_storage_signed`) on this release advertises the header alone on its 402 (that entry point reads no body): to keep offering multipart, call the `_and_body` entry point (`process_payment_with_storage_and_body` or `process_payment_with_storage_signed_and_body`). A caller of the core's `auth::generate_random_nonce` handles its `Result`: when the randomness source fails no nonce is issued, the caller is handed `AuthError::Config`, and the auth layer builds no message with it (the core's changelog). A host that builds `AuthCloudflareError::MalformedPayment` itself writes its answer's sentence in it. No other call shape of these crates moves. A host that calls bsv-rs itself (its own nonce, key or wallet calls) takes bsv-rs's own migration for those calls: https://github.com/Calhooon/bsv-rs/blob/v0.9.5/docs/MIGRATION-0.9.md. The 22 vectors are unchanged.

## Adapter 0.7.10 - 2026-12-08

- New, under the `refund` feature: `refund::issue_refund_from_payment(server_key, client_identity_key, &PaymentOutpoint { txid, vout }, payment_satoshis, satoshis, description, originator, storage_url) -> Result<RefundInfo, PaymentRefundError>`. The refund's transaction has one input, the payment's output named by its outpoint, signed by the template signer from the derivation data the storage server returns for it; it pays the client at output 0, and when the refund is less than the largest the rest returns to the server's wallet as the change the server adds. The action is labelled `refund <txid>.<vout>` (`PaymentOutpoint::refund_label`).
- The amount: `refund::largest_full_refund(payment_satoshis)` is the payment less `refund::payment_refund_fee()`, 23 satoshis (one input counted at a 106-byte unlock, the refund and one change output, at 101 satoshis per 1,000 bytes, rounded up; `REFUND_UNLOCK_BYTES`, `REFUND_FEE_RATE_SATS_PER_KB`). These are the fee model of a storage server that builds at 101 satoshis per 1,000 bytes and counts a 106-byte unlock, as the `bsv-wallet-infra-cloudflare` storage server does; the default server (`storage_url: None`) is not established to use this fee model, and a server whose fee differs answers `UnexpectedTemplate`, with nothing signed. A refund above it is `PaymentRefundError::AboveLargest { asked, largest }` before any call; a refund of 0 is `ZeroAmount` and a txid that is not 64 hex characters `InvalidOutpoint`, also before any call.
- The `createAction` request carries the options member `namedInputsOnly: true`. The template is checked to spend the named output alone; any other template is aborted (`UnexpectedTemplate`).
- The server: the refund names the payment's own output as an input, an output the server received as a wallet payment, so it needs a storage server that lets such an output be named as an input, as the `bsv-wallet-infra-cloudflare` storage server does; the default server (`storage_url: None`) is not established to. A server that refuses it answers the error of its `createAction`, `PaymentRefundError::Refund(RefundError::CreateAction(_))` with the server's words, nothing signed.
- The server's refusal of the named output is `PaymentRefundError::InputUnavailable { debug }`, the server's words in `debug` only. Before signing, the template must be the payment output alone at `payment_satoshis` and paid by `client_identity_key`, the refund at output 0, at most one more output (the server's change), and a fee of exactly `payment_refund_fee()`; any other template is aborted (`abortAction`) and answers `UnexpectedTemplate`, nothing signed or sent. Other failures before signing are `PaymentRefundError::Refund(RefundError)`, as `issue_refund` answers them.
- After signing, the signed transaction is read back and the AtomicBEEF is built before `processAction`; when either does not check, the action is aborted and the answer is `NotSent { txid, debug }`. A failed `processAction` call is `ProcessAction { txid, debug }`, and an answer that lists the refund as `failed` is `SendFailed { txid, debug }`. `PaymentRefundError::txid()` gives the txid of every error after signing. `Ok` means the calls were made and the signed refund was handed to the server; it does not say what became of it.
- New: `refund::refund_status(server_key, &PaymentOutpoint, refund_txid, storage_url) -> Result<RefundStatus, PaymentRefundError>` reads the refund by `listActions` under its label: `Taken` (`unproven` or `completed`), `NotTaken` (`sending`), `Failed` (`failed`; answered only by a server that lists failed actions), `Unknown` (any other status) or `Missing` (no listed action with that txid; `listActions` may leave out a failed action and one not yet processed). No answer is final. A refund is retried only through `issue_refund_from_payment`, on the same output. `RefundStatus` is `#[non_exhaustive]`. Each call makes three calls to the server, which reads through the wallet's live actions to answer `listActions`: read it when needed, not on a schedule.
- A refund is retried only through `issue_refund_from_payment`, on the same output, never from other coins.
- `issue_refund`, `RefundInfo` and `RefundError` are unchanged. Core unchanged (0.4.8). The 22 vectors are unchanged.
- Migration: none; a lock move to adapter 0.7.10.

## Core 0.4.8 and adapter 0.7.9 - 2026-11-28

- Both SDK floors move from `bsv-rs = "0.8.14"` to `bsv-rs = "0.8.15"` (caret, so a later 0.8 patch resolves), feature lists and Rust 1.88 unchanged; the adapter depends on core `0.4.8`. A requirement of `"0.8.15"` admits no bsv-rs below it, so a host's lock holds 0.8.15 or later.
- bsv-rs 0.8.15 is the patched version named by six published bsv-rs advisories: GHSA-f2rq-878r-pgxv, GHSA-jx5m-j63r-7fgw, GHSA-pfv3-7r7f-mhgh, GHSA-jjhc-7hvh-c3hm, GHSA-mp9c-g2q9-q3qw and GHSA-jgrp-wvcx-vxf3.
- The change is the two manifests, the test Worker's lock (`tests/workerd/Cargo.lock`), version lines in the documents and one sentence of documentation (below); no code changes in either crate. The 22 vectors are unchanged.
- The payment figure (614,400 bytes) was read again at this pin and stays as it is. The sentence on it in the READMEs and the doc comments now reads: "The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it."
- Migration: a lock move to adapter 0.7.9 / core 0.4.8 and bsv-rs 0.8.15 (an exact pin on bsv-rs moves by hand). No call shape moves.

## Core 0.4.7 and adapter 0.7.8 - 2026-11-28

- The auth layer bounds a request's body before it authenticates the caller, at its three reads: a general message (`process_auth*`), the handshake (`/.well-known/auth`) and the session lane (`process_auth_lane*`). One bounded reader runs at each, in this order, before any session is looked up or written and before any signature is verified: a declared `Content-Length` over `max_request_body_bytes` is refused with nothing read, the declared length's only use (it charges nothing and reserves nothing); then the body is read from the request's stream as it arrives, each chunk charged to the total (below) before it is kept, into one buffer that grows with what has arrived and never has room for more than `max_request_body_bytes` + 1 bytes, and refused once it holds one byte past the figure, with no further chunk pulled. Both refusals are 413 `ERR_AUTH_BODY_TOO_LARGE`. That buffer is the `body` the host receives.
- The total across requests. The layer keeps one count per isolate of the request-body bytes it holds at this moment. A body is charged as it arrives; a chunk that would take the count past `max_held_body_bytes` ends that body's read, 503 `ERR_AUTH_BODIES_FULL` with `Retry-After: 2`, and everything the body had charged is given back. A body is counted from its first byte until the layer hands it to the host (the `body` of `AuthResult::Authenticated` or `LaneAuthResult::Laned`, the host's from then on) or drops it, on every path: an answer, a refusal, a fault, a request that goes away while it is read. The total bounds the bodies this layer is holding while their callers are not yet authenticated; it does not bound the bodies that authenticated requests' handlers are still holding, because a body is given back to the count when it is handed to the host, and a host bounds those by its own work. The total is one figure for the isolate and does not tell a known caller from an unknown one: the layer holds no session in the isolate, and telling them apart would cost a storage round trip before every read.
- The deadline. The whole read of a body, not each chunk, has `body_deadline` to complete; a body that has not arrived in full by then is not read further, 408 `ERR_AUTH_BODY_TIMEOUT`, everything it had charged is given back, and no session or signature work is done for it. The timer is the Worker's (`worker::Delay`, `setTimeout`).
- The figures, all this host's, in the new `BodyBounds` (`max_request_body_bytes`, default `DEFAULT_MAX_REQUEST_BODY_BYTES` = 8,388,608, 8 MiB, the reference's figure; `max_held_body_bytes`, default `DEFAULT_MAX_HELD_BODY_BYTES` = 33,554,432, 32 MiB, four bodies at the default bound; `body_deadline`, default `DEFAULT_BODY_DEADLINE` = 30 seconds, the reference's figure; `BodyBounds::new` (the bound and the total, the deadline at its default), `with_max_request_body_bytes`, `with_max_held_body_bytes`, `with_body_deadline`; a later figure joins without changing a host's code). `AuthMiddlewareOptions` is unchanged. The defaults apply by themselves: `process_auth`, `process_auth_do`, `process_auth_with_storage`, `process_auth_lane` and `process_auth_lane_with_storage` keep their signatures and apply `BodyBounds::default()`. To name its own figures a host calls the twin with the suffix `_with_body_bounds` (`process_auth_with_body_bounds`, `process_auth_do_with_body_bounds`, `process_auth_with_storage_with_body_bounds`, `process_auth_lane_with_body_bounds`, `process_auth_lane_with_storage_with_body_bounds`), the same arguments and a last `bounds`:
  `let bounds = BodyBounds::default().with_max_request_body_bytes(12 * 1024 * 1024).with_max_held_body_bytes(48 * 1024 * 1024);`
  `let auth = process_auth_with_body_bounds(req, &env, &auth_options, bounds).await?;`
  A host names a total at least its bound on one request.
- The answers, unsigned, with the CORS headers: `{"code":"ERR_AUTH_BODY_TOO_LARGE","description":"This request's body is {size} bytes, and this host reads at most {budget} bytes of a request: a bound of this host.","budget":..,"size":..}` for a declared length; the same without `size`, and the description "This request's body is more than {budget} bytes, the most this host reads of a request: a bound of this host.", where the read stopped; `{"code":"ERR_AUTH_BODIES_FULL","description":"This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this host, not a fault of the request."}`; `{"code":"ERR_AUTH_BODY_TIMEOUT","description":"This request's body did not arrive within {seconds} seconds, the longest this host waits for one: a bound of this host."}`. Each logs one line: `auth.body_refused code=ERR_AUTH_BODY_TOO_LARGE size=<bytes or none> budget=<bytes>`, `auth.body_refused code=ERR_AUTH_BODIES_FULL held=<bytes> total=<bytes>` or `auth.body_refused code=ERR_AUTH_BODY_TIMEOUT held=<bytes> waited=<ms>`.
- Core: the new module `body_bound`: `DEFAULT_MAX_REQUEST_BODY_BYTES`, `DEFAULT_MAX_HELD_BODY_BYTES`, `DEFAULT_BODY_DEADLINE`, `BODIES_FULL_RETRY_AFTER_SECONDS`, `ERR_AUTH_BODY_TOO_LARGE`, `ERR_AUTH_BODIES_FULL`, `ERR_AUTH_BODY_TIMEOUT`, `declared_length`, `BodyLedger` (the count), `BoundedBody` (the buffer: `admit`, `push`, `into_vec`; its charge given back on drop) and `BodyRefusal` (a match on it carries a catch-all arm: `TooLarge { size, budget }`, `BodiesFull { held, total }`, `TimedOut { held, waited_ms, deadline_ms }`; `status`, `code`, `retry_after_seconds`, `to_json`, `log_line`). The adapter re-exports `BodyBounds`, the figures, the codes and `BodyRefusal` at its root.
- `CloudflareTransport::extract_auth_message` and `extract_auth_message_digest` read through the same reader at the defaults; a body refused there is `Err(AuthCloudflareError::TransportError(..))` carrying the description. A `Content-Length` that is not decimal digits is read as no declared length. A request with no auth headers is not read by the layer, so the bounds do not apply to it.
- The reference (bsv-blockchain/ts-stack 57c5f13, `packages/middleware/auth-express-middleware` 2.4.0): 8 MiB for one request (`src/index.ts:52`); a declared length over it refused before reading and the read stopped at it, both 413 (`src/rawRequestBody.ts:50-51`, `:87`); each chunk counted as it arrives against a total of 64 MiB across the bodies it collects (`rawRequestBody.ts:19`), over which a request is answered 503 (`:88-90`); a read given 30 seconds (`index.ts:2213`), answered 408 (`rawRequestBody.ts:101`). The bound on one request, the deadline, the counting as a body arrives and the three statuses match the reference's. The total differs in figure, because a Worker's isolate is memory-limited and serves several requests at once. Other differences: the reference collects the raw body in the layer only under `captureRawBody` (`index.ts:149`, `:2209-2220`), this layer always; one code `ERR_AUTH_BODY` with `Connection: close` and no `Retry-After` there (`index.ts:2252-2258`), three codes with `budget` and `size` on a 413 and `Retry-After` on the 503 here; the reference gives a body's count back when the response finishes or closes (`rawRequestBody.ts:55-64`), this layer when it hands the body to the host; the reference's total is its constructor's default (`index.ts:2211-2215`), a setting here; the reference's 400 and 415 answers and its count of pending captures (`rawRequestBody.ts:34-49`, `:94`) have no counterpart here.
- Pinned by `core/src/body_bound.rs`, `src/transport/cloudflare.rs` and `src/middleware/auth.rs` tests, on figures of 64 and 1,024 bytes and a 250 ms deadline the test fires: exactly the figure is read in chunks of every size and handed over unchanged; one byte over is refused after the figure plus one bytes pulled one at a time, and no chunk is pulled after the one that crosses; a declared length over the figure is refused with the body never opened; a declared length within the figure charges nothing before bytes arrive; three requests that declare the figure and send nothing do not stop a fourth body from being read and served; a chunk that would pass the total ends that read with 503 and gives its charge back, and the body is read once the earlier one ends; a body that stops arriving is ended at the deadline with the 408 answer and its charge given back, and a body that completes just inside the deadline is served; the count returns to zero after an answer, a refusal, a refusal later in the layer (a signature that does not verify), a stream error and a read dropped part way; each of the three places calls the reader with the host's `BodyBounds` and answers its refusal before the message is built, any session is asked and any signature is verified; the five entry points without the suffix apply the defaults through their twins; a host's bound on one request reaches the reader, and a host's total reaches the isolate's count. Every other test and the 22 conformance vectors are unchanged.
- Migration: a lock move to adapter 0.7.8 / core 0.4.7, no source change; bsv-rs stays 0.8.14. A host whose honest bodies are larger than 8 MiB switches its one call to the `_with_body_bounds` twin and names its figure; a host that names a figure over 32 MiB names a total at least as large; a host whose callers send bodies that take longer than 30 seconds to arrive names its deadline.

## Core 0.4.6 and adapter 0.7.7 - 2026-11-28

- Every verifying door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes of a payment, 614,400 (600 KiB) of the payment itself: the BEEF or transaction as bytes, whatever encoding carried it. A longer payment is refused BEFORE it is parsed or verified, before anything is claimed or handed to a wallet. A Worker's isolate is memory-limited, and a door bounds what it reads. An ordinary payment is about a kilobyte (in 727 real payments the median was 1.2 KB and the largest 434 KB); a host that must read a larger payment names its figure. The constant is the core's, re-exported by the adapter.
- Where each door counts: a door that takes a slice (core `verify_brc29_payment`, `verify_brc29_payment_verified`, `verify_brc29_payment_structural_only`, `verify_payment_output`, `payment_subject_txid`; adapter `verify_brc29_payment`, `_verified`, `_verdict`, `_with_header_lookup`, `_budgeted`, `_budgeted_with_memory_limit`, `_output`, `_structural_only`) compares the slice's length before any reader is built. A door that takes a source (core `verify_brc29_payment_stream`, `_stream_with_memory_limit`; adapter `_source`, `_source_with_memory_limit`) counts the bytes as it pulls them, pulls no further once it holds one byte past the figure, and hands no reader and no tap a byte past it; a payment within the figure is read through the streaming reader. The multipart transport's source, `PaymentPart::transaction()`, is the payment part alone: the door counts its decoded bytes, and at the default figure the source hands out exactly the figure's bytes and then one byte, so the door pulls at most the figure plus one byte of that part; `split_multipart_payment` validates the base64 of the whole payment part, so a malformed encoding is the payer's 400 `ERR_MALFORMED_PAYMENT` at any figure a host names. The request's other parts keep whatever the host allows. The header door (`process_payment_with_storage`, `_signed`) counts the payment from its base64's length before decoding it.
- The refusal is NOT JUDGED: the core answers `PaymentVerdict::Unverifiable` with the new `UnverifiableReason::SizeNotJudged { size: Option<u64>, budget: u64 }` (a match on `UnverifiableReason` carries a catch-all arm, so the variant is additive): `budget` the door's figure, `size` the payment's length where the door knows it (a slice) and `None` at a source door. A host asks `UnverifiableReason::is_size_decline()` or `PaymentVerdict::is_size_decline()`. Its text is one sentence, "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.", or with the size not known "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.".
- At the adapter the decline is `PaymentVerifyError::Unverifiable` with that reason; `response_class()` answers it (413, `ERR_PAYMENT_SIZE`), the new constant `ERR_PAYMENT_SIZE`; `is_server_side()` is false and it is never served. The new `PaymentVerifyError::is_size_decline()` names it, and `PaymentVerifyError::size_decline_body()` gives the answer's JSON body: `code`, `description` (the reason's text), `budget`, and `size` where the door knows it. The header door answers it 413 with the same body, the quote kept, the prefix not consumed, the wallet not called. Each decline logs one line at the door, `payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=<bytes or none> budget=<bytes> payer=<the sender's public identity key>`, for a host to count.
- A host that needs another figure names it, additively: core `verify_brc29_payment_stream_with_limits` and adapter `verify_brc29_payment_budgeted_with_limits` (a slice) and `verify_brc29_payment_source_with_limits` (a source), each the existing `_with_memory_limit` function with a last `payment_bytes_limit: Option<usize>`; `None` means `DEFAULT_PAYMENT_BYTES_LIMIT`. Three functions, one beside each `_with_memory_limit` function, because those are the doors that already take a host's figure. No existing signature changes; no public item is removed.
- The reference's payment middleware (bsv-blockchain/ts-stack 57c5f13, `packages/middleware/payment-express-middleware`) names a figure for a payment carried in the body, 4 MiB of payment JSON by default (`src/index.ts:368`), refuses a larger part with 413 and the code `ERR_MALFORMED_PAYMENT`, and leaves a header-carried payment's size to the HTTP server. The status here matches the reference's (413). The code differs on purpose: `ERR_PAYMENT_SIZE`, because the payment is not judged, so it is not malformed. The default here is lower than the reference's. The figure is provisional: it is read again at this crate's next bsv-rs pin and raised to the door's natural figure then.
- Pinned by `core/tests/work_budget.rs`, `tests/work_budget.rs` and the multipart and header-door unit tests: a payment of exactly 614,400 bytes verifies at every door of both crates (read to its output at the adapter's URL doors, verified through the lookup doors); one byte over is the typed reason at every door, (413, `ERR_PAYMENT_SIZE`) at the adapter's nine call shapes and its four other doors, with the body's fields and the sentence word for word. Over the limit, bytes a reader would refuse at offset 0 and a spend a reader would decline memory for are both answered with the size decline, and a source that fails the test if it is pulled past the figure plus one byte is never pulled past it. A large product part beside a small multipart payment verifies; a multipart payment part over the figure is refused after exactly the figure plus one decoded bytes. A multipart payment part whose base64 is malformed anywhere in the part is the payer's 400 `ERR_MALFORMED_PAYMENT` at the split, inside the groups a door at the default decodes or past them, so a door at a figure the host names above the default never meets a malformed group. A figure the host names larger admits the same payment. The memory decline's 422, a false script's 400, the server-side 503 and `NoHeaderService` are unchanged; the 22 vectors keep their words under `None`, the default named, and four times it. The hostile work-budget body (`hostile(10_000)`, about 1.36 MB) is above the default: its work-bound tests name a figure of 2 MiB and pin that the default answers it with the size decline. The release witness `core/tests/stream_memory.rs` (ignored by default) now expects the size decline from the door on its 16, 64 and 128 MB bodies.
- Host's side: a lock move to adapter 0.7.7 / core 0.4.6 (bsv-rs stays 0.8.14). The adapter's own doors and `response_class()` / `size_decline_body()` answer the decline by themselves. A host that maps `PaymentVerifyError` to a response with its own match answers it with whatever its catch-all arm answers until it adds one arm on `is_size_decline()` BEFORE that catch-all, beside the memory arm: `e if e.is_size_decline() => (413, e.size_decline_body().unwrap()),` (the README shows both arms in place). The 22 vectors are unchanged.

## Core 0.4.5 and adapter 0.7.6 - 2026-11-28

- The payment door holds every script it runs to a per-stack memory budget. Every verifying function of both crates (core `verify_brc29_payment`, `verify_brc29_payment_verified`, `verify_brc29_payment_stream`; adapter `verify_brc29_payment`, `_verified`, `_verdict`, `_with_header_lookup`, `_budgeted`, `_source`) sets bsv-rs's streaming reader's budget (`AsyncStreamVerifier::set_memory_limit`) to `DEFAULT_STACK_MEMORY_LIMIT`, 1,000,000 bytes. bsv-rs advisory GHSA-7vx5-cf5p-5c48 asks a host for a budget at or below a sixteenth of its memory ceiling, 8,000,000 bytes for a 128 MB Workers isolate, because the interpreter's heaviest step works in a multiple of the budget; a Worker holds the request and its own state beside the verifier, so the door names a figure well under that ceiling. An ordinary payment's scripts hold well under a kilobyte of stack, so no ordinary payment is near it. `verify_brc29_payment_structural_only` runs no script and is unchanged.
- A script this host declines memory for under the budget is NOT JUDGED. The budget is this host's memory bound, not a rule of the chain, so the answer is no verdict on the payment: the core answers `PaymentVerdict::Unverifiable` with the new `UnverifiableReason::MemoryNotJudged { offset, txid, input, resource, budget, attempted }` (`UnverifiableReason` is `#[non_exhaustive]`, so the variant is additive), naming the unproven transaction whose script was running, which is the payment itself or one of its ancestors (bsv-rs runs the scripts of a transaction only when it carries no merkle path of its own), and its input (hashed and read from the payer's own bytes), the resource (`Stack`, `AltStack` or `ElementSize`) and the budget in force at the door. A host asks `PaymentVerdict::is_memory_decline()` or `UnverifiableReason::is_memory_decline()`. Its text is one sentence, "Not judged: this host declined memory for the script of input {input} of transaction {txid}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is {budget} bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins." (with the input not known, "for a script of transaction {txid}"): the two ways out, the free one first. The reference verifier runs under no such ceiling and names no budget here.
- At every adapter door that runs a script (`verify_brc29_payment`, `_verified`, `_verdict` with `accept_verdict`, `_with_header_lookup`, `_budgeted`, `_source`, `_budgeted_with_memory_limit`, `_source_with_memory_limit`) the decline is `PaymentVerifyError::Unverifiable` with that reason, and `response_class()` answers it (422, `ERR_PAYMENT_MEMORY`), the new constant `ERR_PAYMENT_MEMORY`; `is_server_side()` is false (never a 5xx) and it is never served. The new `PaymentVerifyError::is_memory_decline()` names it, and `PaymentVerifyError::memory_decline_body()` gives the answer's JSON body: `code`, `description` (the reason's text), `resource`, `budget`, `txid`, `input`. Each such decline logs one line at the door, `payment.not_judged code=ERR_PAYMENT_MEMORY resource=<resource> txid=<txid> input=<input> payer=<the sender's public identity key>`, for a host to count. Every other answer is as it was: a script that judges false, and a decline under the work limit, are `SpendRefused`, 400 `ERR_PAYMENT_INVALID`; the server-side reasons are 503.
- A host that needs another figure names it, additively: core `verify_brc29_payment_stream_with_memory_limit` and adapter `verify_brc29_payment_budgeted_with_memory_limit` and `verify_brc29_payment_source_with_memory_limit`, each the existing function with a last `memory_limit: Option<usize>`. `Some(n)` holds every script to `n` bytes per stack (the advisory asks for a figure at or below a sixteenth of the host's memory ceiling); `None` means `DEFAULT_STACK_MEMORY_LIMIT`, never bsv-rs's 32,000,000. The adapter re-exports the constant. No existing signature changes.
- Both SDK floors move from `bsv-rs = "0.8.12"` to `bsv-rs = "0.8.14"` (caret), feature lists and Rust 1.88 unchanged; the adapter depends on core `0.4.5`. For the door these crates run, 0.8.14 closes GHSA-7vx5-cf5p-5c48 (with the budget above) and GHSA-56fp-4337-6vfh (the streaming reader's default script mode). The release's other published advisories (GHSA-wh67-gjx6-4qqh, GHSA-grrj-gwrr-v7r3, GHSA-63w6-rpmj-r9gg, GHSA-mqr8-3gvc-hhg3, GHSA-33px-hj7f-4cpj, GHSA-43mf-m7fg-m74w, GHSA-fm3p-cmwv-rf6h, GHSA-4gp5-q4cj-4qjf) name bsv-rs items these crates do not call, except GHSA-fm3p-cmwv-rf6h (the standalone BUMP reader, `MerklePath::from_reader`): the output check reads a payment's merkle paths through that reader (`Beef::from_binary`), computes and trusts no root from them, and takes the fix (0.8.14) with this release's pin; the floor brings the others to a host's lock all the same.
- Pinned by `core/tests/work_budget.rs` and `tests/work_budget.rs`: a spend that builds a 500,001-byte element and duplicates it (1,000,002 bytes on one stack) is not judged (`MemoryNotJudged`, 422 `ERR_PAYMENT_MEMORY` at the adapter) by every verifying door of both crates under the default, and is admitted at 1,000,002 and 8,000,000 bytes named by the host (and at 32,000,000 in the core); the same spend sized to 1,000,000 bytes verifies under the default; the 22 vectors keep their words under `None`, 8,000,000 and 32,000,000. A `Stack`, an `AltStack` and an `ElementSize` decline, each at the payment's own input 1 and at input 1 of an unproven ancestor, give the typed reason with that transaction's txid and input at the core's doors and at the adapter's eight functions (nine call shapes), and (422, `ERR_PAYMENT_MEMORY`) with the body's six fields and the description word for word; a script that judges false is still (400, `ERR_PAYMENT_INVALID`) there.
- Migration for every host: a lock move to adapter 0.7.6 / core 0.4.5 (and bsv-rs 0.8.14). No call shape moves; every existing verifying call gets the budget as written. A host that answers with `response_class()` and `memory_decline_body()` answers a memory decline 422 `ERR_PAYMENT_MEMORY` with the body by itself. A host that maps `PaymentVerifyError` to a response with its own match answers it with whatever its catch-all arm answers until it adds one arm on `is_memory_decline()` BEFORE that catch-all, answering status 422 with `memory_decline_body()`: `e if e.is_memory_decline() => (422, e.memory_decline_body().unwrap()),` (the README shows it in place). The 22 vectors are unchanged.

## Core 0.4.4 and adapter 0.7.5 - 2026-11-17

- The single-use stores' conformance kit. Core `store::conformance` (feature `conformance`; a release build carries none of it) runs the laws of `PaymentPrefixStore`, `ClaimStore` and `PaymentNonceStore` against any implementation, from a host's own tests: N claims of one prefix by one transaction (one `Won`, every other `SameTransaction`) and by N transactions (one `Won`, every other `OtherTransaction`, then the winner bound for every later claim), at every N from 2 to 33; the trait's sequential laws; a legacy record (`Unknown`, given a seeder); a fault that is `Err`, never a claim (given a fault switch); one winner among N claims of one key and among N consumptions of one nonce. Entry points: `prefix_store`, `claim_store` and `nonce_store` (`.fault(..)`, `.legacy(..)`, `.sizes(..)`, `.random(..)`, `.run()`), each law as its own function and under one schedule (`*_under`), `schedules`, `drive`, `together`, `block_on`, `txid_for`, `Schedule`, `Report`, `Violation`.
- How the claims are driven: each concurrent law, at each N, makes its N claim futures and polls them on the current task under every schedule of `conformance::schedules`, each on a fresh key: reversed and lockstep (every unfinished claim once per pass, in reverse or in the order made), each claim held ahead in turn (polled first, then held back until the others finish or 64 passes go by), and eight seeded random orders (a random subset in a random order for the first 64 passes, then every claim in a random order). A held-back claim is held for at most 64 passes, so the kit also runs inside a runtime whose wakes are microtasks. A violation names the law, N and the schedule, with its seed. The kit catches a store whose claim can be interrupted between its read and its write when one of those poll orders, at one of those N, puts another claim in that window; it does not order a backend's own I/O and runs on one thread. The kit can show that a store races; it cannot show that a store never does. It has no runtime of its own and accepts stores that are not `Send`, on every target; `block_on` drives stores that complete without an executor, and `run().await` runs inside a host's runtime.
- The traits' docs say what a backend must offer (a compare-and-set, an upsert under a unique key read back in the same transaction, or a single-threaded actor), name `D1PrefixStore`, and name the kit.
- The kit's proof in this repository. `MemoryStore` keeps every law; a store that reads, yields once, then writes breaks both concurrent prefix laws, and the claim and nonce laws, at every N (`core/tests/store_conformance.rs`). Seven more stores that are not atomic are each caught, by law, N and schedule: a store that yields twice between read and write; one whose second call alone yields; one whose claims start after different numbers of awaits; one serialized per transaction only; one that yields only while three claims are pending (caught at N = 3); one that reads its outcome after an await (no winner); and one whose first claim is one step, caught on a fresh prefix by a random schedule alone (a full run catches it first by its re-take of a released prefix, under the re-take law at N = 2, reversed). A store holding one lock across its claim, and one whose single step sits behind several awaits, keep every law under every schedule (`core/tests/store_conformance_schedules.rs`). The statements of `D1PrefixStore` and `D1ClaimStore` keep every law on SQLite (`payment_claims::conformance_on_sqlite`), beside the existing SQL tests. Both stores keep every law on workerd's D1 (`tests/workerd/`: one test Worker run in Miniflare; the kit in the isolate, a read-await-write store on the same D1 broken at every N, and N = 2, 8 and 32 simultaneous requests per law, one winner each).
- The kit's re-take law and bounds. For each trait, a key claimed once and released, then N re-takes of it started together: one winner, every other the trait's answer for a loser (`prefix_retake`, `claim_retake`, `nonce_retake`, each with `*_under`); a store whose re-take is a read, an await, then a write is caught by it at every N, and `MemoryStore` and the statements of `D1PrefixStore` and `D1ClaimStore` keep it (memory, SQLite, workerd's D1). The docs name the defaults (N from 2 to 33, a hold of 64 passes, eight random orders) and how to raise them: `.sizes(..)`, `.random(..)` and `.held_passes(..)` (and `drive_held`, which drives a host's own futures with a hold of its own); a store that races only above 33 claims, and one that races only past the default hold, are each caught at the raised bound. An `Err` under contention is a violation, so a raised bound can also fail a store that never lets two claims win but answers `Err` after waiting (one that waits 400 polls keeps every law at the defaults and fails at N = 86 with sizes up to 128, and at N = 2 with a hold of 1000), and under `block_on` it can exhaust `BLOCK_ON_POLLS`; `block_on`'s panic names its exhausted poll budget.
- The kit's release laws. For each trait, a release of a claimed key started together with N claims of it, at most one winner, and afterwards the key held if a claim won and free if none did (`prefix_release_race`, `claim_release_race`, `nonce_release_race`; for a prefix the N claims are N - 1 re-takes and a claim by another transaction, which is refused, raced beside a release by that transaction, which changes nothing); and N releases of a claimed key started together, then N claims of it started together, one winner (`prefix_releases`, `claim_releases`, `nonce_releases`); each with `*_under`, run after the other laws. A store whose release writes a stale record back after an await is caught by the race law of each trait (N = 2, lockstep), and one whose every release credits one more re-take by the releases law of each trait (N = 2, reversed); a compare-and-set store and a store whose waiters park on a lock keep every law in tokio (`core/tests/store_conformance_release_pairs.rs`). `MemoryStore` and the statements of `D1PrefixStore` and `D1ClaimStore` keep them (`MemoryStore`: 193 laws and 161, its legacy-record law skipped for want of a seeder; the D1 statements on SQLite and on workerd's D1: 194 and 161).
- The kit's stated coverage: its docs list, for each trait, every pair of its operations (an operation with itself included) and the law that starts that pair together, or why it has none (a release of a key no claim holds yet; the expiry of a nonce's `ttl_seconds`).
- The paid path writes the wallet request once. `process_payment_with_storage{,_signed}` hand the payment to the wallet storage server through the new `WorkerStorageClient::internalize_action_with_tx(auth, args, tx)`: the JSON-RPC body is serialized straight into the BRC-104 payload that is signed and sent, `tx` written as the array of its byte values as it is encoded, the signature taken over the payload's SHA-256, and the transaction's bytes released before the send. `rpc_call`, and every RPC method over it (`internalize_action` included), writes its request the same way and releases its params before the send. The payment header's text is released once it is read. `internalize_action` stays as it is; its docs point at `internalize_action_with_tx`.
- The request is byte for byte the one built through a `serde_json::Value`: `tx` as the array of its byte values, the same key order (sorted, or insertion order under serde_json's `preserve_order`), the same JSON-RPC id on the auth-layer retry. Pinned on the 22 vectors' transactions and on payments with headers of 1 KiB to 128 KiB, with and without labels (`middleware/payment_heap_tests.rs`, `client/wire.rs`); CI runs the adapter's tests a second time with `serde_json/preserve_order` on.
- The paid path's heap, from the header's arrival to the wallet call's send, is at most 1.25 MiB plus 4 bytes per header byte, held by a counting-allocator test over headers of 1 KiB to 128 KiB and over the 22 vectors.
- Both SDK floors move from `bsv-rs = "0.8.11"` to `bsv-rs = "0.8.12"` (caret, so a later 0.8 patch resolves), feature lists and Rust 1.88 unchanged. The floor closes GHSA-33fm-jcm5-4m3m (0.8.12): bsv-rs's BEEF linking (`Transaction::from_beef`, `find_atomic_transaction`) gains a heap bound beside its wire bound (`BeefLinkLimits::max_link_heap_bytes`, default 56 MiB). No paid path of these crates links a BEEF: the output check and the subject's txid read the subject alone (`Transaction::from_beef_subject`), and `verify_brc29_payment*` reads through bsv-rs's streaming reader; 0.8.12 changes neither, so no verdict moves. The 22 vectors are unchanged.
- Migration: re-pin adapter 0.7.5 / core 0.4.4, so each lock holds one bsv-rs, 0.8.12 or later. No call shape moves, nothing is deprecated, and nothing changes on the wire; the 22 vectors are unchanged. A door that calls `internalize_action` with `tx` in its args can pass it beside them through `internalize_action_with_tx`. A host with its own `PaymentPrefixStore` can run the kit in its tests:

  ```rust
  // [dev-dependencies] bsv-middleware-core = { version = "0.4.4", features = ["conformance"] }
  use bsv_middleware_core::store::conformance;
  conformance::prefix_store(&store, "run-1").fault(&|on: bool| store.fail(on)).run().await.unwrap();
  ```

- A later release deprecates `KvPrefixStore` and `KvPaymentStorage` in favour of `D1PrefixStore` (feature `d1-claims`).

## Core 0.4.3 and adapter 0.7.4 - 2026-11-17

- The payment check reads the payment's subject and no longer links its ancestry. `verify_payment_output` and `payment_subject_txid` (and through them the adapter's `process_payment_with_storage{,_signed}` and `verify_brc29_payment_output`) read the subject with bsv-rs `Transaction::from_beef_subject` in place of `Transaction::from_beef`. The selection is unchanged: the Atomic BEEF's named transaction, otherwise the last entry. The streaming verifier (`verify_brc29_payment*`) is unchanged. The adapter depends on core `0.4.3`.
- The verdicts and the subject are unchanged for every payment that verified. `core/tests/payment_subject_read.rs` runs the linking read beside the new one over the 22 vectors, the shapes the crate's fixtures build, the work-budget fixtures (`core/tests/work_budget.rs`) and 1,800 generated BEEFs (Atomic BEEF naming the tip, an ancestor or an absent txid; BEEF V1 and V2 whose last entry is the tip or an ancestor; two tips; txid-only entries; a duplicated entry; each also truncated and with one byte changed): wherever the linking read read a subject, the same txid and the same verdict.
- The read's memory is a bounded multiple of the body. `core/tests/payment_read_memory.rs` holds each of the two reads to a peak heap of at most 128 times the BEEF's size on payments the size of a 128 KiB header: a subject spending one wide or proven parent through many inputs, many tiny transactions before the subject (BEEF V1 and V2), and a subject of many empty outputs.
- Migration for every host: re-pin adapter 0.7.4 / core 0.4.3. No call shape moves; the 22 vectors are unchanged.

## Core 0.4.2 and adapter 0.7.3 - 2026-11-17

- Both SDK floors move from `bsv-rs = "0.8"` to `bsv-rs = "0.8.11"` (caret, so a later 0.8 patch resolves), feature lists and Rust 1.88 unchanged. The adapter depends on core `0.4.2`. The crate files of core 0.4.1 and adapter 0.7.2 shipped a lock holding bsv-rs 0.8.0; a requirement of `"0.8.11"` no longer admits it. No source change; the 22 vectors are unchanged.
- For the features these crates compile (`auth`, `wallet`, `transaction`, `wasm`, with the defaults `primitives` and `script`), the floor closes fourteen published bsv-rs advisories: GHSA-j8hr-pjhm-6h27 (0.8.5), GHSA-9c8r-76f3-m426 and GHSA-84xq-3662-pvx5 (0.8.6), GHSA-cwxv-4866-5gq2 (0.8.7), GHSA-gg5p-wgff-v3hr (0.8.8), GHSA-crr5-gh8p-q2h2, GHSA-x3m6-jp5x-236c, GHSA-vmgj-w2jr-c52x, GHSA-qhj8-j8mj-9cgc, GHSA-fr33-7jw7-mwwh and GHSA-h4m7-c6p8-725m (0.8.10), GHSA-gvmh-f5gf-5vjj, GHSA-cgp9-rj5h-jxw6 and GHSA-67vc-6c8g-7x48 (0.8.11). The KVStore advisories (GHSA-mj2m-jxgv-r446, GHSA-4mcm-g5xq-jv3r, GHSA-89w7-x33x-6m9c) and the registry advisory (GHSA-w6jf-m9c7-6599) name modules these crates do not compile.
- What the floor changes on this repository's paths. A payment that bsv-rs 0.8.11 refuses to read is the payer's `Unverifiable { MalformedTransaction }`, so the middleware's payment path answers 400 `ERR_INVALID_PAYMENT` with the quote kept, as for any unreadable payment. Since 0.8.10 the streaming verifier's (`verify_brc29_payment*`) default script mode runs a pre-Genesis pay-to-script-hash coin's redeem script and judges a coin by its era; `UrlHeaderService` already names each network's Genesis height in its `ChainTip`, and a host that sets `PAYMENT_WORK_LIMIT` sets a figure that covers both evaluations of such an input (bsv-rs 0.8.10 migration step 7).
- Extended Format: these crates call `Transaction::from_ef` / `from_hex_ef` 0 times (GHSA-82g9-h6jw-r99f has no patched version; its remedy, `from_ef_bounded`, has no caller to move here).
- Tests only: the development dependency rusqlite moves from 0.38 to 0.43 (`bundled`, default features off), closing RUSTSEC-2026-0459 on the rusqlite path. rusqlite 0.43 asks Rust 1.89 for the test build; the libraries' Rust 1.88 is unchanged.
- `deny.toml` is the stack template's, byte for byte; its `[advisories]` table carries two ignore entries, RUSTSEC-2026-0459 and RUSTSEC-2026-0543. RUSTSEC-2026-0459 is closed here by rusqlite 0.43, and the chrono notice RUSTSEC-2026-0543 (chrono is unmaintained; no vulnerability, no patched version) reaches the adapter through `worker`.
- Migration for every host: re-pin adapter 0.7.3 / core 0.4.2 (an exact pin moves by hand), so each lock holds one bsv-rs, 0.8.11 or later. No call shape moves.

## Core 0.4.1 and adapter 0.7.2 - 2026-10-22

- bsv-rs ^0.8 (0.8.0's typed busy `Error::WalletBusy { detail, retry_after_ms }` and `Error` marked `#[non_exhaustive]`; nothing on the wire); no behavior change. Both SDK floors move from `bsv-rs = "0.7.0"` to `bsv-rs = "0.8"` (caret, so 0.8.1 resolves), feature lists and Rust 1.88 unchanged. This repository has no exhaustive `match` over `bsv_sdk::Error` (both conversions go through `Display`), so no wildcard arm was needed. The adapter depends on core `0.4.1`. The 22 vectors are unchanged.
- Migration for every host: re-pin adapter 0.7.2 / core 0.4.1 on `bsv-rs = "0.8"`, so each lock holds one bsv-rs (0.8.x); add a wildcard arm to any exhaustive `match` over `bsv_sdk::Error` in the host.

## Adapter 0.7.1 - 2026-10-19

> m14 fail closed: every door, 503 retryable, quote and prefix kept, a Retry-After; the reference's own shape (ts-stack fb1b2da, payment middleware: 503 ERR_PAYMENT_UNAVAILABLE when the replay store throws).

- Follow the owner's ruling above: the fleet helper's store faults, missing `CLAIMS` binding and txid shape guard return the response below with `FaultPosture::Closed`. The stock `PaymentPrefixStore` fault becomes `PaymentDecision::PrefixStoreUnavailable { detail }`, with the same response in signed and unsigned paths. No wallet call, prefix consumption or fresh challenge; retry the same payment. Internal detail is never in the body. Core remains 0.4.0.
- `FaultPosture::Open` is deprecated with the owner's 2026-10-19 ruling; it remains compiled and returns `Fault` for one compatibility release only. `Closed` is the required host behavior.
- **Source-level break:** `PrefixGate::Refuse` adds `headers: Vec<(String, String)>`, directly accepted by the signed-response helper. Migration: add `headers` when constructing `Refuse`, and bind `headers` or use `..` when destructuring it; forward the returned headers to the signed-response helper as shown in the fleet helper doctest.

| Status | Code | Body / header |
|---|---|---|
| 503 | `ERR_PAYMENT_UNAVAILABLE` | `{"status":"error","code":"ERR_PAYMENT_UNAVAILABLE","description":"Payment processing is temporarily unavailable. Retry the same payment.","retryable":true}`; `Retry-After: 5` |

Migration for every host: re-pin adapter 0.7.1 (core stays 0.4.0), pass `FaultPosture::Closed`, and pass the returned headers through the signed-response helper. This applies to the agents' 14 doors across 13 Workers, LOW's tower, the relay, Zanaadu, wallet-infra, both message-box copies, and the template. Retain the one-time M14 table migration and txid-bound release rules from 0.7.0.

## Adapter 0.7.0 and core 0.4.0 - 2026-10-19

- Move both SDK floors to `bsv-rs = "0.7.0"` (caret, a new compatibility line), preserving feature lists and Rust 1.88. The SDK corrects non-FORKID and Chronicle signing digests and adds `SigningContext::script_code`; this repository has no such struct literals. Default FORKID template digests are byte-identical, so the payment door is unaffected.
- Route session-lane MACs through `primitives::hash::sha256_hmac`, session/body and authentication digests and conformance tests through `sha256`, and incremental BRC-104 framing through `Sha256`. Remove direct sha2 and hmac dependencies from both crates. The BRC-29 vectors, pinned session-lane vectors, bodySha256 values and byte goldens are unchanged.
- Add deny rows for sha2, ripemd, secp256k1, k256, bs58, hmac and p256, allowing only bsv-rs and the immediate parents verified in this workspace.
- **M14 (BRC-105): a derivation prefix binds its first subject txid permanently, before any wallet call.** A different txid gets 400 `ERR_INVALID_DERIVATION_PREFIX`, no fresh challenge, no internalize and no refund. A held or served prefix refuses its own txid too. An internalize error releases only that txid's attempt; its identical retry can re-take the record once. Wallet rejection keeps it held. This closes G1 (release previously deleted the binding) and G2 (the stateless path). G3 remains documented on KV: concurrent requests or propagation across edges can race its read/write; D1 is exact.
- Remove deprecated `process_payment`. `process_payment_with_storage` and `process_payment_with_storage_signed` now require a `PaymentPrefixStore` instead of `SessionStorage`. Add core `PaymentPrefixStore`, `PrefixClaim`, its `MemoryStore` implementation, and `payment_subject_txid`; deprecate `PAYMENT_NONCE_SCOPE` (retained as the legacy KV namespace). `PaymentNonceStore` is for BRC-104 only; `ClaimStore` and `claim_payment_nonce` / `release_payment_nonce` are for idempotency keys only.
- Add `D1PrefixStore`, `KvPrefixStore`, `claim_payment_prefix`, `payment_prefix_gate`, `release_payment_prefix`, `PrefixGate`, `FaultPosture`, and `PAYMENT_CLAIMS_MIGRATION`. The DO session backend no longer routes payment scope to KV. Fleet helper faults take explicit `FaultPosture::Open` (return detail for the door to log) or `Closed` (503 `ERR_PAYMENT_LOCK_UNAVAILABLE`, `retryable: true`, quote kept); the stock middleware propagates store faults and fails closed.
- **Every host with an existing claims table runs this migration ONCE before deploying 0.7.0.** Existing rows become `txid NULL, released 0` and refuse reuse as `Unknown`. Bound rows are never deleted, including by the legacy key-release helper. Do not TTL-sweep prefix rows.

  ```sql
  ALTER TABLE payment_claims ADD COLUMN txid TEXT;
  ALTER TABLE payment_claims ADD COLUMN released INTEGER NOT NULL DEFAULT 0;
  ```

Migration by host: deploy each Worker at 100 percent, with no gradual split. A 0.6.2 instance's `DELETE` lacks the `txid IS NULL` guard and can free a bound prefix while both versions serve.

- Agents' 13 Workers: run the D1 migration once, then move the 14 payment doors to `payment_prefix_gate` with their explicit fault posture and txid-bound releases; re-pin adapter 0.7.0/core 0.4.0 on bsv-rs 0.7.0; drop the two crates from any sha2/hmac wrapper list in your deny.toml. Pass a `PaymentPrefixStore` (D1 for exact enforcement), and run the migration once if using an existing shared claims table.
- LOW's tower: re-pin adapter 0.7.0/core 0.4.0 on bsv-rs 0.7.0; drop the two crates from any sha2/hmac wrapper list in your deny.toml. In its custom payment door, claim through `D1PrefixStore` / `claim_payment_prefix` (or `payment_prefix_gate`) with the verified verdict's txid after verification and before internalize; release to that same txid only. Run the migration once if sharing an existing claims table.
- The relay's door: re-pin adapter 0.7.0/core 0.4.0 on bsv-rs 0.7.0; drop the two crates from any sha2/hmac wrapper list in your deny.toml. Pass a `PaymentPrefixStore` (D1 for exact enforcement), and run the migration once if using an existing shared claims table.
- Zanaadu's door: re-pin adapter 0.7.0/core 0.4.0 on bsv-rs 0.7.0; drop the two crates from any sha2/hmac wrapper list in your deny.toml. Pass a `PaymentPrefixStore` (D1 for exact enforcement), and run the migration once if using an existing shared claims table.
- wallet-infra: re-pin adapter 0.7.0/core 0.4.0 on bsv-rs 0.7.0; drop the two crates from any sha2/hmac wrapper list in your deny.toml. Pass a `PaymentPrefixStore` (D1 for exact enforcement), and run the migration once if using an existing shared claims table. For any custom payment door, claim through `D1PrefixStore` / `claim_payment_prefix` (or `payment_prefix_gate`) with the verified verdict's txid after verification and before internalize; release to that same txid only.
- The message box (canonical and mirror): re-pin adapter 0.7.0/core 0.4.0 on bsv-rs 0.7.0; drop the two crates from any sha2/hmac wrapper list in your deny.toml. In its own `payments::process_payment`, claim through `D1PrefixStore` / `claim_payment_prefix` (or `payment_prefix_gate`) with the verified verdict's txid after verification and before internalize; release to that same txid only. Run the migration once if sharing an existing claims table.
- The template: re-pin adapter 0.7.0/core 0.4.0 on bsv-rs 0.7.0; drop the two crates from any sha2/hmac wrapper list in your deny.toml. Pass a `PaymentPrefixStore` (D1 for exact enforcement), and run the migration once if using an existing shared claims table.

## Adapter 0.6.2 and core 0.3.2 - 2026-10-13

- Move both SDK floors to `bsv-rs = "0.6.0"` (caret, a new compatibility line), retaining the existing feature lists and adding no direct `block` feature or dependency.
- Canonical varints are now the reader default at the payment door: a BEEF carrying a non-canonical varint is refused as the node refuses it. The streaming reader names `BadVarint` and its byte offset; the core returns payer-side `InvalidBeef`, and the adapter's exhaustive match returns 400 `ERR_PAYMENT_INVALID` with the reason's `Display` and the quote kept. The payer must send a canonical payment. No path needs `read_var_int_lenient`; the structural-only opt-out also reads canonically.
- Correct [issue #8](https://github.com/Calhooon/bsv-middleware-cloudflare/issues/8): the nine `merkle_root` sites are header-lookup trait methods and their test doubles, fetching a root by height. No merkle tree was ever hand-rolled in these crates; the fleet reading of 2026-10-12 counted name matches. Leave these lookups unchanged.
- Raise the minimum supported Rust version to 1.88 in both crates: bsv-rs 0.6.0 uses `slice::as_chunks`, stabilized in Rust 1.88.
- Add core and adapter witnesses replacing a valid payment's one-byte BUMP count with non-canonical `fd0100`: `BadVarint` at offset 4, payer-side, no header lookup; the adapter checks the 400 class and reason's `Display`. The owner's 22 vectors remain byte-identical (SHA-256 `836579ad73e20ca0e259a6c7cce5b55d85095cf290f74458937aeb39c9b5253c`).

Migration by host:

- Agents' 13 Workers: re-pin adapter 0.6.2/core 0.3.2 on bsv-rs 0.6.0; paying doors retain their payer-side signed 400 mapping and require canonical BEEF. The viewer has no payment door.
- LOW's tower: re-pin core 0.3.2 on bsv-rs 0.6.0; classify `InvalidBeef`/`BadVarint` as the payer's refusal and render its reason.
- The relay's door: re-pin adapter 0.6.2/core 0.3.2 on bsv-rs 0.6.0; preserve 400 `ERR_PAYMENT_INVALID` with the reason's `Display` for `BadVarint`.
- Zanaadu's door: re-pin adapter 0.6.2/core 0.3.2 on bsv-rs 0.6.0; preserve the same payer-side 400 and reason's `Display`.
- wallet-infra: update its exact adapter pin to 0.6.2 and core to 0.3.2 on bsv-rs 0.6.0; retain the payer-side 400 for non-canonical BEEF.
- The template: re-pin adapter 0.6.2/core 0.3.2 on bsv-rs 0.6.0; document canonical BEEF and keep the signed 400 mapping by name.

## Adapter 0.6.1 and core 0.3.1 - 2026-10-12

- Move refund hash and varint primitives and the BRC-104 varint writer onto public bsv-rs 0.5.0 APIs, preserving captured byte goldens and public compatibility exports. No hand-rolled base58 exists here.
- Track the nine deferred header merkle_root sites for the slot after bsv-rs 0.6.0 publishes in [issue #8](https://github.com/Calhooon/bsv-middleware-cloudflare/issues/8).
- Add deny.toml with RustSec, license and source policies, plus cargo-deny and secrets scan CI jobs.

## Adapter 0.6.0 and core 0.3.0 - 2026-10-12

- Fetch the mining tip and its parent headers once per verification, only when finality or coinbase maturity needs them.
- Add `PaymentPart::encoded_transaction()` to borrow the received base64 BEEF bytes for internalization.
- Declare Rust 1.87 as the minimum supported Rust version in both crates.

The SDK floor in both crates is `bsv-rs = "0.5.0"` (caret). Core 0.3.0's
primary check is `verify_brc29_payment_stream` over `AsyncByteSource`, with
`work_limit: Option<u64>`; the two existing full slice functions are wrappers
and now require the trailing work limit. The structural-only opt-out is unchanged.
Adapter 0.6.0 preserves its six existing verify signatures with budget `None`,
and adds `verify_brc29_payment_budgeted`, `verify_brc29_payment_source`,
`payment_work_limit`, `split_multipart_payment`, `MultipartPayment` and `PaymentPart`.

The authenticated body stays in one owned buffer. BRC-104 hashes the exact
signed frame incrementally via `verify_message_digest`; multipart payment JSON
borrows the base64 span and decodes 3 KB chunks. The helper's threshold is
8,192 bytes of payment JSON, replacing the design's approximate 16 KB.
`prepare_multipart_payment` is retained and deprecated. Signed refusals keep
their existing wire shape.

`PAYMENT_WORK_LIMIT` is optional, default none. Absent or blank preserves the
unbounded path; a positive decimal u64 sets the budget per unproven input.
An input exceeding it is payer-side `SpendRefused`, 400 `ERR_PAYMENT_INVALID`,
with the quote kept. `0` and non-numbers are `BadWorkLimit { value }`, the
host's own 500 `ERR_SERVER_MISCONFIGURED`. The fleet selects 1,000,000 units;
the one-input P2PKH witness verifies at 490 and declines at 489. This is a
per-input bound; the Worker's CPU cap is the total request bound, with no
new request clock (Paid default 30 seconds).

The new SDK byte kinds (`UnprovenCoinbase`, `NullOutpoint`, `DuplicateInput`,
`ValueOutOfRange`) map to payer-side `InvalidBeef`. `InputValueOutOfRange`,
`P2shOutput`, `NonFinal` and `PrematureCoinbase` map to payer-side
`SpendRefused`. Missing `Finality` or `CoinbaseMaturity` evidence maps to
server-side `MiningContextUnavailable`: the host failed to supply a tip,
so it cannot claim the payer's transaction is invalid. Implement
`HeaderService::mining_tip` for contextual verdicts. `UrlHeaderService` queries
ChainTracks' `/findChainTipHeaderHex`, resolves the network through `/getChain`,
and follows up to ten parent headers by hash for median time past. It supports
mainnet and testnet; custom networks and pre-CSV candidate block time require
an explicit host service. SDK consumers extend exhaustive `Kind`, `Reason`,
`SpendRefusal`, `Stop`, `Verdict` matches and add `OutputRef.at` to literals.

Migration by host:

- Agents' 13 Workers: re-pin adapter 0.6.0/core 0.3.0 on bsv-rs 0.5.0.
  Paying doors read the var once, use the budgeted/source verifier, set
  `PAYMENT_WORK_LIMIT = "1000000"`, map `BadWorkLimit` to their signed 500,
  and switch multipart extraction to `split_multipart_payment`. The viewer
  has no payment door. Locks and manifests land in the fleet's separate wave.
- LOW's tower: re-pin core 0.3.0, add the trailing `None` or chosen budget
  to direct core calls, and supply `HeaderService::mining_tip`.
- The relay's door: re-pin adapter 0.6.0, extend the exhaustive error match
  with `BadWorkLimit` as signed 500; optionally select a budget and source API.
- Zanaadu's door: re-pin adapter 0.6.0, extend the exhaustive error match
  with `BadWorkLimit` as signed 500; optionally select a budget and source API.
- wallet-infra: update its exact adapter pin to 0.6.0, extend the error match
  with the host's 500 arm, and select a budget by its own honest ceiling.
- The template: re-pin adapter 0.6.0, use the budgeted/source verifier,
  add the `BadWorkLimit` 500 arm and `PAYMENT_WORK_LIMIT = "1000000"` example.

The 22 owned payment vectors remain byte-identical. Crate witnesses cover the
work decline, honest boundary, default unbounded control, multipart helper
shape, mining refusals and chunk independence. No vector was added to the owned file.


Native release memory baseline on bsv-rs 0.5.0 (bytes):

| Unproven hops | BEEF body | Adapter/core payment path peak | SDK reader alone peak |
| --- | ---: | ---: | ---: |
| 16 | 16,001,286 | 7,080,245 | 6,984,599 |
| 64 | 64,004,742 | 7,109,677 | 7,012,711 |
| 128 | 128,009,350 | 7,114,117 | 7,012,711 |

All bodies verify. These are incremental native heap peaks above the caller's
already-owned body, not total Worker memory or a multipart runtime measurement.
Each hop has the same 1,000,005-byte unlocking script; the payment path receives
64 KiB chunks. All peaks are below 8 MB, and the largest body's peaks are within
0.5 percent of the smallest's (the test requires within 10 percent for both paths).
The release witness proves independence from body size at these points; its floor
is the largest transaction plus reader/index overhead. This replaces the design's
guessed below-4-MB bound under the captain's ruling. The prior lane measured the
64-hop SDK peak as 7,013,135 bytes; this witness samples before the validity assertion.
The 30 MB multipart `wrangler dev` WrongScript witness and adapter 0.5.2 control
are deferred to test-agent in the fleet wave.


## Adapter 0.5.2 and core 0.2.2 - 2026-10-12

The floor is `bsv-rs = "0.4.5"` (caret); no API change in either crate.
For every host that re-pins, including LOW's tower, the relay's door, Zanaadu's door and wallet-infra:
a payer whose script declines under a work or memory bound is answered as payer-side
`Unverifiable` with `SpendRefused`, naming the decline and input. In the adapter this is
400 `ERR_PAYMENT_INVALID` by name, never a server-side reason or 500. The crates set no
bound themselves: `work_limit` stays `None`, with no size or count limit.

The SDK's `MerklePath` now refuses a lone hashed leaf at a nonzero offset (`MissingSibling`).
The payment reader preserves this as a payer-side `InvalidBeef` refusal naming the offset;
the payer must obtain a valid proof, without rewriting its offset.

Hosts using SDK literals directly must add `work_limit: None` to `SpendParams` and
`TxSpendParams`, and `work_spent: None` to memory `ScriptResourceLimit` literals. Resource
byte fields are `u64`. Handle `ScriptResource::Work` and `SpendRefusal::Resource` as local
declines before interpreting validity. These crates had no such literals to migrate.
Choosing a payment-path work budget remains the owner's decision.

## 0.5.1 - 2026-10-10

bsv-rs 0.4.1 is the floor (the core is `bsv-middleware-core` 0.2.1, on the same floor). A raw transaction with no
input is invalid bytes to the streaming reader (bsv-stack-lean #58, #59; the rule is the node's, cited by bsv-rs):
`verify_stream`, `verify_stream_structure` and `verify_stream_async` answer `Invalid { offset, kind: NoInputs,
reason: NoInputs }` at the transaction's leading byte, with or without a BUMP index. Through this crate the word is
`PaymentVerifyError::Unverifiable { reason: InvalidBeef { offset, kind: "NoInputs", .. } }`, where 0.5.0 on bsv-rs
0.4.0 answered `NoProof { txid }` from the core's own tap. No behavior change for a host: the refusal class is
unchanged (the payer's, `is_server_side()` false, 400 `ERR_PAYMENT_INVALID` with the quote kept either way), and
nothing is asked of the header service. The same change as bsv-middleware-rs 0.4.1. The 22 conformance vectors
pass unchanged (the owner's bytes, sha256 `836579ad…`).

### Changed

- `Cargo.toml`: `bsv-rs = "0.4.1"`, `bsv-middleware-core = "0.2.1"`. A fresh resolve takes the newest 0.4.x (0.4.3 at
  this date, which also refuses a transaction with an input and no output, `NoOutputs`: the same class, `InvalidBeef`).
- `.github/workflows/release.yml`, `README.md` Releases: the crates.io trusted-publishing entries exist for both crates
  (verified 2026-10-10); releases go out by the tags, `core-v*` first, then `v*`. The release-hold sentences are gone.

### Tests

- `test_no_proof_is_the_payers_side` and `test_structural_only_is_the_named_opt_out_and_serves_by_name` assert the
  reader's word, `InvalidBeef { kind: "NoInputs" }` at offset 7 (the leading byte of the first transaction: the
  version, the two counts, the has-BUMP byte), the offset named in the `Display`, where they asserted `NoProof`.
- `witness_no_input_parent_beside_a_proven_stranger_is_refused` (bsv-stack-lean #58): a parent with no input beside a
  proven stranger whose BUMP is the only proof in the BEEF, the subject paying out of that parent, the stranger's root
  the header's. Refused, never served, the payer's side, the stranger's root never asked. On 0.4.0 the core's tap
  refused it as `NoProof`; on 0.4.1 the reader refuses it as `NoInputs`.
- `NoProof` keeps its class witness (payer-side, the txid in its words) in `test_accept_verdict_table`. Through the
  reader the word is unreachable at 0.4.1 (every ancestry must end at a proven transaction or a proven txid-only
  entry, so a valid BEEF that pays carries a BUMP); the core witnesses its own rule on the tap directly
  (`the_doors_no_proof_stands_beneath_the_reader`).

## 0.5.0 - 2026-10-09

The payment door reads a BEEF of any size, and the scripts run. The core is `bsv-middleware-core` 0.2.0; the SDK is
bsv-rs 0.4. The posture, as a rule (the owner's ruling of 2026-10-09; the stack review repository's charter "a BEEF
of any size"): a valid BEEF is never refused for its size or its counts; a refusal is for invalid bytes only, and
names them. This crate carries no limit, no count bound and no 413. Breaking: the verdict's shape and the SDK major;
every 0.3 function keeps its name, path and signature, and the fleet's call sites compile unchanged
(`src/api_surface_tests.rs`).

### Changed (breaking)

- `verify_brc29_payment`, `verify_brc29_payment_with_header_lookup`, `verify_brc29_payment_verdict`: the core's
  check reads the payment ONCE through the streaming reader of bsv-rs 0.4.0 with the scripts run (every unproven
  transaction's inputs executed against the parent outputs the BEEF carries; no transaction creates value; an Atomic
  subject the tip of its ancestry), then the subject's output, then a proof's presence, then each distinct root
  against the header service, lowest height first. 0.4.x checked the BEEF's structure alone and served an unsigned
  spend beside a proven stranger. Order: no header service (before the bytes are read); the bytes, at the soonest
  fault; the output (`WrongScript`, then `Underpaid`); a proof; the roots; `Ok(satoshis)`.
- `PaymentVerifyError::Unverifiable { reason: UnverifiableReason }` (was `{ satoshis, reason: String }`), the core's
  reason re-exported. `PaymentVerifyError::is_server_side()` is true for it when the reason is the server's
  (`HeaderLookupFailed { height, .. }`: the lowest height the service could not answer for) and false for every
  other variant, `NoHeaderService` included (a misconfiguration, 500, not a transient 503). The 0.3 variants
  `BadTransaction`, `MissingOutput` and `BadBeef` are gone: a payer's bytes are an `Unverifiable` reason now
  (`MalformedTransaction`, `OutputMissing`, `InvalidBeef { offset, kind, reason }`, `SpendRefused { offset, txid,
  input, why }`, `NoProof { txid }`, `NoTransaction`, the sender's `KeyDerivation`), every one of them payer-side.
  `Source(String)` is added for a byte source that fails (never for bytes in hand).
- The host's table (in the rustdoc of `PaymentVerifyError` and the README):

  | `PaymentVerifyError` | status | code |
  |---|---|---|
  | `NoHeaderService` | 500 | `ERR_SERVER_MISCONFIGURED` (fix the deployment) |
  | `KeyDerivation` (the server's key) | 500 | the host's own |
  | `Unverifiable`, `is_server_side()` | 503 | `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept: retry the same payment later |
  | every other refusal (`Unverifiable` payer-side, `Underpaid`, `WrongScript`, `RootMismatch`) | 400 | `ERR_PAYMENT_INVALID`, the quote kept: send another payment |

- The middleware's own path (`process_payment_with_storage*`, `judge_paying_output`): `Unverifiable` with a
  server-side reason stays 503 `ERR_HEADER_SERVICE_UNAVAILABLE` with the quote kept; `Unverifiable` with a
  payer-side reason is 400 `ERR_INVALID_PAYMENT` with the quote kept (as `RootMismatch`; the no-root ruling of
  2026-10-09); a `PaymentFault` is 500 `ERR_SERVER_MISCONFIGURED` (0.4.x answered a fault 400, when faults were the
  payer's bytes; they are the server's own key now). What the path reads is unchanged: output 0, script and amount,
  through the core's output check; no reader, no SPV.
- `verify_brc29_payment_structural_only`: through the reader's structure (no script run), the output and the proof's
  presence; serves (`Ok(satoshis)`) by name on the core's `RootsUnchecked`; a BEEF with no root is refused (`NoProof`)
  here too (0.4.x served it).
- `verify_brc29_payment_output` (the output check alone): unreadable bytes and a missing output are payer-side
  `Unverifiable` errors (were `BadTransaction`, `MissingOutput`).

### Added

- `verify_brc29_payment_verified(.., header_url) -> Result<VerifiedPayment, PaymentVerifyError>`: the same gate and
  refusals as `verify_brc29_payment`, with the subject's txid beside the amount (`VerifiedPayment { satoshis, txid }`,
  the core's, hashed by the reader while the bytes passed), so a host records the payment without parsing the BEEF a
  second time. Re-exports `UnverifiableReason` and `VerifiedPayment` at the root.
- The machine gate: `.github/workflows/ci.yml` (on PR and push to `main`: `cargo fmt --check`, clippy on both crates
  and the adapter on `wasm32-unknown-unknown`, the tests of both, both conformance runners by name, rustdoc with
  warnings denied, `cargo publish --dry-run` of the core, the adapter packaged once its core version is on crates.io,
  the manifests held free of `[patch]`) and `release.yml` (tag `core-v*` publishes the core, `v*` the adapter, through crates.io trusted
  publishing after the gate passes; action SHAs pinned). The crates.io trusted-publishing entries are the owner's to
  add (crates.io → crate → Settings → Trusted Publishing: repository `Calhooon/bsv-middleware-cloudflare`, workflow
  `release.yml`); until they exist the captain publishes with a token under the release hold.

### Conformance

- `conformance/brc29-payment-vectors.json` (and the core's copy `core/conformance/`) is the stack review repository's
  owned file (22 cases; the two no-root cases of 2026-10-09, `spv-no-root` and `spv-incomplete-beef`, `Unverifiable`
  with no fields, the payer's side), its bytes unchanged (the `producer` line included), pinned by digest
  (sha256 `836579ad…`, the sha every implementation pins; bsv-middleware-rs 0.4.0 pins the same).
  `spv-lookup-error` emits `fields.height` (the declared `fields.satoshis` divergence of 0.4.x is withdrawn). Both
  runners pass 22 of 22; `crate_result` is informational, `expected` is the judge. The emit mode is a check now
  (`the_twenty_synthetic_cases_regenerate_from_the_producer`): the 20 synthetic cases regenerate from the producer's
  fixed inputs and are held to the file's field for field (the owner's `note` and `crate_result` texts aside); the
  owner's two cases and the `rulings` list are never produced here.

### Dependencies

- `bsv-middleware-core` 0.2.0; `bsv-rs` 0.4 (was 0.3; the streaming BEEF reader, no `BeefLimits`); `worker` 0.8
  (unchanged). (`{:?}` of a linked `Transaction` prints a source as its txid in bsv-rs 0.4.0; no log line or test of
  this crate prints one.)

### Upgrade

- Match `PaymentVerifyError::Unverifiable { reason }` and render by `is_server_side()`: a two-arm match with a `_`
  arm compiles unchanged and answers 400 for a header outage; the three-arm form (500 `NoHeaderService` / 503
  server-side `Unverifiable` with the quote kept / 400 everything else) is the hosts' change
  (`src/api_surface_tests.rs` shows it). The amount is on `Ok` alone (or on `VerifiedPayment`).
- Delete arms for `BadTransaction`, `MissingOutput`, `BadBeef`: a `_` arm takes their cases.
- No limit to delete: this crate never had one. `src/transport/cloudflare.rs` still reads the whole request body into
  memory before the middleware runs; nothing refuses it for its size.
- Next: 0.6.0 streams the request body through `verify_stream_async` (`AsyncByteSource`), so the body is never held
  whole.

## 0.4.1 - 2026-10-08

### Changed

- **Authentication refusals are 401 responses from the middleware itself, never an `Err`.** `process_auth`,
  `process_auth_with_storage`, `process_auth_do`, `process_auth_lane` and `process_auth_lane_with_storage` answer
  every refusal as `Ok(AuthResult::Response(..))`: status 401, the body
  `{"status":"error","code":"…","description":"…"}`, the CORS headers, unsigned (there is no session to sign with,
  as the existing 401s already were). The codes are the ones the crate has declared for them since 0.1
  (`AuthCloudflareError::status_code()` has always said 401): `UNAUTHORIZED` (no auth headers; the reference's
  body, its `message` field), `ERR_SESSION_NOT_FOUND` (no session for the nonce or identity named),
  `ERR_INVALID_AUTH` (the header's identity is not the session's; the signature is missing or does not verify; the
  session never completed its handshake; a general message without `x-bsv-auth-nonce`; headers that do not form a
  BRC-103 message; a handshake message refused: an unparseable body, a certificate message whose signature or
  certificates fail), `ERR_REPLAYED_REQUEST` (the per-request nonce already used). 0.4.0 raised four of these as
  `Err(AuthCloudflareError::InvalidAuthentication(..))` ("Message identity key is not the session's", "Invalid
  message signature", "Session not authenticated"), and the transport's header refusals and the handshake path's
  refusals likewise; every host rendered an `Err` as a generic 500, so the clients that re-handshake on 401 only
  (`AuthFetch`, and the paid-call helpers built on it) never recovered a stale session. `Err` from `process_auth*`
  now means a fault: storage (KV, Durable Object, D1), the server's own key, the transport, the SDK. No public item
  changed; a host's existing `match` compiles unchanged and sees the 401 on the `Response` arm it already has.
  (Reference note: the Express middleware answers 401 `UNAUTHORIZED` for a request without auth headers; a general
  message its SDK refuses is swallowed by the `Peer` and never answered. The 401 here is this crate's own rule, as
  the `ERR_REPLAYED_REQUEST` 401 was.)

### Behaviour

- Served requests, the handshake replies and response signing are byte-for-byte 0.4.0; the three 401 bodies that
  existed (`UNAUTHORIZED`, `ERR_SESSION_NOT_FOUND`, `ERR_REPLAYED_REQUEST`, and the missing-nonce
  `ERR_INVALID_AUTH`) are byte-for-byte too. The general path's decision is a `Request`/`Response`-free judgement
  inside `middleware::auth`, so it runs under native `cargo test`: each refusal pinned at 401 with its code and
  nothing consumed or served, a storage fault pinned as the `Err` it was.
- The core (`bsv-middleware-core`) is unchanged, 0.1.0.

## 0.4.0 - 2026-10-08

The core extract. The rules moved to a new runtime-free crate, `bsv-middleware-core` 0.1.0 (this repository,
`core/`); this crate is now the Cloudflare Workers adapter over it. Carries everything in 0.3.7, 0.3.8 and 0.3.9.
**One breaking change, for 0.3.9 adopters only:** `PaymentVerifyError::Unverifiable` carries `{ satoshis, reason }`
here where 0.3.9 carried `{ height, reason }`; a match written against 0.3.9's fields must change (a `_` arm compiles
unchanged). Every other 0.3 public item keeps its name, path and signature (re-exported from the core where the type
moved), and the fleet's call sites compile unchanged. Versions below 1.0 may change public API between minors.

### What moved to the core (re-exported here at the 0.3 paths)

- `types::{AuthContext, PaymentContext, BsvPayment}`.
- `transport::{auth_headers, HttpRequestData, HttpResponseData}`; the request payload builder, the varint
  writer, the signable-header filters and `message_to_headers` are `bsv_middleware_core::brc104`
  (`CloudflareTransport` delegates to them).
- `middleware::session_lane` (whole; the adapter keeps the suite and `tests/fixtures/session_lane.vectors.json`).
- `refund::signer` (whole); `issue_refund` derives the client's key through `bsv_middleware_core::refund`.
- The BRC-103 sign/verify, the identity binding, the `InitialResponse` and `CertificateResponse` builders and
  response signing (`bsv_middleware_core::auth`, over a `SessionBinding`); `process_auth*`, `sign_response` and
  `sign_json_response` call them and are byte-for-byte on the wire.
- BRC-29 derivation, the output check, BEEF completeness and the SPV decision
  (`bsv_middleware_core::{brc29, spv, payment_verify}`), answered in the six words (`PaymentVerdict`).
- `PAYMENT_NONCE_SCOPE` (`bsv_middleware_core::store`).

### Added

- `UrlHeaderService`: the core's `HeaderService` over a ChainTracks-compatible base URL (Workers `fetch`), built
  only through the 0.3.6 configuration gate (`UrlHeaderService::resolve`).
- `verify_brc29_payment_verdict`: the core's `PaymentVerdict` through any `HeaderService`, for callers that
  decide the words themselves.
- `accept_verdict`: the one visible match from the core's words to `PaymentVerifyError` / `Ok(satoshis)`.
- `PaymentVerifyError::Unverifiable { satoshis, reason }`: new on this line (0.3.9 introduced it on the 0.3 line as
  `{ height, reason }`; see Changed). A host's `_` arm compiles unchanged; that arm answers the client's 400 today, so
  hosts should add a 503 arm for it (the quote kept).
- `PaymentVerifyError: From<PaymentFault>`; `AuthCloudflareError: From<bsv_middleware_core::AuthError>`.
- `SessionNonceStore(&storage)`: any `SessionStorage` as the core's `PaymentNonceStore`; `D1ClaimStore(&db)`
  (feature `d1-claims`): the D1 table as the core's `ClaimStore`.
- `bsv_middleware_cloudflare::core` (the core crate as a module) and the top-level `HeaderService`,
  `PaymentVerdict`, `PaymentFault` re-exports.
- `core/tests/conformance_brc29.rs`: the core runs the 20 vectors of `conformance/brc29-payment-vectors.json` (0.3.7)
  through its `HeaderService` trait with a stub, from its own copy of the file (`core/conformance/`, shipped in the
  core's package); the adapter's runner re-pins the root file with the 0.4.0 producer line, writes both copies on
  `emit`, and pins the core's copy byte-identical to the root one.

### Changed

Against 0.3.9 (the last release on the 0.3 line), three behaviours differ and are intended:

- `Unverifiable` carries `{ satoshis, reason }` (0.3.9: `{ height, reason }`), matching the conformance vectors as the
  vectors' owner (bsv-stack-lean) keeps them: `spv-lookup-error` expects `fields: {satoshis}`; 0.3.9's file wrote
  `{height}` and retired the glossary entry `AcceptedUnverified`, this file keeps the entry as a retired alias.
- Root precedence: the core asks the header service about every root and a mismatch at any height wins over an
  unanswered root (`RootMismatch`, 400); 0.3.9 stopped at the lowest height that did not match, so a lookup error at
  a low height answered `Unverifiable` (503) even when a higher root was wrong. A lookup error cannot mask fraud here.
- Underpaid / WrongScript on the middleware's own payment path answer 400 `ERR_INVALID_PAYMENT` with the quote kept
  (0.3.8 and 0.3.9 answered 402 with a fresh challenge); reference parity with the Express payment middleware.

- **A header lookup the service cannot answer fails closed.** 0.3.x accepted a payment whose merkle root could not be
  checked (service unreachable, HTTP error, unparseable answer, height not yet indexed) with a logged warning; 0.4.0
  refuses it, by the project's ruling of 2026-10-08: a root that was not checked against a block header is not
  evidence. `accept_verdict`, and with it `verify_brc29_payment`, `verify_brc29_payment_with_header_lookup` and
  `verify_brc29_payment_verdict`'s callers that use it, answer `Err(PaymentVerifyError::Unverifiable { satoshis,
  reason })` where 0.3.x answered `Ok(satoshis)`, so no host serves on it by accident. On the middleware's own path
  (`process_payment_with_storage`, `process_payment_with_storage_signed`, the deprecated `process_payment`) the word
  is `503 ERR_HEADER_SERVICE_UNAVAILABLE` with the quote kept: a transient server-side condition (nothing charged, the
  prefix not consumed, no fresh challenge, the wallet not called; the client retries the same payment later),
  distinct from `500 ERR_SERVER_MISCONFIGURED` for `NoHeaderService` and from the 400s for a payment that is wrong
  (`Underpaid`, `WrongScript`, `RootMismatch`, a `PaymentFault`). The one function that still answers `Ok` with roots
  unchecked is the named opt-out `verify_brc29_payment_structural_only`, because its caller asked for that by name;
  it no longer goes through `accept_verdict` for that word. The conformance file's `spv-lookup-error` case expects
  `Unverifiable`, refused, and carries the ruling in its `rulings` list. Hosts that run their own payment flow
  through `verify_brc29_payment` should render the new variant 503-class (today a two-arm match answers 400).
- **A short or misdirected payment on the middleware's own path is refused with `400 ERR_INVALID_PAYMENT` and the
  quote is kept** (`process_payment_with_storage`, `process_payment_with_storage_signed`, the deprecated
  `process_payment`; the core's `Underpaid` / `WrongScript` on output 0). 0.3.8 answered `402 ERR_INVALID_PAYMENT`
  with a fresh challenge. Now: no fresh challenge, the derivation prefix not consumed, the wallet not called, and the
  body says the challenge is unchanged, so an honest client corrects the payment and retries under the same prefix.
  Why: the Express reference (`payment-express-middleware`) answers 400 for every refusal after the challenge and
  reserves 402 for "pay now"; a 402 re-arms automated payers (AuthFetch-class clients) into a second payment for the
  same request while the first sits un-internalized; one live quote per request keeps the single-use rule simple;
  and existing hosts built on this crate's `verify_brc29_payment` already answer 400 and keep the quote. `NoHeaderService` stays `500 ERR_SERVER_MISCONFIGURED`,
  `RootMismatch` and a `PaymentFault` `400 ERR_INVALID_PAYMENT`, `Unverifiable` `503 ERR_HEADER_SERVICE_UNAVAILABLE`
  (above). The words did not change; the HTTP rendering of three of them did, and one case's expected word
  (`spv-lookup-error`) changed with the ruling.

### Behaviour

- Unchanged on the wire, except the two refusals under Changed. The verdict mapping is documented in
  `payment_verify`: `Verified` is the only `Ok(satoshis)`; every other word is the same-named `Err`, `Unverifiable`
  included (**fail-closed**, with the reason logged).
- `verify_brc29_payment_structural_only` answers through the core's `Unverifiable` word when a proof carries
  roots and serves it with the warning logged, as 0.3.6 did: the named opt-out is the one place that may.
- **The middleware's own payment path decides from the core's words.** `process_payment_with_storage`,
  `process_payment_with_storage_signed` and the deprecated `process_payment` run the core's output check
  (`bsv_middleware_core::verify_payment_output`) on output 0 and match its `PaymentVerdict` once
  (`judge_paying_output`): `Verified` serves and records the amount read; `Underpaid` / `WrongScript` are
  `400 ERR_INVALID_PAYMENT` with the quote kept (the prefix not consumed, no fresh challenge, the wallet not called;
  see Changed); a `PaymentFault` or `RootMismatch` is `400 ERR_INVALID_PAYMENT`, the prefix kept; `NoHeaderService` is
  `500 ERR_SERVER_MISCONFIGURED` (the server's own fault, never a client error); `Unverifiable` is
  `503 ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept (refused, fail-closed; see Changed). Only `Verified` serves.
  The output check answers three of the six words today: this path
  runs no SPV (no merkle proof is checked against a header; what the wallet storage server does on
  `internalizeAction` is not verified by this crate, and `verify_brc29_payment` is the caller's proof step before
  the middleware); the other arms are the path's standing answer should the check grow a proof step. Every payment
  0.3.8 served is served, with the same `satoshis_paid`; the one wire answer that changed is the refusal under
  Changed.

### Tests

- 0.3.8 baseline: 212 unit + 2 conformance-file tests. 0.4.0: adapter 220 unit + 4 conformance-file tests (the
  runner, the pinned bytes, the core's copy, the ruling; the emitter is ignored); core 89 unit (82 without `refund`)
  + 3 conformance. 23 test paths moved from the adapter to the core, none lost. Both runners check the outcome as
  well as the word: only `Verified` serves.

### Known

- Error-code spelling: hosts that run their own payment flow through `verify_brc29_payment` have answered
  `ERR_PAYMENT_INVALID` for a refused payment; this crate and the Express reference spell it `ERR_INVALID_PAYMENT`.
  The Express spelling is the one to keep; aligning the hosts (or documenting the alias) is a later release.
- Hosts on a two-arm match (`NoHeaderService` → 500, `_` → 400) render the new `PaymentVerifyError::Unverifiable`
  as the client's 400 today; the intended answer is 503-class with the quote kept, so the client retries the same
  payment. The hosts' change, not this crate's.
- The conformance file's `words` glossary still spells `Unverifiable` by its retired name `AcceptedUnverified`, and
  the ruled case's `expected.fields` carry that word's `satoshis`; both are the file owner's to change in a reviewed
  diff. This crate's copy differs from the owner's in the `producer` line, the ruling's `why` (public wording) and,
  on the ruled case, `crate_result` and `note` (this crate's own answer, now a refusal).
- `HeaderService::merkle_root` and the core's store traits return `impl Future` without a `Send` bound, by design
  for wasm32. A host on a multi-threaded runtime needs its own implementations' futures to be `Send`; the verifier
  is generic over the service, so that works, but it is the host's obligation and the core README will say so
  before a native host adopts the trait.

### Removed from the dependency list

- `hmac` and `ripemd` (they moved with the lane and the signer; `sha2` stays for the Durable Object cell).

## 0.3.9 - 2026-10-08 (0.3 line, branch `release-0.3`, tag `v0.3.9`)

- Fails closed on a header-service lookup error: `verify_brc29_payment` (and the `_with_header_lookup` form) return
  `Err(PaymentVerifyError::Unverifiable { height, reason })` instead of accepting with a warning; the middleware's own
  payment path answers 503 `ERR_HEADER_SERVICE_UNAVAILABLE` with the quote kept (prefix not consumed, wallet not
  called). The owner's ruling of 2026-10-08. The conformance file's `spv-lookup-error` case expects `Unverifiable`.
- No other change: 0.3.8's 402-with-a-fresh-challenge on Underpaid / WrongScript stays on this line.

## 0.3.8 - 2026-10-08

### Fixed

- **The middleware's own payment flow reads the paying output** (P0-3b). `process_payment_with_storage`,
  `process_payment_with_storage_signed` and the deprecated `process_payment` now run `verify_brc29_payment_output` on
  output 0 before the derivation prefix is consumed and before `internalizeAction`. Until now nothing on this path
  compared the output with the price or checked that it pays this server's BRC-29 derived key; the storage server
  checks neither, so an underpaid payment, or one paying another key, was served. 0.3.7 shipped the conformance
  vectors without this wiring.

### Behaviour

- A payment whose output 0 carries less than the price, or is not locked to the server's derived key for (prefix,
  suffix, the authenticated identity), is refused with `402 ERR_INVALID_PAYMENT` and a fresh challenge; the storage
  is not called and the prefix is not consumed, so the client may retry it.
- An unreadable payment transaction, or one with no output 0, is refused with `400 ERR_INVALID_PAYMENT`; the prefix
  is not consumed.
- `PaymentContext::satoshis_paid` (and so `x-bsv-payment-satoshis-paid`) is the amount read from output 0, not the
  price: an overpayment records what was paid.
- The middleware does not run BEEF structure or SPV (`verify_brc29_payment` stays the caller's choice).
- Exact-price payers to the key derived from the same `server_private_key` see no change. A deployment whose payment
  key differs from the key its clients derive for will now be refused instead of recording outputs it cannot spend.

## 0.3.7 - 2026-10-08

### Added

- `verify_brc29_payment_with_header_lookup`: `verify_brc29_payment` with the header lookup supplied by the caller
  (`Fn(height) -> Future<Result<merkle_root, reason>>`) instead of a `header_url`; same fail-closed mismatch,
  fail-open service error (0.4.0 fails closed on it; see 0.4.0 Changed). For a service binding, a cached header
  store, or a conformance runner.
- `conformance/brc29-payment-vectors.json` + `conformance/README.md`: 20 implementation-neutral BRC-29 payment
  verification vectors (amount, script, first-output rule, pay-yourself, header-service gate, SPV), produced and run
  by `tests/conformance_brc29.rs`. A second implementation runs the same file. No behaviour or signature changes.

## 0.3.6 - 2026-10-08

### Added

- `payment_verify`: `expected_brc29_locking_script`, `verify_brc29_payment_output` (script + amount, sync) and
  `verify_brc29_payment` (adds BEEF structural completeness and SPV against a header service you run), for callers
  that run their own payment flow and want the pays-us-correctly and real-and-confirmable checks before
  `internalizeAction`.
- `verify_brc29_payment_structural_only`: the same offline checks with **no SPV**, for adopters that have no header
  service. Opt-in by name; a warning is logged whenever merkle roots go unchecked.
- `PaymentVerifyError::NoHeaderService`.
- Feature `d1-claims`: `claim_payment_nonce` / `release_payment_nonce`, an atomic single-use payment-nonce claim on a
  D1 table (`PAYMENT_CLAIMS_SCHEMA`), for callers outside the stock middleware or on the eventually-consistent KV
  backend.
- docs.rs builds with all features.

### Behaviour

- **A header service URL is required for `verify_brc29_payment`.** `header_url = None`, `Some("")`, the
  `DEFAULT_CHAINTRACKS_URL` `.invalid` placeholder (in any case, with or without a trailing slash or dot), any other
  `.invalid` host, a value without an `http(s)://` scheme, or a value whose host the gate cannot classify as a real
  hostname (userinfo, percent-encoding, backslashes, whitespace, non-ASCII, a non-numeric port) returns
  `Err(NoHeaderService)` before any other check. The host is normalised before the placeholder comparison, so no
  spelling of the placeholder slips through to DNS and fails open. SPV is never skipped
  silently. Once a service is named, a service error (unreachable, HTTP error, unparseable answer) still fails open
  with a logged warning (until 0.3.8; 0.4.0 fails closed on it, see 0.4.0 Changed), and a merkle root that differs
  from the block header still fails closed with `RootMismatch`.
- The configuration gate and the per-root SPV decision are pure functions with table tests (match, mismatch, lookup
  error, and every refused `header_url` shape); the header lookup is injected into the loop that runs them.

## 0.3.5 - 2026-09-20

Session-lane hardening; no new API.

- The lane's replay window rides across the Durable Object store as a decimal string, and a laned counter above
  `MAX_SAFE_COUNTER` (2^53 − 1) is refused by name instead of faulting the store.
- Every 64-bit field of the session cell and its body types documents its bound.

## 0.3.4 - 2026-09-14

- **Session lane (opt-in).** One BRC-103/104 handshake per origin, then MAC'd calls with no wallet calls and one
  Durable Object round trip: `process_auth_lane`, `LaneAuthResult`, `seal_lane_response` / `seal_lane_response_text`,
  `request_presents_lane`, the `x-bsv-lane-offer` header on the first signed general message that asks, and the pure
  rules in `middleware::session_lane`. The MAC vectors are `tests/fixtures/session_lane.vectors.json`, sha256-pinned.
- `mint_attested_lane`: a lane for an identity a first-party authority has proven, with the same record and lifetime
  as the signed-read mint.
- `sha2` is a plain dependency (the lane MACs); `ripemd` stays behind `refund`.

## 0.3.3 - 2026-09-09

- **Durable Object session backend (opt-in).** `process_auth_do`, `AuthSessionStore`, `DoSessionStorage`: one object
  per session nonce holds the session record and the consumed per-request nonces (an atomic put-if-absent, no KV
  write per request); KV stays the cold path.
- `SessionStorage::get_session_and_consume`: the hot path in one round trip, as an additive trait default
  ("unsupported") that every existing backend keeps.
