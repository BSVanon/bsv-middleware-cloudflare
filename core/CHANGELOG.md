# Changelog

All notable changes to `bsv-middleware-core`. Versions below 1.0 may change public API between minor versions;
patch versions are additive unless a line below says otherwise.

## 0.5.0 (adapter 0.8.0) - 2026-12-09

- Builds on bsv-rs 0.9: the requirement is `bsv-rs = "0.9.5"` (caret, 0.9.5 or a later 0.9 patch), feature lists and Rust 1.88 unchanged. The public items that carry bsv-rs types (`ChainTip`, the wallet and key types the auth and refund rules take) are bsv-rs 0.9's, so a host moves to bsv-rs 0.9 with this release.
- A host's own `HeaderService::mining_tip` builds its `ChainTip` through bsv-rs 0.9's constructor: `ChainTip::new(height, median_time_past).with_genesis_height(..).with_csv_height(..)`.
- The full check (`verify_brc29_payment`, `verify_brc29_payment_verified`, the stream doors) runs an unproven spend under bsv-rs 0.9's default evaluation mode: an unlocking script must be push-only at a transaction version of 1 or below alone, and the Chronicle opcodes run at every version.
- The per-stack memory budget (`DEFAULT_STACK_MEMORY_LIMIT`, 1,000,000 bytes, or the host's figure) bounds a script step's working memory as it bounds an element's storage: a spend whose step needs more is `MemoryNotJudged` naming the budget in force.
- The streaming reader judges a BEEF whatever the order of its entries, and the full check asks the host's mining tip (`HeaderService::mining_tip`, once a payment) for a proven coinbase and an unproven transaction in the same BEEF, whichever is written first, so a spend of the coinbase is judged for its maturity against the tip in either order. Pinned by `payment_verify`'s `a_spend_of_a_coinbase_asks_the_tip_whichever_is_written_first`. An `InvalidBeef` refusal's `kind` names one of bsv-rs 0.9's kinds (which add `DuplicateOffset`, `LeftDuplicateBelow`, `ElementDisagrees` and `StepIsTransaction`).
- An input the reader does not judge (bsv-rs's `NotJudgedCause`, carried by `Verdict::NotJudged` or `SpendRefusal::NotJudged`) is answered by its cause, never accepted: a work bound (`WorkBudgetExceeded`, `TransactionWorkBudgetExceeded`) is the host's: the new `UnverifiableReason::WorkNotJudged { offset, txid, input, cause }`, not judged, never the payer's `SpendRefused` (`is_work_decline()` names it; its text: "Not judged: this host declined work for the script of input {input} of transaction {txid}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors), under this host's work resource bound ({cause}): a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins."); the payer's coin outside the interpreter's eras or past a representable height (`PreGenesisCoin`, `SourceHeightOverflow`) is the payer's `SpendRefused`, "not judged at this host: {cause}"; the host's tip or chain figures (`PreGenesisSpend`, `TipHeightOverflow`, `ZeroActivationHeight`) are the server-side `MiningContextUnavailable`, its `check` naming the cause; a cause of a later release is the payer's `SpendRefused` naming it. At the door's settings (a per-input work limit, no chain parameters) the reader reaches `WorkBudgetExceeded` alone. An answer of the reader this version does not read is `MalformedTransaction`, never accepted. Pinned by `payment_verify`'s `every_cause_of_an_input_not_judged_names_itself_and_its_side` and `a_work_decline_is_the_hosts_not_judged_never_the_payers_refusal`.
- The output check and the subject's txid (`verify_payment_output`, `payment_subject_txid`) read a payment in one parse under bsv-rs 0.9's proportional parse budget (`BeefParseBudget::per_element_overhead_multiple`) at the new `PAYMENT_PARSE_OVERHEAD_MULTIPLE`, 96: each element of the BEEF holds at most 96 times its own wire bytes in the reader's structures, so a parse of a payment within the door's figure holds at most 96 times that figure: 614,400 × 96 = 58,982,400 bytes, under half of a Worker isolate's 128 MB ("Memory per isolate", https://developers.cloudflare.com/workers/platform/limits/). 96 is above 68, the least multiple bsv-rs 0.9.5 states (in the rustdoc of `per_element_overhead_multiple`) admits every element its reader admits on any target, so the budget refuses no element the reader admits. The streaming doors hold no parsed BEEF and take no parse budget. Pinned by `tests/payment_parse_budget.rs` (the widest payment of each shape near the figure, 68,000 empty outputs, 14,900 inputs, 9,000 small transactions and a BUMP of 16,384 leaves, and two element shapes at the reader's widest, read as without the budget; `the_multiple_carries_headroom_and_holds_under_half_an_isolate` holds the arithmetic) and `brc29`'s `the_output_check_parses_under_the_proportional_budget`.
- A BRC-29 key id the wallet refuses as an invalid parameter (bsv-rs's `WalletRefusal` of class `InvalidParameter`: the payer's prefix and suffix past the wallet's 800-character bound) is the payer's `Unverifiable` with `KeyDerivation`, read by the refusal's class; any other derivation failure stays the host's `PaymentFault::KeyDerivation`. Pinned by `brc29`'s `a_key_id_past_the_wallets_bound_is_the_payers`.
- Add `brc104::signable_request_header_forms`: the forms in which a client may have signed a request's headers, the reference's first (a `multipart/form-data` content type whole, boundary and parameters included, any other by its media type alone; bsv-blockchain/ts-stack `authenticatedContentType`, `packages/sdk/src/auth/utils/paymentTransport.ts:84-90`, which bsv-rs 0.9's `AuthFetch` also signs), then, for a multipart content type with parameters, by its media type alone.
- `brc104::signable_request_headers`, `signable_request_header_forms` and `signable_response_headers` are bsv-rs 0.9.5's signed header lists (`auth::transports::signed_request_headers` and `signed_response_headers`, the lists bsv-rs's `AuthFetch` signs and reads) and return a `Result` (`bsv_sdk::Result`). The rule, as bsv-rs states it: a request signs every `x-bsv-*` header but `x-bsv-auth*`, `authorization` and the content type (a `multipart/form-data` value whole, any other value its media type), a response the same less the content type; names lower-cased, values as given, ordered by name as the reference's `localeCompare` orders them; a signed name given twice after lower-casing is an `Err` in the words of bsv-rs's request reader (`Authenticated request contains duplicate header: <name>`). Pinned by `brc104`'s `the_signed_header_lists_are_bsv_rs_s`.
- `auth::build_certificate_response` writes `initial_nonce` = the session nonce beside `nonce` and `your_nonce`, as the reference `Peer` writes a certificate response and as a bsv-rs peer requires it at intake. Pinned by `tests/certificate_response_peer.rs`: a bsv-rs 0.9.5 `Peer` that asked for the certificate takes the response whole (its intake, the signature over the session, the certificate against its requested set).
- Session nonces and derivation prefixes are issued and checked by bsv-rs 0.9's nonce helpers. Across the 0.8 and 0.9 lines of bsv-rs a door does not verify every prefix the other line issued: none issued on 0.9 is verified on 0.8, and about 1 in 256 issued on 0.8 is not verified on 0.9 (bsv-rs's public migration page, https://github.com/Calhooon/bsv-rs/blob/v0.9.5/docs/MIGRATION-0.9.md, section 5, its first row). A derivation prefix a door built on this crate issued does not expire, and issuing one records nothing: this crate keeps no list of the challenges it has issued, so no moment can be read at which none is outstanding. A payer whose prefix the door does not verify is answered 400 `ERR_INVALID_DERIVATION_PREFIX` with no challenge in the answer, its description: "The X-BSV-Payment-Derivation-Prefix header is not valid: ask for a new challenge by sending the request again without a payment; a payment already sent is the host's to settle or return." The payer's client asks again without a payment and is given a fresh challenge; the door has not taken the payment that payer sent, and a payer whose wallet broadcast it before the paid retry has paid an output the host's wallet has not internalized. Deploy each Worker at 100 percent at once; a host that keeps its own quote lifetime swaps when no quote it issued is alive. Session nonces are looked up by the session, not verified across the lines.
- At the verifier (the full check, the stream doors, the structural-only check, `verify_payment_output`, `payment_subject_txid`), a payment BEEF with no Atomic prefix is judged by the transaction written last, and that transaction must be one no unproven entry of the same BEEF spends (no input of such an entry names it, whichever output). The door reads bsv-rs's own answer, `LastEntrySpend`: at the end of the stream at the full check, the stream doors and the structural-only check (`AsyncStreamVerifier`/`StreamVerifier::last_entry_spend`, with no state that grows with the BEEF), and on the one parse of the output check and the subject's txid (`Beef::last_entry_spend`, asked on the BEEF as read). Its answers: no unproven spender, the door goes on; an unproven spender, the door's own word below; no transaction written in full, the door's answer to a BEEF that pays nothing (`NoTransaction` at the full and structural checks, `MalformedTransaction` at the output check and the subject's txid); the reader cannot tell, or answers in a way this version does not read, the door's other word below, never an accept. An entry proven by a BUMP is a mined transaction whose root the door holds to a header, and is not counted. When an unproven entry spends it, the door answers its own word, `Unverifiable` with the new `UnverifiableReason::SubjectNotLast { last, spent_by }` (display hex; the enum takes a new reason in a minor release), and judges no output and asks no header: at the full check and the stream doors once the reader has read the BEEF whole, at the structural-only check, and at the output check and the subject's txid (`verify_payment_output`, `payment_subject_txid`). Its text: "This door judges the transaction written last: write the payment last. The transaction written last is {last}; {spent_by}, written before it, spends it." The adapter's `response_class()` answers it 400 `ERR_SUBJECT_NOT_LAST`. Where the reader cannot tell (at these doors, a transaction written last whose txid is also written earlier in the BEEF, in full or as a txid alone: `RepeatedLastEntry`), the door answers the new `UnverifiableReason::SubjectNotDetermined { last, reason }`, judges no output and asks no header: "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: {last}, written last, is also written before it. Write each transaction once with the payment last, or name the payment with an Atomic prefix." The adapter's `response_class()` answers it 400 `ERR_SUBJECT_NOT_DETERMINED`. The adapter's stock payment door takes a payment only as Atomic BEEF and so never asks these functions about a BEEF with no prefix. A BEEF with an Atomic prefix is judged by the transaction the prefix names. Pinned by `payment_verify`'s `with_no_prefix_a_last_transaction_another_entry_spends_is_the_doors_own_refusal`, `with_no_prefix_a_last_transaction_also_written_before_it_is_not_determined`, `with_no_prefix_a_proven_entry_that_spends_the_last_transaction_leaves_it_the_payment`, `a_beef_with_no_transaction_in_full_pays_nothing_at_every_door`, `the_rule_for_a_beef_with_no_prefix_is_the_readers_answer` and `the_same_transactions_written_in_order_or_named_by_a_prefix_are_judged_by_their_output`; the subject-read comparison (`tests/payment_subject_read.rs`) counts the door's own answers where the reference read takes a last entry an unproven entry spends, or whose txid is written more than once.
- Pinned by `tests/spend_default_mode.rs`.
- `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400 bytes) is measured on the decoded transaction: the length of the BEEF or transaction bytes a door is handed or pulls, never of an encoding (base64, JSON, a header's value or a multipart part) that carried them. The README and the doc comments say so.
- A host that matches the non-exhaustive `UnverifiableReason` with a catch-all answers by the reason's class there (the adapter's `PaymentVerifyError::response_class()`), so a reason added later surfaces by itself.
- `PrefixClaim` gains `Retaken`: the bound transaction re-taking its released attempt (an attempt whose wallet call ended in an error), answered to one re-take alone, by a store whose re-take is exact (one indivisible step, as its claim) and which every door that shares the wallet identity claims its prefixes through. A door serves a wallet answer of `accepted: true, isMerge: true` on a `Retaken` claim and on no other. `Won` is a fresh binding, and a re-take answered by any other store. `MemoryStore` answers a re-take `Retaken`. A host that implements `PaymentPrefixStore` itself answers a re-take of a released record `Retaken` only when both hold of its store, and `Won` otherwise; it never answers `Retaken` to a fresh claim. A host that matches `PrefixClaim` adds the arm (`Retaken` proceeds to the wallet as `Won` does). The conformance kit takes `Retaken` or `Won` for a re-take and refuses `Retaken` for a fresh claim. Pinned by `a_released_prefix_is_retaken_by_its_own_txid_only` and `tests/store_conformance.rs`'s `a_retake_answers_retaken_or_won_and_a_fresh_claim_never_retaken`.
- `auth::generate_random_nonce` returns `Result<String, AuthError>`: when the randomness source fails, no nonce is issued and the caller is handed `AuthError::Config`; `sign_general_message`, `sign_http_response` and `build_certificate_response` answer that `Err` and build no message. Pinned by `a_nonce_is_not_issued_when_the_randomness_source_fails`.
- Migration: a lock move to core 0.5.0 (adapter 0.8.0) and bsv-rs 0.9.5, with the `ChainTip` constructor above where a host builds one, and a caller of `brc104::signable_request_headers` or `signable_response_headers` handles their `Err` (a signed name given twice). A caller of `auth::generate_random_nonce` handles its `Result`. A host that calls bsv-rs itself takes bsv-rs's own migration for those calls: https://github.com/Calhooon/bsv-rs/blob/v0.9.5/docs/MIGRATION-0.9.md. The 22 vectors are unchanged.

## 0.4.8 (adapter 0.7.9) - 2026-11-28

- The SDK floor moves from `bsv-rs = "0.8.14"` to `bsv-rs = "0.8.15"` (caret, so a later 0.8 patch resolves), feature lists and Rust 1.88 unchanged. bsv-rs 0.8.15 is the patched version named by six published bsv-rs advisories: GHSA-f2rq-878r-pgxv, GHSA-jx5m-j63r-7fgw, GHSA-pfv3-7r7f-mhgh, GHSA-jjhc-7hvh-c3hm, GHSA-mp9c-g2q9-q3qw and GHSA-jgrp-wvcx-vxf3. A requirement of `"0.8.15"` admits no bsv-rs below it, so a host's lock holds 0.8.15 or later.
- The change is the manifest, version lines in the README and one sentence of documentation; no code changes. The payment figure (614,400 bytes) was read again at this pin and stays as it is. The sentence on it in the README and in the doc comment of `DEFAULT_PAYMENT_BYTES_LIMIT` now reads: "The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it."
- Migration: a lock move to core 0.4.8 (adapter 0.7.9) and bsv-rs 0.8.15 (an exact pin on bsv-rs moves by hand). No call shape moves; the 22 vectors are unchanged.

## 0.4.7 (adapter 0.7.8) - 2026-11-28

- Add `body_bound`, the rules of the auth layer's bounds on a request's body: `DEFAULT_MAX_REQUEST_BODY_BYTES` = 8,388,608 (8 MiB, the reference auth middleware's figure, bsv-blockchain/ts-stack 57c5f13 `packages/middleware/auth-express-middleware/src/index.ts:52`), the most of one request's body the layer reads; `DEFAULT_MAX_HELD_BODY_BYTES` = 33,554,432 (32 MiB, four bodies at the bound), the most it holds at once in one isolate, each body charged as it arrives; `DEFAULT_BODY_DEADLINE` = 30 seconds (the reference's figure, `src/index.ts:2213`, answered 408 at `src/rawRequestBody.ts:101`), the longest the whole read of one body runs. The reference's total is 64 MiB, each chunk counted as it arrives (`src/rawRequestBody.ts:19`, answered 503 at `:88-90`); the total here differs in figure, because a Worker's isolate is memory-limited and serves several requests at once, and matches in the 503. The total bounds the bodies this layer is holding while their callers are not yet authenticated; it does not bound the bodies that authenticated requests' handlers are still holding, because a body is given back to the count when it is handed to the host, and a host bounds those by its own work. The total is one figure for the isolate and does not tell a known caller from an unknown one: the layer holds no session in the isolate, and telling them apart would cost a storage round trip before every read. Every figure is the host's.
- `BodyBounds` holds the figures as a host names them (`max_request_body_bytes`, `max_held_body_bytes`, `body_deadline`; `Default` is the three defaults; `new` (the bound and the total, the deadline at its default), `with_max_request_body_bytes`, `with_max_held_body_bytes`, `with_body_deadline`; a later figure joins without changing a host's code). The adapter's entry points without a suffix apply the defaults by themselves; a host names its own through their `_with_body_bounds` twins.
- `BoundedBody::admit(&ledger, declared, budget, total)` before any byte is read: a declared length over the budget is `BodyRefusal::TooLarge { size: Some(..) }`, and admission charges nothing and reserves nothing. `push(chunk)` charges the chunk to the `BodyLedger` under the total before it keeps it (a chunk that would pass the total is not kept: `BodyRefusal::BodiesFull`), keeps at most the budget plus one byte in a buffer that grows with what has arrived, and is `TooLarge { size: None }` once it holds one byte past the budget; `into_vec()` hands the bytes over and gives the charge back, and a drop gives it back on every other path. `declared_length` reads a `Content-Length` (decimal digits only). `BodyRefusal` (a match on it carries a catch-all arm) answers `status()` (413, 503 or 408), `code()` (`ERR_AUTH_BODY_TOO_LARGE`, `ERR_AUTH_BODIES_FULL`, `ERR_AUTH_BODY_TIMEOUT`), `retry_after_seconds()` (`BODIES_FULL_RETRY_AFTER_SECONDS`, 2, on the 503), `to_json()` and `log_line()` (`auth.body_refused ...`); `TimedOut { held, waited_ms, deadline_ms }` is the host's answer to a body that did not arrive within its deadline, "This request's body did not arrive within {seconds} seconds, the longest this host waits for one: a bound of this host.". No existing item changes.
- Pinned by `body_bound`'s tests on a 64-byte figure: `BodyBounds`' defaults and builders; exactly the figure in chunks of every size; one byte over refused holding the bound plus one, never with room past it; a declared length over refused with nothing charged; a declared length within the figure charging nothing before bytes arrive, then each chunk charged as it arrives; a chunk that would pass the total refused and not kept, and read once the earlier body is released, declared and undeclared; a chunk that crosses the bound and the total answered by the bound; the four bodies and the three lines verbatim.
- Migration: a lock move to core 0.4.7 (adapter 0.7.8); bsv-rs stays 0.8.14. The 22 vectors are unchanged.

## 0.4.6 (adapter 0.7.7) - 2026-11-28

- Every verifying door reads at most the new `DEFAULT_PAYMENT_BYTES_LIMIT`, 614,400 bytes (600 KiB) of a payment (the BEEF or transaction as bytes), and refuses a longer one BEFORE it parses or verifies any of it. A Worker's isolate is memory-limited, and a door bounds what it reads. An ordinary payment is about a kilobyte (in 727 real payments the median was 1.2 KB and the largest 434 KB); a host that must read a larger payment names its figure.
- The slice doors (`verify_brc29_payment`, `verify_brc29_payment_verified`, `verify_brc29_payment_structural_only`, `verify_payment_output`, `payment_subject_txid`) compare the slice's length before any reader is built. `verify_brc29_payment_stream` and `verify_brc29_payment_stream_with_memory_limit` count the bytes as they pull them from the source, pull no further once they hold one byte past the figure, and hand no reader and no tap a byte past it; a payment within the figure is read through the streaming reader. `NoHeaderService` is still answered before the bytes are read.
- The refusal is NOT JUDGED: `Unverifiable` with the new `UnverifiableReason::SizeNotJudged { size: Option<u64>, budget: u64 }` (a match on the enum carries a catch-all arm; additive), `size` where the door knows it (a slice) and `None` at a source door; `UnverifiableReason::is_size_decline()` and `PaymentVerdict::is_size_decline()` name it. Its text is one sentence, "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.", or with the size not known "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block." The adapter answers it 413 `ERR_PAYMENT_SIZE`.
- Add `verify_brc29_payment_stream_with_limits`, `verify_brc29_payment_stream_with_memory_limit` with a last `payment_bytes_limit: Option<usize>`, for a host that needs another figure; `None` means `DEFAULT_PAYMENT_BYTES_LIMIT`. No existing signature changes.
- The reference's payment middleware (bsv-blockchain/ts-stack 57c5f13, `packages/middleware/payment-express-middleware`) names a figure for a payment carried in the body, 4 MiB of payment JSON by default (`src/index.ts:368`), refuses a larger part with 413 and the code `ERR_MALFORMED_PAYMENT`, and leaves a header-carried payment's size to the HTTP server. The status here matches the reference's (413). The code differs on purpose: `ERR_PAYMENT_SIZE`, because the payment is not judged, so it is not malformed. The default here is lower than the reference's. The figure is provisional: it is read again at this crate's next bsv-rs pin and raised to the door's natural figure then.
- Migration: a lock move to core 0.4.6 (adapter 0.7.7); bsv-rs stays 0.8.14. A host on the core answers `SizeNotJudged` beside its `MemoryNotJudged` arm, before any catch-all (the README shows it). The 22 vectors are unchanged.

## 0.4.5 (adapter 0.7.6) - 2026-11-28

- Every script the payment door runs is held to a per-stack memory budget: `verify_brc29_payment`, `verify_brc29_payment_verified` and `verify_brc29_payment_stream` set bsv-rs's `AsyncStreamVerifier::set_memory_limit` to the new `DEFAULT_STACK_MEMORY_LIMIT`, 1,000,000 bytes. bsv-rs advisory GHSA-7vx5-cf5p-5c48 asks a host for a budget at or below a sixteenth of its memory ceiling (8,000,000 bytes for a 128 MB isolate), because the interpreter's heaviest step works in a multiple of the budget; a Worker holds the request and its own state beside the verifier, so the door names a figure well under that ceiling, and an ordinary payment's scripts hold well under a kilobyte of stack. `verify_brc29_payment_structural_only` runs no script and is unchanged.
- A script this host declines memory for under the budget is NOT JUDGED: the budget is this host's memory bound, not a rule of the chain, and the answer is no verdict on the payment. It is `Unverifiable` with the new `UnverifiableReason::MemoryNotJudged { offset, txid, input, resource, budget, attempted }` (the enum is `#[non_exhaustive]`, so the variant is additive): the unproven transaction whose script was running, the payment itself or one of its ancestors (bsv-rs runs the scripts of a transaction only when it carries no merkle path of its own), and its input, from the payer's own bytes; the resource (`Stack`, `AltStack`, `ElementSize`); the budget in force at the door. Add `UnverifiableReason::is_memory_decline` and `PaymentVerdict::is_memory_decline`. The reason's text is one sentence, "Not judged: this host declined memory for the script of input {input} of transaction {txid}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is {budget} bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins." (with the input not known, "for a script of transaction {txid}"): the two ways out, the free one first. It is a refusal, never served and never server-side. The reference verifier runs under no such ceiling and names no budget here. A decline under the work limit, and a script that judges false, stay `SpendRefused`.
- Add `verify_brc29_payment_stream_with_memory_limit`, `verify_brc29_payment_stream` with a last `memory_limit: Option<usize>`, for a host that needs another figure: `Some(n)` is `n` bytes per stack; `None` means `DEFAULT_STACK_MEMORY_LIMIT`, never bsv-rs's 32,000,000. No existing signature changes.
- The SDK floor moves from `bsv-rs = "0.8.12"` to `bsv-rs = "0.8.14"` (caret), feature lists and Rust 1.88 unchanged. For this door 0.8.14 closes GHSA-7vx5-cf5p-5c48 (with the budget above) and GHSA-56fp-4337-6vfh; see the adapter's changelog for the release's other advisories and the tests.
- Migration: a lock move to core 0.4.5 (adapter 0.7.6) and bsv-rs 0.8.14. No call shape moves; the 22 vectors are unchanged.

## 0.4.4 (adapter 0.7.5) - 2026-11-17

- The SDK floor moves from `bsv-rs = "0.8.11"` to `bsv-rs = "0.8.12"` (caret, so a later 0.8 patch resolves), feature lists and Rust 1.88 unchanged. The floor closes GHSA-33fm-jcm5-4m3m (0.8.12): bsv-rs's BEEF linking (`Transaction::from_beef`, `find_atomic_transaction`) gains a heap bound beside its wire bound (`BeefLinkLimits::max_link_heap_bytes`, default 56 MiB). No paid path of this crate links a BEEF: the output check and the subject's txid read the subject alone (`Transaction::from_beef_subject`), and `verify_brc29_payment*` reads through bsv-rs's streaming reader; 0.8.12 changes neither, so no verdict moves. The 22 vectors are unchanged.
- Add `store::conformance` (feature `conformance`): the kit a host's tests run against its own `PaymentPrefixStore`, `ClaimStore` or `PaymentNonceStore`. N claims started together at every N from 2 to 33 (one winner), each N driven under every schedule of `conformance::schedules`: reversed, lockstep, each claim held ahead in turn, and seeded random orders (a violation names its schedule and seed); the sequential laws, a legacy record, a fault that is `Err`. The kit can show that a store races; it cannot show that a store never does. No runtime of its own; stores that are not `Send` are accepted. See the adapter's changelog for the proof runs (memory, SQLite, workerd's D1).
- The kit's re-take law: for each trait, N re-takes of a released key started together, one winner (`prefix_retake`, `claim_retake`, `nonce_retake`). Its bounds are named (N from 2 to 33, a hold of 64 passes, eight random orders by default) and raised by `.sizes(..)`, `.random(..)` and `.held_passes(..)` (and `drive_held`); a raised bound can also fail a store that never lets two claims win but answers `Err` after waiting, since an `Err` under contention is a violation.
- The kit's release laws: for each trait, a release started together with N claims of its key (at most one winner, the record left held if one won and free if none did; `prefix_release_race`, `claim_release_race`, `nonce_release_race`), and N releases started together, then N claims (one winner; `prefix_releases`, `claim_releases`, `nonce_releases`).
- The kit's stated coverage: its docs list, for each trait, every pair of its operations and the law that starts that pair together, or why it has none.
- The store traits' docs say what a backend must offer: a compare-and-set, an upsert under a unique key read back in the same transaction, or a single-threaded actor. No call shape moves.

## 0.4.0 (adapter 0.7.0) - 2026-10-19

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

## 0.3.2 (adapter 0.6.2) - 2026-10-13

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

## 0.3.1 - 2026-10-12

- Move refund hash and varint primitives and the BRC-104 varint writer onto public bsv-rs 0.5.0 APIs, preserving captured byte goldens and public compatibility exports. No hand-rolled base58 exists here.
- Track the nine deferred header merkle_root sites for the slot after bsv-rs 0.6.0 publishes in [issue #8](https://github.com/Calhooon/bsv-middleware-cloudflare/issues/8).
- Add deny.toml with RustSec, license and source policies, plus cargo-deny and secrets scan CI jobs.

## 0.3.0 - 2026-10-12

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


## 0.2.2 - 2026-10-12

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

## 0.2.1 - 2026-10-10

bsv-rs 0.4.1 is the floor. A raw transaction with no input is invalid bytes to the streaming reader (bsv-stack-lean
#58, #59; the rule is the node's, cited by bsv-rs): `verify_stream`, `verify_stream_structure` and
`verify_stream_async` answer `Invalid { offset, kind: NoInputs, reason: NoInputs }` at the transaction's leading
byte, with or without a BUMP index, and `BeefDecoder` refuses the element when its last byte is read. Through
`verify_brc29_payment` and the named opt-out the word is `Unverifiable { reason: InvalidBeef { offset, kind:
"NoInputs", .. } }`, where 0.2.0 on bsv-rs 0.4.0 answered `NoProof { txid }` from the tap's own rule (the reader
read the bytes as valid with no root). That rule stays, beneath the reader's, as defense in depth: the tap's
`unanchored` field, named so in its doc. No behavior change for a host: the refusal class is unchanged (the payer's,
`is_server_side()` false), and nothing is asked of the header service. The same change as bsv-middleware-rs 0.4.1.
The 22 conformance vectors pass unchanged.

### Changed

- `Cargo.toml`: `bsv-rs = "0.4.1"`. A fresh resolve takes the newest 0.4.x (0.4.3 at this date, which also refuses a
  transaction with an input and no output, `NoOutputs`: the same class, `InvalidBeef`).
- `UnverifiableReason::NoProof`'s doc and `Display`: no BUMP, or an ancestry that reaches no proof; a transaction with
  no input is the reader's `InvalidBeef` with the kind `NoInputs`, refused before this word.

### Tests

- `what_the_reader_says_of_a_no_input_unproven_transaction` asserts `Invalid { offset: 7, kind: NoInputs, reason:
  NoInputs }` (the leading byte of the first transaction; red at 0.4.0, the witness of the bump) where it asserted
  `Valid { roots: [] }`; `a_transaction_with_no_input_and_no_proof_anchors_nothing` asserts `InvalidBeef { kind:
  "NoInputs" }` at offset 7, the offset in the words, alone and under a subject, through the full check and the named
  opt-out, where it asserted `NoProof`.
- `witness_no_input_parent_beside_a_proven_stranger_is_refused` (bsv-stack-lean #58): a parent with no input beside a
  proven stranger whose BUMP is the only proof in the BEEF, the subject paying out of that parent, the stranger's root
  the header's. Refused, never `Verified`, the payer's side, the stranger's root never asked. On 0.4.0 the tap
  refused it as `NoProof`; on 0.4.1 the reader refuses it as `NoInputs`.
- `the_doors_no_proof_stands_beneath_the_reader`: the tap's own rule, the reader's word supplied (`Valid`, no root):
  a parent with no input, the elements built by hand, is `NoProof` naming the parent; a BEEF with no BUMP fed through
  the tee is `NoProof` naming the subject. Both shapes are the reader's refusals at 0.4.1 (`NoInputs`,
  `InputNamesNoElement`), so the word is unreachable through it: kept as defense in depth.

## 0.2.0 - 2026-10-09

The payment door reads a BEEF of any size, and the scripts run. The posture, as a rule (the owner's ruling of
2026-10-09; the stack review repository's charter "a BEEF of any size"): a valid BEEF is never refused for its size
or its counts; a refusal is for invalid bytes only, and names them. This crate carries no bound and exports none.
Breaking: the verdict's shape and the SDK major.

### Changed (breaking)

- `verify_brc29_payment` reads the payment ONCE through the streaming reader of bsv-rs 0.4.0
  (`transaction::verify_stream`; every root is granted to a `Headers` that accepts them, so the roots can be asked of
  the async `HeaderService` afterwards): the frame, every BUMP's own root, every unproven transaction's inputs naming
  earlier transactions and SPENDING them (the interpreter executes each unlocking script against the parent output
  the BEEF carries; no transaction creates value), an Atomic subject the tip of its ancestry. 0.1.0 checked the
  structure alone (`Beef::verify_valid`) and answered `Verified` for an unsigned spend beside a proven stranger and
  for an ancestry with no input. Order of checks: no header service (before the bytes are read); the server's key
  derives (else `Err`); the sender's derives (else `Unverifiable`); the reader, at the soonest fault in stream order;
  the subject's output (`WrongScript`, then `Underpaid`); a proof exists; each distinct root, lowest height first;
  `Verified`. The output is judged before any header is asked, as before; the bytes are judged before the output
  (0.1.0 judged the output first: a payment with both a wrong output and an invalid BEEF was `WrongScript` or
  `Underpaid`, and is `Unverifiable` now).
- `PaymentVerdict::Unverifiable { reason: UnverifiableReason }` (was `{ satoshis: u64, reason: String }`). The
  reason splits the class (the no-root ruling of 2026-10-09): `is_server_side()` is true for
  `HeaderLookupFailed { height, reason }` alone (the lowest height the service could not answer for; the host's 5xx
  with the quote kept, the same payment retried); every other reason is the payer's (the host's 4xx, no fields, send
  another payment): `InvalidBeef { offset, kind, reason }` (the reader's refusal: the offset of the byte and one of
  its eighteen kinds, none a size or a count; txids in display hex), `SpendRefused { offset, txid, input, why }`,
  `MalformedTransaction`, `NoTransaction`, `OutputMissing { output_index, output_count }`, `KeyDerivation` (the
  SENDER's key), `NoProof { txid }` (the transaction whose proof is absent; the server never fetches a missing proof),
  and `RootsUnchecked { satoshis, roots }` (the named opt-out's own word, carrying the amount). `#[non_exhaustive]`:
  match it with a catch-all arm. `PaymentVerdict::is_server_side_unverifiable()` is the predicate on the verdict.
- `PaymentFault` is the host's own fault alone: `KeyDerivation` (the SERVER's key) and `Source` (a byte source that
  failed; never for a slice in hand). `BadTransaction`, `MissingOutput` and `BadBeef` are gone: a payer's bytes never
  produce an `Err`; they are an `UnverifiableReason`. `#[non_exhaustive]`.
- `verify_payment_output` (the offline output check): unreadable bytes, a missing output and a sender key that does
  not derive are `Ok(Unverifiable { .. })` now, never `Err`; the server's key alone is the `Err`.
- `verify_brc29_payment_structural_only`: the reader's structure (`verify_stream_structure`, no script run), the
  output, the proof's presence; a payment that passes is `Unverifiable { reason: RootsUnchecked { satoshis, roots } }`
  so the skip stays visible in the word. A BEEF with no root is `NoProof` here too (0.1.0 answered `Verified` for a
  proof with no root to check).
- `spv::beef_roots` is removed (the reader replaces it; nothing in the core parses a BEEF whole). `spv::check_roots`
  takes `&[(u32, String)]` (each distinct root once, lowest height first: two BUMPs at one height with two roots are
  two questions, and one is a mismatch) and answers `RootsOutcome::Unanswered { height, reason }` (the lowest
  unanswered height and the service's words; was `{ reasons: Vec<String> }`); `decide_root`'s `Unanswered` carries the
  service's words alone, the height beside it.
- `expected_locking_script` is unchanged in shape; either key's failure is still its `KeyDerivation` fault (a bare
  helper with no verdict to answer in); the verifiers split the sides.

### Added

- `verify_brc29_payment_verified(..) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault>`: the same
  check, with the subject's txid as the reader hashed it (`VerifiedPayment { satoshis, txid }`), so a host records and
  internalizes without parsing the BEEF a second time. `Ok(Ok(..))` serves; `Ok(Err(word))` is a refusal, never
  `Verified`; `Err` is the host's own fault.
- `UnverifiableReason` (above), with `is_server_side()` and a `Display` that names the fact (offset, txid, height);
  `VerifiedPayment`; `spv::{check_roots, RootsOutcome}` re-exported at the root.

### Tests

- The witnesses, one fact each: an unsigned spend of a proven parent is `SpendRefused` naming the subject and its
  input, and no header is asked (the stack review repository's question of 2026-10-09, answered yes: the scripts
  run); the same chain spendable is `Verified`; a transaction that creates value is `SpendRefused`; what bsv-rs
  0.4.0's reader says of an unproven transaction with no input (`Valid`, no root) and the core's `NoProof` over it,
  alone, under a subject, or beside a proven stranger whose root is the header's; the owned no-root shapes
  (`spv-no-root`, `spv-incomplete-beef`) refused by the reader as `InputNamesNoElement` naming the absent
  transaction; the lookup error at the lowest height, the server's side; `None` service before the bytes are read;
  an honest proven payment; a BUMP at a height above `u32::MAX` (`RootNotCarried`, never asked at the low bits);
  two roots at one height; a deep honest chain of 3,000 links `Verified` whole, the scripts run at every link.
- `tests/conformance_brc29.rs`: the owner's 22 cases, 22 exact; `Unverifiable` emits `fields.height` on the
  server's side and no fields on the payer's; the two no-root cases held to the payer's side, to a refusal that names
  a transaction of the case, and to a service never asked.

### Dependencies

- `bsv-rs` 0.4 (was 0.3): the streaming BEEF reader (`transaction::beef_stream`). No `BeefLimits`, no size bound.
  (`{:?}` of a linked `Transaction` prints a source as its txid in 0.4.0; no log line or test of this crate prints
  one.)

### Upgrade

- A match on `PaymentVerdict::Unverifiable { satoshis, reason }` becomes `Unverifiable { reason }`; render it by
  `reason.is_server_side()`: true is the server's 5xx with the quote kept (retry the same payment), false the payer's
  4xx (send another payment). The amount is on `Verified` alone (or on `VerifiedPayment`).
- A match on `PaymentFault::{BadTransaction, MissingOutput, BadBeef}` has nothing left to match: those are
  `Unverifiable` reasons now. An `Err` is the host's own fault: render it 500.
- Nothing to delete for limits: this crate never had one.
- Next: 0.3.0 reads the payment from a byte source (`verify_stream_async` over an `AsyncByteSource`), so a host
  streams a request body through the same checks without holding it whole.

## 0.1.0 - 2026-10-08

The first release: the runtime-free rules extracted from `bsv-middleware-cloudflare` 0.3.8, which becomes a
Workers adapter over this crate in its 0.4.0.

### The six words

- `PaymentVerdict`: `Verified { satoshis }`, `Underpaid { paid, required }`, `WrongScript { expected, actual }`,
  `NoHeaderService`, `RootMismatch { height, root }`, `Unverifiable { satoshis, reason }`. One enum, no booleans.
  Only `Verified` serves (`is_verified`); every other word `is_refused`. `Unverifiable` (a root the service could
  not answer, or the named structural-only opt-out) is a refusal: the core never serves on it and a host fails closed
  on it, by the rule adopted on 2026-10-08 (a 5xx of the server's own, the quote kept). The structural-only opt-out
  is the one place a host may serve with roots unchecked, and only because its caller named it.
- `PaymentFault`: `BadTransaction`, `MissingOutput`, `KeyDerivation`, `BadBeef`. The input could not be judged.

### The seams

- `HeaderService`: `fn merkle_root(&self, height) -> impl Future<Output = Result<Option<MerkleRoot>, ServiceError>>`.
  No URL type in the core; `verify_brc29_payment(.., service: Option<&H>)` answers `NoHeaderService` for `None`
  before any other check. `LookupFn` wraps a closure; `NoService` is the type to name for `None`.
- `PaymentNonceStore` (scoped single-use values, `PAYMENT_NONCE_SCOPE`) and `ClaimStore` (an atomic claim by key),
  both fail-closed by contract (`StoreError`, never `Ok(true)`); `MemoryStore` implements both.

### The rules

- `brc29`: `expected_locking_script`, `sender_locking_script`, `verify_payment_output`, `create_derivation_prefix`,
  `verify_derivation_prefix`, `BRC29_PROTOCOL_ID`.
- `spv`: `decide_root` / `RootDecision`, `beef_roots`, `check_roots` / `RootsOutcome`.
- `payment_verify`: `verify_brc29_payment` (the full check through a service) and
  `verify_brc29_payment_structural_only` (the named opt-out; a proof with roots is `Unverifiable`, by name).
- `brc104`: `auth_headers`, `HttpRequestData`, `HttpResponseData`, `build_request_payload`, `write_varint`,
  `signable_request_headers`, `signable_response_headers`, `message_to_headers`.
- `auth`: `SessionBinding`, `AuthError`, `sign_message`, `verify_message_signature` (the counterparty is the
  session's identity, never the header's), `message_identity_is_sessions`, `generate_random_nonce`,
  `server_identity_key`, `create_session_nonce`, `build_initial_response`, `sign_general_message`,
  `sign_http_response`, `build_certificate_response`.
- `session_lane`: the MAC'd lane, moved whole from the adapter (0.3.4 / 0.3.5), with its vectors.
- `refund` (feature `refund`): `refund_locking_script`, `signer` (moved whole from the adapter).
- `types`: `AuthContext`, `PaymentContext`, `BsvPayment`.

### Conformance

- `tests/conformance_brc29.rs` runs `conformance/brc29-payment-vectors.json` (20 cases) through
  `verify_brc29_payment` with a stub service, and checks the outcome as well as the word (only `Verified` serves).
  `spv-lookup-error` expects `Unverifiable`, refused, as the file's `rulings` list records (2026-10-08). The file
  ships inside this package (a copy of the repository root's canonical file, which the Workers adapter produces and
  pins byte-identical to this one), so the published crate runs the vectors on its own.
- 89 unit tests with `refund` (82 without) + 3 conformance tests; the packaged crate runs all of them on its own.

### Known

- `HeaderService::merkle_root`, `PaymentNonceStore` and `ClaimStore` return `impl Future` without a `Send` bound,
  by design for wasm32. A host on a multi-threaded runtime must make its own implementations' futures `Send`; the
  verifier is generic over the service, so that works.
