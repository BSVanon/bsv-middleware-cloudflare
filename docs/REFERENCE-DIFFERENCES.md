# Where the payment door answers otherwise than the reference

The reference is bsv-blockchain/ts-stack at commit `57c5f130`, its payment middleware
`packages/middleware/payment-express-middleware/src/index.ts` (cited below as `index.ts:line`) and
its `multipartPayment.ts`. "This door" is the stock payment door of `bsv-middleware-cloudflare`
(`process_payment_with_storage` and its twins: `_signed`, `_and_body`, `_signed_and_body`), unless a
row names the verifying doors (`verify_brc29_payment*`). Each row is a place where this door
knowingly answers a situation with another status or code than the reference, or does another thing
with the payment. A row states what each side does; it does not rank them.

Every other answer of the stock door has the reference's status and code: auth that did not run (500
`ERR_SERVER_MISCONFIGURED`), no payment (402 `ERR_PAYMENT_REQUIRED` with the four
`x-bsv-payment-*` headers; the door's only 402), a challenge that cannot be made (503 `ERR_PAYMENT_UNAVAILABLE`), a
payment that is not a JSON object of three members in canonical base64 (400 `ERR_MALFORMED_PAYMENT`), a
derivation prefix this server did not issue (400 `ERR_INVALID_DERIVATION_PREFIX`), a payment that is not an Atomic BEEF
(400 `ERR_INVALID_PAYMENT`, before the prefix is claimed or the wallet called), output 0 below
the price (400 `ERR_INVALID_PAYMENT`), the same payment presented again (409 `ERR_PAYMENT_REPLAYED`, before the
wallet), a wallet result that is not newly accepted (`accepted` not `true`, or `isMerge` present and not `false`: 409
`ERR_PAYMENT_REPLAYED`, never a new challenge; one case is served, a row below), a fault of the store that records
payments (503 `ERR_PAYMENT_UNAVAILABLE`), a wallet that throws (400 `ERR_PAYMENT_FAILED`, its description the door's
own sentence; the wallet's text is logged alone, as the reference logs its error and answers its own sentence,
`index.ts:143-149`, `:348-350`), a fault of the server's own (500 `ERR_PAYMENT_INTERNAL`), and the paid header
`x-bsv-payment-satoshis-paid`. As the reference's door does, this door hands the wallet the transaction an Atomic BEEF
declares and its own dependency closure alone (`toBinaryAtomic`, `index.ts:114-118`; here bsv-rs's
`Beef::to_binary_atomic`).

Beside the reference's members, some bodies carry the door's own: the 409 of a wallet result that is not newly accepted
names the payment's `txid`, `derivationPrefix` and `derivationSuffix` and the payer's `senderIdentityKey`, what a payer
or a host needs to settle that payment by hand, and the door logs one line with the same four. Every
503 this door gives is meant to be retried and carries `retryable: true` and `Retry-After: 5` (the reference's 503 body
carries neither), signed where the door signs its answers: a fault of the store that records payments (retry the same
payment), a challenge that cannot be made (send the request again). The 503 of a root the header service could not check
and the 500 of a missing header service are the verifying doors' answers (below): the stock door's output check asks no
header service and runs no script, so a payer never meets them there.

The door and the verifier are two things. The door answers HTTP and takes a payment only as Atomic BEEF. The verifier
a host may call itself (`verify_brc29_payment` and its stream and source forms, `verify_brc29_payment_output`, the core's
`verify_payment_output` and `payment_subject_txid`: the functions the 22 conformance vectors run) also reads a BEEF with
no Atomic prefix, by bsv-rs's rule for the transaction written last, and answers it with its own classes.

## The stock door

| situation | the reference | this door | why this door answers so |
|---|---|---|---|
| A derivation prefix presented with another transaction than the one it first carried | No record per prefix: the new transaction goes to the wallet and, newly accepted, is served (`index.ts:458-494`) | 400 `ERR_INVALID_DERIVATION_PREFIX` before the wallet is called; a prefix binds the first transaction that claims it and pays once | This door records each prefix with its first transaction before it calls the wallet. |
| The same payment presented again | 409 `ERR_PAYMENT_REPLAYED` from the wallet's answer or the replay store, after the wallet is called (`index.ts:306-308`, `:333-335`) | 409 `ERR_PAYMENT_REPLAYED` before the wallet is called | The same status and code; this door's record of the prefix answers it first. |
| A payment longer than the door reads | Header: no limit of the middleware's own (`index.ts:78-79`). Multipart part: 413 `ERR_MALFORMED_PAYMENT` past `maxPaymentBytes`, 4 MiB by default (`index.ts:265-274`, `:368`) | 413 `ERR_PAYMENT_SIZE`, "not judged", past `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400 bytes) of decoded transaction, header or part alike (measured on the bytes the payment's `transaction` member decodes to, not on the header's value or the part as presented); nothing claimed, the quote kept | This door reads at most its figure of a payment and says so in its own code. |
| A payment sent in a multipart body to a door built for it | Read only when the middleware is built with `enableMultipart` (default `false`, `index.ts:366`) and auth reports that the client supports multipart (`index.ts:408`); the 402 names `header,multipart` only then (`index.ts:202`) | The `_and_body` entry points always read it and always name `header,multipart`; the entry points given the request alone never read it and name `header` | This door names exactly the transports the entry point a host calls reads. |
| A payment in the `x-bsv-payment` header on a request whose own body is multipart | 400 `ERR_MALFORMED_PAYMENT` at a door that reads multipart ("exactly one payment source", `index.ts:245-253`) | The header's payment is read, the request's multipart handed to the host as it came; a payment both in the header and in a multipart part is 400 `ERR_MALFORMED_PAYMENT` | A client that sends every payment in the header pays a multipart request this way. |
| A multipart payment part with no `Content-Type`, or with another than `application/json` | 400 `ERR_MALFORMED_PAYMENT` (`multipartPayment.ts:96-101`) | Read as the payment JSON | The part's bytes are the payment; its JSON is read and judged as the header's is. |
| Output 0 not locked to this server's BRC-29 derived key | Not judged by the middleware: the wallet judges it at `internalizeAction` | 400 `ERR_INVALID_PAYMENT` before the wallet, the quote kept | The storage server this door calls checks neither the amount nor the script. |
| A payment presented again after an attempt with it ended in a wallet error at a door of the same claim store, the wallet answering `accepted: true, isMerge: true` | 409 `ERR_PAYMENT_REPLAYED`: not newly accepted (`index.ts:166-175`, `:306-308`) | Served, once across every door of that store, where the claim store answers `PrefixClaim::Retaken` (the claim re-taken from an attempt released in that store, by whichever door of the store released it: the claim does not read the door). Two conditions make it so: the claim store is exact (one re-take alone wins; `D1PrefixStore` answers `Retaken`, `KvPrefixStore` cannot and answers `Won`), and every door that shares a wallet identity uses one claim store. On any other claim a merge is the reference's 409 | The released attempt served nothing, and the exact re-take is the store's one attempt with the payment; the reference keeps no record per prefix and cannot tell this case from a payment served before. |
| The 402's description at a door that also reads a multipart payment (the `_and_body` entry points) | "A BSV payment is required. Provide the X-BSV-Payment header." whatever the 402 names in `x-bsv-payment-transports` (`index.ts:202`, `:208`) | The reference's sentence at a door that reads the header alone; at a door that also reads multipart, that sentence and the multipart form: a `multipart/form-data` body with the payment as its part `x-bsv-payment` and the request's body as its part `body` | The description tells the payer each form the answer offers. |
| The `body` part of a multipart payment with no `Content-Type` | 400 `ERR_MALFORMED_PAYMENT` (`multipartPayment.ts:109`, `:146`) | Read: the part's bytes handed on with no content type | The part's bytes are the request's payload; its content type is handed on as it came. |
| A multipart part header other than `Content-Disposition` and `Content-Type`, a part header written twice, a part-header block over 2,048 bytes or outside printable ASCII, a disposition other than `form-data; name="..."` with at most a `filename` after it, or a boundary outside 1 to 70 characters of the MIME token set | 400 `ERR_MALFORMED_PAYMENT` (`multipartPayment.ts:34-45`, `:67-71`; `receiverPaymentPayload.ts:64-73`) | Read: a part's name is the `name` parameter of its first disposition, its content type its first `Content-Type`, other part headers are not read; the boundary is the `boundary` parameter's value | This door reads the two parts it needs by name and content type. |

## The verifying doors (`verify_brc29_payment*`)

The reference's payment middleware runs no script and checks no proof; it hands the payment to its
wallet. These rows are answers of this crate's verifying doors that the reference's middleware has
no counterpart for, with the 500 `ERR_SERVER_MISCONFIGURED` of a verifying door built with no header service. None
of them is reached at the stock door, whose output check asks no header service and runs no script.

| situation | the reference | this door | why this door answers so |
|---|---|---|---|
| A script the verifier declines memory for under the host's memory bound | None | 422 `ERR_PAYMENT_MEMORY`, "not judged" | The memory bound is this host's, not a rule of the chain. |
| A script the verifier declines work for under the host's work bound (when the host names one) | None | 422 `ERR_PAYMENT_WORK`, "not judged" | The work bound is this host's, not a rule of the chain. |
| A proof whose root the header service could not check | None (no proof is checked) | 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept | Nothing is served on an unchecked root. |

## The auth door (`process_auth` and its twins)

Cited against the reference's `packages/middleware/auth-express-middleware/src/index.ts`.

| situation | the reference | this door | why this door answers so |
|---|---|---|---|
| A general request whose `x-bsv-auth-identity-key` header is not a compressed public key | 400 `ERR_AUTH_MALFORMED`, "The authentication request is malformed." (`index.ts:370-371`, `:928-937`) | 401 `ERR_INVALID_AUTH`, before any session is asked | This door answers every malformed auth message with its one auth refusal class. |
| A general request whose signature is missing or does not verify over a live session of the identity it names | 401 `ERR_AUTH_FAILED`, "Authentication failed.", unsigned (`index.ts:447-455`, `:1437-1448`) | 401 `ERR_INVALID_AUTH`, unsigned, its description "Invalid message signature" ("Message not signed" when the message carries no signature) | Kept from the 0.7 line; a host matches on it. |
| A request header whose name begins `content-type` beyond the exact name (`Content-Type-Options`, say) | Not signed: the content type is read by its exact name, at the server (`authMiddlewareHelpers.ts:125`) and at the client, which refuses to send any other name that begins with it (`packages/sdk/src/auth/clients/AuthFetch.ts:742-747`) | Signed as its own entry beside the content type, as bsv-rs 0.9.5's `signed_request_headers` lists it; a request whose client did not sign it is 401 `ERR_INVALID_AUTH` (`a_header_whose_name_begins_content_type_is_signed_as_bsv_rs_lists_it`) | This crate follows bsv-rs's list; the row closes when this crate takes the bsv-rs release whose list reads the exact name. |

## Forms this door also reads

Being the reference on the wire means this door reads every form the reference's clients send and answers as the
reference answers. It does not mean refusing a form that clients in use send today: where such a client sends a looser
form than the reference's middleware takes, this door keeps reading it. Each row is withdrawn at a date the host's owner
names. The auth layer's rows are the auth door's (`process_auth` and its twins), cited against the reference's
`packages/middleware/auth-express-middleware/src/index.ts` and `packages/sdk/src/auth/`.

| form | the reference | this door | why this door reads it |
|---|---|---|---|
| A client session nonce (`initialNonce` of the handshake) of 32 bytes | The reference's clients write a 48-byte nonce (`createNonce`; `verifyNonce` takes 48 bytes alone, `packages/sdk/src/auth/utils/verifyNonce.ts:58`), and its middleware takes the canonical 48-byte form | Taken: the handshake reads the client's nonce as it comes, and its answers are signed for it; the 48-byte form is taken as well (`a_32_byte_and_a_48_byte_client_session_nonce_are_both_taken`) | Clients in use send it. |
| A `multipart/form-data` content type signed by its media type alone | Signed whole, boundary and parameters included (`receiverPaymentPayload.ts:38-41`, `authMiddlewareHelpers.ts:125-131`) | Both forms verify: the whole value, then the media type alone. Under the media type alone the signed body must open with the boundary the content type names, exactly: after `--` and the boundary, a line break, or the closing `--` and nothing more but one line break; a request whose body does not is refused as a signature that does not verify, 401 `ERR_INVALID_AUTH` (`a_multipart_request_signed_by_its_media_type_alone_authenticates`, `a_multipart_request_signed_by_its_media_type_alone_is_refused_when_the_body_does_not_open_with_its_boundary`, `under_the_media_type_alone_a_header_boundary_must_be_the_bodys_own_exactly`, `a_multipart_request_signed_whole_by_bsv_rs_auth_fetch_authenticates`) | Clients in use sign the media type alone. Withdrawn when the released clients sign the content type whole. |
| A payment in the `x-bsv-payment` header on a request whose own body is multipart | 400 `ERR_MALFORMED_PAYMENT` (the row of the stock door above) | Read | Clients in use send every payment in the header below their multipart threshold. |
