// The reference's own client against this repository's doors, fully local.
//
// Miniflare runs the door test Worker (door/src/lib.rs) twice: as the door
// (this crate's auth door and stock payment door, 100 satoshis a request)
// and as a stub wallet storage server the door reaches through its outbound
// service. The client is the reference's `AuthFetch` (@bsv/sdk at the
// version of bsv-blockchain/ts-stack 57c5f130), with a wallet that signs as
// a BRC-100 wallet does and holds no coins: its `createAction` writes an
// Atomic BEEF paying what the client asks over a made-up proven parent. No
// part of this needs real coins or a live wallet; nothing leaves this
// process; Miniflare is disposed on every exit path.
//
// Each answer is held to the status and code the reference's own payment
// middleware gives in the same situation
// (packages/middleware/payment-express-middleware/src/index.ts at 57c5f130,
// cited below as index.ts:line), and the wallet's payments are counted: no
// answer to a presented payment makes the client pay a second time.
//
//   (cd door && worker-build --release)   (worker-build 0.8.4; writes door/build/)
//   npm ci && node reference-client.mjs
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import {
  AuthFetch,
  LockingScript,
  MerklePath,
  P2PKH,
  PrivateKey,
  ProtoWallet,
  PublicKey,
  Transaction,
  UnlockingScript,
  Utils,
} from '@bsv/sdk'

const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')

const here = dirname(fileURLToPath(import.meta.url))
const DOOR = 'http://door.test'
const PRICE = 100
const WALLET_ERROR = 'The payment could not be accepted. Nothing was served. Present this same payment again; if it is refused again, ask for a new challenge and pay with a new transaction. The payment already sent is the host\'s to settle or return.'

/** An OP_RETURN output of `n` bytes: room to make a payment large. */
function padding (n) {
  const length = Buffer.alloc(4)
  length.writeUInt32LE(n)
  return LockingScript.fromHex('006a4e' + length.toString('hex') + '00'.repeat(n))
}

/**
 * A BRC-100 wallet that signs (ProtoWallet) and holds no coins: createAction
 * writes the transaction the client asks for over a made-up proven parent,
 * as Atomic BEEF; a sendWith call answers the broadcast as taken. It counts
 * the payments it makes (createAction with outputs) and the broadcasts.
 */
class CoinlessWallet extends ProtoWallet {
  constructor (padBytes = 0) {
    super(PrivateKey.fromRandom())
    this.padBytes = padBytes
    this.payments = 0
    this.broadcasts = 0
    this.made = []
  }

  async createAction (args) {
    if ((args.outputs ?? []).length === 0 && (args.options?.sendWith ?? []).length > 0) {
      this.broadcasts++
      return { sendWithResults: args.options.sendWith.map(txid => ({ txid, status: 'unproven' })) }
    }
    this.payments++
    const parent = new Transaction()
    parent.addOutput({
      lockingScript: new P2PKH().lock(PrivateKey.fromRandom().toAddress()),
      satoshis: 1_000_000
    })
    parent.merklePath = new MerklePath(900_000, [[{ offset: 0, hash: parent.id('hex'), txid: true }]])
    const tx = new Transaction()
    tx.addInput({
      sourceTransaction: parent,
      sourceOutputIndex: 0,
      unlockingScript: UnlockingScript.fromHex('00'),
      sequence: 0xffffffff
    })
    for (const output of args.outputs) {
      tx.addOutput({ lockingScript: LockingScript.fromHex(output.lockingScript), satoshis: output.satoshis })
    }
    if (this.padBytes > 0) tx.addOutput({ lockingScript: padding(this.padBytes), satoshis: 0 })
    const atomic = tx.toAtomicBEEF()
    const instructions = JSON.parse(args.outputs[0].customInstructions ?? '{}')
    this.made.push({ tx, atomic, ...instructions })
    return { txid: tx.id('hex'), tx: atomic }
  }

  async abortAction () {
    return { aborted: true }
  }
}

const mf = new Miniflare({
  workers: ['door', 'storage'].map(role => ({
    name: role,
    modules: true,
    scriptPath: resolve(here, 'door/build/worker/shim.mjs'),
    modulesRules: [
      { type: 'ESModule', include: ['**/*.js', '**/*.mjs'] },
      { type: 'CompiledWasm', include: ['**/*.wasm'] }
    ],
    compatibilityDate: '2024-01-01',
    bindings: { ROLE: role },
    kvNamespaces: role === 'door'
      ? { AUTH_SESSIONS: 'door-sessions', PREFIXES: 'door-prefixes' }
      : { AUTH_SESSIONS: 'storage-sessions' },
    ...(role === 'door' ? { d1Databases: { CLAIMS: 'door-claims' } } : {}),
    ...(role === 'door' ? { outboundService: 'storage' } : {})
  }))
})

/** What the client sent (its content type) and the HTTP answer's headers,
 * request by request: a header outside BRC-104's signed set (Retry-After)
 * is read on the HTTP answer, where an HTTP client reads it. */
const sent = []
const fetchClient = async (url, init = {}) => {
  const headers = new Headers(init.headers ?? {})
  const response = await mf.dispatchFetch(String(url), init)
  sent.push({ url: String(url), contentType: headers.get('content-type'), answer: response.headers })
  return response
}

const client = wallet => new AuthFetch(wallet, undefined, undefined, undefined, {}, fetchClient)
const json = async response => JSON.parse(await response.text())
const lines = []
let failed = 0
const check = (name, fn) =>
  fn().then(
    detail => lines.push(`ok   ${name}${detail ? `: ${detail}` : ''}`),
    error => {
      failed++
      lines.push(`FAIL ${name}: ${String(error.message ?? error).split('\n').slice(0, 3).join(' ')}`)
    }
  )

/** The door's 402 to an unpaid request, read by the client without paying. */
async function challenge (wallet, path = '/paid') {
  const response = await client(wallet).fetch(`${DOOR}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ask: 'a lighthouse' }),
    allowPayments: false
  })
  return response
}

/** A payment JSON for `prefix`, its transaction written by `write(tx)`. */
async function paymentFor (wallet, response, write) {
  const prefix = response.headers.get('x-bsv-payment-derivation-prefix')
  const server = response.headers.get('x-bsv-auth-identity-key')
  const suffix = Utils.toBase64(Array.from(randomBytes(32)))
  const { publicKey } = await wallet.getPublicKey({
    protocolID: [2, '3241645161d8'],
    keyID: `${prefix} ${suffix}`,
    counterparty: server
  })
  const made = await wallet.createAction({
    description: 'a hand-made payment',
    outputs: [{
      satoshis: PRICE,
      lockingScript: new P2PKH().lock(PublicKey.fromString(publicKey).toAddress()).toHex(),
      outputDescription: 'payment'
    }]
  })
  const tx = wallet.made.at(-1).tx
  return JSON.stringify({ derivationPrefix: prefix, derivationSuffix: suffix, transaction: Utils.toBase64(write(tx, made)) })
}

/** The wallet's first payment again, by header, at `path`. */
async function presentAgain (wallet, path) {
  const made = wallet.made[0]
  const payment = JSON.stringify({
    derivationPrefix: made.derivationPrefix,
    derivationSuffix: made.derivationSuffix,
    transaction: Utils.toBase64(made.atomic)
  })
  return await client(wallet).fetch(`${DOOR}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-bsv-payment': payment },
    body: JSON.stringify({ ask: 'a lighthouse' })
  })
}

/** The 409 of a payment the wallet did not take as new names it whole. */
function assertNamedWhole (body, wallet) {
  const made = wallet.made[0]
  assert.equal(body.code, 'ERR_PAYMENT_REPLAYED')
  assert.equal(body.txid, made.tx.id('hex'))
  assert.equal(body.derivationPrefix, made.derivationPrefix)
  assert.equal(body.derivationSuffix, made.derivationSuffix)
  assert.match(body.senderIdentityKey, /^0[23][0-9a-f]{64}$/)
}

async function paidRequest (wallet, path, body = { ask: 'a lighthouse' }) {
  return await client(wallet).fetch(`${DOOR}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  })
}

try {
  // The handshake and the 402 with its four headers (index.ts:196-209).
  await check('handshake and 402: ERR_PAYMENT_REQUIRED, the four headers, signed', async () => {
    const wallet = new CoinlessWallet()
    const response = await challenge(wallet)
    assert.equal(response.status, 402)
    assert.equal((await json(response)).code, 'ERR_PAYMENT_REQUIRED')
    assert.equal(response.headers.get('x-bsv-payment-version'), '1.0')
    assert.equal(response.headers.get('x-bsv-payment-satoshis-required'), String(PRICE))
    assert.match(response.headers.get('x-bsv-payment-derivation-prefix'), /^[A-Za-z0-9+/]{64}$/)
    assert.equal(response.headers.get('x-bsv-payment-transports'), 'header,multipart')
    assert.match(response.headers.get('x-bsv-auth-identity-key'), /^0[23][0-9a-f]{64}$/)
    assert.equal(wallet.payments, 0)
    return 'transports header,multipart'
  })

  // A paid request by header (index.ts:344-347).
  await check('paid by header: 200, x-bsv-payment-satoshis-paid, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid')
    assert.equal(response.status, 200, await response.clone().text())
    assert.equal(response.headers.get('x-bsv-payment-satoshis-paid'), String(PRICE))
    const body = await json(response)
    assert.equal(body.paid, PRICE)
    assert.equal(body.body, JSON.stringify({ ask: 'a lighthouse' }))
    assert.equal(sent.at(-1).contentType, 'application/json')
    assert.equal(wallet.payments, 1)
    assert.equal(wallet.broadcasts, 1)
    return `payment of ${wallet.made[0].atomic.length} bytes`
  })

  // A paid request by multipart: a payment over 8,192 bytes of JSON goes as
  // the reference's client writes it, the content type signed whole.
  await check('paid by multipart, a payment over 8,192 bytes: 200, one payment', async () => {
    const wallet = new CoinlessWallet(20_000)
    const response = await paidRequest(wallet, '/paid')
    assert.equal(response.status, 200, await response.clone().text())
    const body = await json(response)
    assert.equal(body.paid, PRICE)
    assert.equal(body.body, JSON.stringify({ ask: 'a lighthouse' }))
    assert.equal(body.contentType, 'application/json')
    assert.match(sent.at(-1).contentType, /^multipart\/form-data; boundary=/)
    assert.ok(wallet.made[0].atomic.length > 8_192)
    assert.equal(wallet.payments, 1)
    return `payment of ${wallet.made[0].atomic.length} bytes`
  })

  // The same payment presented again: the reference's 409 ERR_PAYMENT_REPLAYED
  // (index.ts:333-335), before the wallet.
  await check('a payment presented twice: 409 ERR_PAYMENT_REPLAYED', async () => {
    const wallet = new CoinlessWallet()
    const first = await paidRequest(wallet, '/paid')
    assert.equal(first.status, 200)
    const made = wallet.made[0]
    const payment = JSON.stringify({
      derivationPrefix: made.derivationPrefix,
      derivationSuffix: made.derivationSuffix,
      transaction: Utils.toBase64(made.atomic)
    })
    const again = await client(wallet).fetch(`${DOOR}/paid`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bsv-payment': payment },
      body: JSON.stringify({ ask: 'a lighthouse' })
    })
    assert.equal(again.status, 409)
    assert.equal((await json(again)).code, 'ERR_PAYMENT_REPLAYED')
    assert.equal(wallet.payments, 1)
  })

  // A payment that is not Atomic BEEF: the reference's 400 ERR_INVALID_PAYMENT
  // (index.ts:111-113, :479-487), before the prefix is claimed or the wallet called.
  await check('a payment that is not Atomic BEEF: 400 ERR_INVALID_PAYMENT', async () => {
    const wallet = new CoinlessWallet()
    const quote = await challenge(wallet)
    const payment = await paymentFor(wallet, quote, tx => tx.toBEEF())
    const response = await client(wallet).fetch(`${DOOR}/paid`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bsv-payment': payment },
      body: JSON.stringify({ ask: 'a lighthouse' })
    })
    assert.equal(response.status, 400)
    const body = await json(response)
    assert.equal(body.code, 'ERR_INVALID_PAYMENT')
    assert.match(body.description, /Atomic BEEF/)
    // The same payment as Atomic BEEF is then served under the same prefix.
    const atomic = JSON.stringify({ ...JSON.parse(payment), transaction: Utils.toBase64(wallet.made.at(-1).atomic) })
    const paid = await client(wallet).fetch(`${DOOR}/paid`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bsv-payment': atomic },
      body: JSON.stringify({ ask: 'a lighthouse' })
    })
    assert.equal(paid.status, 200, await paid.clone().text())
  })

  // A multipart request with no payment part is no payment
  // (multipartPayment.ts:117-147, index.ts:266): the 402.
  await check('a multipart request with no payment part: 402', async () => {
    const wallet = new CoinlessWallet()
    for (const body of [
      '--b0undary--\r\n',
      '--b0undary\r\nContent-Disposition: form-data; name="body"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b0undary--\r\n'
    ]) {
      const response = await client(wallet).fetch(`${DOOR}/paid`, {
        method: 'POST',
        headers: { 'content-type': 'multipart/form-data; boundary=b0undary' },
        body,
        allowPayments: false
      })
      assert.equal(response.status, 402)
      assert.equal((await json(response)).code, 'ERR_PAYMENT_REQUIRED')
    }
    assert.equal(wallet.payments, 0)
  })

  // The 402 of a door that reads both forms names both: the reference's
  // sentence (index.ts:208), then the multipart form and its two parts.
  await check('the 402 names the header and the multipart form', async () => {
    const response = await challenge(new CoinlessWallet())
    assert.equal(response.status, 402)
    const { description } = await json(response)
    assert.match(description, /^A BSV payment is required\. Provide the X-BSV-Payment header/)
    for (const named of ['multipart/form-data', 'x-bsv-payment', 'body']) {
      assert.ok(description.includes(named), `${description} names ${named}`)
    }
  })

  // A multipart request whose boundary is changed on the way, after the
  // client signed its content type whole: the door refuses the signature
  // as the reference's server refuses one, 401 and unsigned (the body
  // {"status":"error","code":"ERR_INVALID_AUTH","description":"Invalid message signature"}),
  // and the client meets it as it meets the reference's own unsigned 401.
  await check('a multipart boundary changed after signing: 401 ERR_INVALID_AUTH, unsigned', async () => {
    const wallet = new CoinlessWallet()
    const answers = []
    const changing = async (url, init = {}) => {
      const headers = new Headers(init.headers ?? {})
      const type = headers.get('content-type') ?? ''
      if (type.startsWith('multipart/form-data')) {
        headers.set('content-type', type.replace('boundary=b0undary', 'boundary=Changed'))
        const answer = await mf.dispatchFetch(String(url), { ...init, headers })
        answers.push({
          status: answer.status,
          signature: answer.headers.get('x-bsv-auth-signature'),
          body: await answer.clone().text()
        })
        return answer
      }
      return await mf.dispatchFetch(String(url), init)
    }
    const changed = new AuthFetch(wallet, undefined, undefined, undefined, {}, changing)
    let outcome
    try {
      const response = await changed.fetch(`${DOOR}/paid`, {
        method: 'POST',
        headers: { 'content-type': 'multipart/form-data; boundary=b0undary' },
        body: '--b0undary\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n--b0undary--\r\n',
        allowPayments: false
      })
      outcome = `answered ${response.status}`
    } catch (error) {
      outcome = `threw: ${error.message}`
    }
    console.log(`     the client: ${outcome}; general requests sent: ${answers.length}`)
    for (const answer of answers) {
      assert.equal(answer.status, 401)
      assert.equal(answer.signature, null, 'the refusal is unsigned')
      assert.equal(
        answer.body,
        '{"status":"error","code":"ERR_INVALID_AUTH","description":"Invalid message signature"}'
      )
    }
    // The reference's client reads an unsigned 401 by its status and its
    // missing auth headers alone: it throws, having sent the request once.
    assert.match(outcome, /^threw: Received HTTP 401 Unauthorized from .* without valid BSV authentication/)
    assert.equal(answers.length, 1)
    assert.equal(wallet.payments, 0)
  })

  // The wallet does not take the payment as new: the reference's 409
  // ERR_PAYMENT_REPLAYED (index.ts:306-308), never a fresh 402; the body names
  // the txid and the prefix. One payment.
  await check('a wallet that does not accept: 409, never a fresh 402, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-not-accepted')
    assert.equal(response.status, 409)
    assertNamedWhole(await json(response), wallet)
    assert.equal(response.headers.get('x-bsv-payment-derivation-prefix'), null)
    assert.equal(wallet.payments, 1)
  })

  // The wallet already holds the transaction (accepted, isMerge) on a fresh
  // claim: the reference's 409 (index.ts:166-175, :306-308), the payment named
  // whole. One payment.
  await check('a wallet merge on a fresh claim: 409, the payment named whole, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-merge')
    assert.equal(response.status, 409)
    assertNamedWhole(await json(response), wallet)
    assert.equal(wallet.payments, 1)
  })

  // A payment whose attempt at this door ended in a wallet error, presented
  // again, the wallet answering a merge: served where the claim store re-takes
  // the released attempt exactly (D1), once; a later presentation is 409.
  await check('a retry after a wallet error, D1, the wallet merging: served once, one payment', async () => {
    const wallet = new CoinlessWallet()
    const first = await paidRequest(wallet, '/d1/paid-wallet-error')
    assert.equal(first.status, 400)
    assert.equal((await json(first)).description, WALLET_ERROR)
    const retry = await presentAgain(wallet, '/d1/paid-merge')
    assert.equal(retry.status, 200, await retry.clone().text())
    assert.equal((await json(retry)).paid, PRICE)
    const again = await presentAgain(wallet, '/d1/paid-merge')
    assert.equal(again.status, 409)
    assert.equal((await json(again)).code, 'ERR_PAYMENT_REPLAYED')
    assert.equal(wallet.payments, 1)
  })

  // The same on KV, whose re-take is not exclusive: the reference's 409.
  await check('a retry after a wallet error, KV, the wallet merging: 409, one payment', async () => {
    const wallet = new CoinlessWallet()
    const first = await paidRequest(wallet, '/paid-wallet-error')
    assert.equal(first.status, 400)
    const retry = await presentAgain(wallet, '/paid-merge')
    assert.equal(retry.status, 409)
    assertNamedWhole(await json(retry), wallet)
    assert.equal(wallet.payments, 1)
  })

  // The wallet throws: the reference's 400 ERR_PAYMENT_FAILED (index.ts:348-350).
  await check('a wallet that throws: 400 ERR_PAYMENT_FAILED, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-wallet-error')
    assert.equal(response.status, 400)
    const body = await json(response)
    assert.equal(body.code, 'ERR_PAYMENT_FAILED')
    assert.equal(body.description, WALLET_ERROR)
    assert.ok(!JSON.stringify(body).includes('stub storage'), JSON.stringify(body))
    assert.equal(wallet.payments, 1)
  })

  // The store that records payments is down: the reference's 503
  // ERR_PAYMENT_UNAVAILABLE (index.ts:323-331), with retryable and Retry-After.
  await check('the payment store down: 503 ERR_PAYMENT_UNAVAILABLE, retryable, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-store-down')
    assert.equal(response.status, 503)
    const body = await json(response)
    assert.equal(body.code, 'ERR_PAYMENT_UNAVAILABLE')
    assert.equal(body.retryable, true)
    assert.equal(sent.at(-1).answer.get('retry-after'), '5')
    assert.equal(wallet.payments, 1)
  })

  // A payment past the door's figure, by multipart: 413, the door's own code
  // (ERR_PAYMENT_SIZE; the reference's multipart 413 is ERR_MALFORMED_PAYMENT,
  // index.ts:267-274). The reference's client stops on a 413. One payment.
  await check('a payment past the door\'s figure: 413 ERR_PAYMENT_SIZE, one payment', async () => {
    const wallet = new CoinlessWallet(620_000)
    let refused
    try {
      const response = await paidRequest(wallet, '/paid')
      refused = { status: response.status, code: (await json(response)).code }
    } catch (error) {
      refused = { status: error.httpStatus, code: error.code }
    }
    assert.deepEqual(refused, { status: 413, code: 'ERR_PAYMENT_SIZE' })
    assert.equal(wallet.payments, 1)
  })

  // The handshake takes a 32-byte client session nonce, as clients in use
  // send it, and the canonical 48-byte form.
  await check('handshake with a 32-byte and a 48-byte client nonce', async () => {
    for (const length of [32, 48]) {
      const nonce = Utils.toBase64(Array.from(randomBytes(length)))
      const response = await mf.dispatchFetch(`${DOOR}/.well-known/auth`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          version: '0.1',
          messageType: 'initialRequest',
          identityKey: PrivateKey.fromRandom().toPublicKey().toString(),
          initialNonce: nonce,
          requestedCertificates: { certifiers: [], types: {} }
        })
      })
      assert.equal(response.status, 200, `${length}: ${await response.clone().text()}`)
      assert.equal((await json(response)).yourNonce, nonce)
    }
  })

  console.log(lines.join('\n'))
  console.log(`reference client: ${lines.length - failed} of ${lines.length} checks pass`)
  if (failed > 0) process.exitCode = 1
} catch (error) {
  console.log(lines.join('\n'))
  console.error(error)
  process.exitCode = 1
} finally {
  await mf.dispose()
}
