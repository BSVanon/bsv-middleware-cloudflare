//! A refund that spends the payment it refunds.
//!
//! [`issue_refund_from_payment`] asks the storage server for a refund whose
//! one input is the payment's output, named by its outpoint. The refund pays
//! the client; whatever is left after the refund and the fee returns to the
//! server's wallet as change, which the storage server adds to the template
//! itself. [`largest_full_refund`] is the most such a refund can return for a
//! payment, and [`refund_status`] reads, by `listActions`, what the server
//! lists for the refund.
//!
//! The refund names the payment's own output as an input, an output the
//! server received as a wallet payment. It needs a storage server that lets
//! such an output be named as an input, as the `bsv-wallet-infra-cloudflare`
//! storage server does. The default server (`storage_url: None`) is not
//! established to. A server that refuses it answers the error of its
//! `createAction`, [`PaymentRefundError::Refund`] with
//! [`RefundError::CreateAction`] and the server's words, with nothing signed.

use super::{signer, RefundError, RefundInfo};
use crate::client::WorkerStorageClient;
use bsv_middleware_core::refund::refund_locking_script;
use bsv_sdk::auth::utils::create_nonce;
use bsv_sdk::primitives::{to_base64, PrivateKey};
use bsv_sdk::transaction::{Beef, Transaction};
use bsv_sdk::wallet::ProtoWallet;
use serde_json::{json, Value};

/// The fee rate a refund's template is checked against, in satoshis per 1,000
/// bytes: the fee model of a storage server that builds a transaction at this
/// rate and counts a [`REFUND_UNLOCK_BYTES`] unlock, as the
/// `bsv-wallet-infra-cloudflare` storage server does. The default server
/// (`storage_url: None`) is not established to use this fee model. A server
/// whose fee differs answers [`PaymentRefundError::UnexpectedTemplate`], with
/// nothing signed.
pub const REFUND_FEE_RATE_SATS_PER_KB: u64 = 101;

/// The length counted for each input's unlocking script, in bytes, in the fee
/// model of [`REFUND_FEE_RATE_SATS_PER_KB`].
pub const REFUND_UNLOCK_BYTES: u64 = 106;

/// The length of a P2PKH locking script, in bytes.
const P2PKH_LOCK_BYTES: u64 = 25;

/// A `createAction` options member, sent `true` with a refund from a payment:
/// spend the named inputs only. The template is checked to spend the named
/// output alone; any other template is aborted (`UnexpectedTemplate`).
const NAMED_INPUTS_ONLY: &str = "namedInputsOnly";

/// The fee of a refund that spends one payment output, in satoshis: the size
/// the storage server estimates for one input, the refund's output and one
/// change output, at [`REFUND_FEE_RATE_SATS_PER_KB`], rounded up. 23 at
/// 101 satoshis per 1,000 bytes and a 106-byte unlock: the fee of a storage
/// server that uses that fee model (see [`REFUND_FEE_RATE_SATS_PER_KB`]). A
/// server with another fee answers [`PaymentRefundError::UnexpectedTemplate`],
/// with nothing signed.
pub const fn payment_refund_fee() -> u64 {
    // version, input count, output count, lock time
    let fixed = 4 + 1 + 1 + 4;
    // outpoint, unlock length, unlock, sequence
    let input = 32 + 4 + 1 + REFUND_UNLOCK_BYTES + 4;
    // satoshis, script length, script; the refund and the change
    let outputs = 2 * (8 + 1 + P2PKH_LOCK_BYTES);
    let size = fixed + input + outputs;
    (size * REFUND_FEE_RATE_SATS_PER_KB).div_ceil(1000)
}

/// The largest refund [`issue_refund_from_payment`] issues for a payment of
/// `payment_satoshis`: the payment less [`payment_refund_fee`], or 0 when the
/// payment does not cover the fee.
pub const fn largest_full_refund(payment_satoshis: u64) -> u64 {
    payment_satoshis.saturating_sub(payment_refund_fee())
}

/// The payment output a refund spends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentOutpoint {
    /// The payment's transaction id (64 hex characters).
    pub txid: String,
    /// The index of the payment's output in that transaction.
    pub vout: u32,
}

impl PaymentOutpoint {
    /// The outpoint as `<txid>.<vout>`, the txid in lower case.
    pub fn outpoint(&self) -> String {
        format!("{}.{}", self.txid.to_ascii_lowercase(), self.vout)
    }

    /// The label [`issue_refund_from_payment`] gives the refund's action, and
    /// [`refund_status`] lists by: `refund <txid>.<vout>`.
    pub fn refund_label(&self) -> String {
        format!("refund {}", self.outpoint())
    }
}

/// What the storage server lists for a refund's transaction.
///
/// No answer is final: a later read may answer otherwise. A refund is retried
/// only through [`issue_refund_from_payment`], on the same output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefundStatus {
    /// The server lists the refund as `unproven` (a broadcaster took it) or
    /// `completed` (it is proven).
    Taken,
    /// The server lists the refund as `sending`: no broadcaster has taken it
    /// yet, and the server asks again.
    NotTaken,
    /// The server lists the refund as `failed`. Answered only by a server that
    /// lists failed actions.
    Failed,
    /// The server lists the refund with a status other than these.
    Unknown,
    /// The server lists no action with the refund's txid under its label.
    /// `listActions` may leave out a failed action and an action not yet
    /// processed. This does not mean the refund will not be sent.
    Missing,
}

/// Why [`issue_refund_from_payment`] or [`refund_status`] did not answer.
///
/// Every error after the refund is signed carries its `txid`
/// ([`PaymentRefundError::txid`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum PaymentRefundError {
    /// The payment's txid is not 64 hex characters. No call was made.
    InvalidOutpoint(String),
    /// The refund is zero satoshis. No call was made.
    ZeroAmount,
    /// The refund is more than [`largest_full_refund`] of the payment. No call
    /// was made.
    AboveLargest {
        /// The refund asked, in satoshis.
        asked: u64,
        /// The largest refund for this payment, in satoshis.
        largest: u64,
    },
    /// The storage server refused the payment's output as an input: it is
    /// spent, locked by another action, unknown to the server, or not
    /// spendable. Nothing was signed or sent. The output may be held by an
    /// earlier refund of the same payment: read that refund with
    /// [`refund_status`] before anything else.
    InputUnavailable {
        /// The server's words, for logs only; their form is not stable.
        debug: String,
    },
    /// The server's template is not a refund of the payment alone, paid by
    /// the client (another input, another output, another payer, or other
    /// figures). The action was aborted and nothing was signed or sent.
    UnexpectedTemplate(String),
    /// The refund was signed, but the signed transaction or its AtomicBEEF
    /// did not check. The action was aborted and the transaction was not
    /// handed to the server.
    NotSent {
        /// The signed refund's txid.
        txid: String,
        /// What did not check, for logs only.
        debug: String,
    },
    /// The `processAction` call that hands the signed refund to the server
    /// failed. The server may hold the refund and send it: read it with
    /// [`refund_status`] and this `txid`.
    ProcessAction {
        /// The signed refund's txid.
        txid: String,
        /// The call's error, for logs only.
        debug: String,
    },
    /// The server took the signed refund and answered it `failed`. The
    /// server may still send it later: read it with [`refund_status`] and
    /// this `txid`.
    SendFailed {
        /// The signed refund's txid.
        txid: String,
        /// The server's log, for logs only; its form is not stable.
        debug: String,
    },
    /// The `listActions` call failed, or its answer had no `actions` list.
    ListActions(String),
    /// A step of the refund before signing failed as it does for
    /// [`super::issue_refund`].
    Refund(RefundError),
}

impl PaymentRefundError {
    /// The signed refund's txid, when the error came after signing.
    pub fn txid(&self) -> Option<&str> {
        match self {
            Self::NotSent { txid, .. }
            | Self::ProcessAction { txid, .. }
            | Self::SendFailed { txid, .. } => Some(txid),
            _ => None,
        }
    }
}

impl std::fmt::Display for PaymentRefundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOutpoint(txid) => write!(f, "invalid payment txid: {txid:?}"),
            Self::ZeroAmount => f.write_str("a refund of zero satoshis"),
            Self::AboveLargest { asked, largest } => write!(
                f,
                "refund of {asked} satoshis is above the largest for this payment, {largest}"
            ),
            Self::InputUnavailable { .. } => f.write_str("the payment output is unavailable"),
            Self::UnexpectedTemplate(msg) => write!(f, "unexpected createAction template: {msg}"),
            Self::NotSent { txid, debug } => write!(f, "refund {txid} not sent: {debug}"),
            Self::ProcessAction { txid, debug } => {
                write!(f, "processAction of refund {txid}: {debug}")
            }
            Self::SendFailed { txid, .. } => write!(f, "the server answered refund {txid} failed"),
            Self::ListActions(msg) => write!(f, "listActions: {msg}"),
            Self::Refund(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PaymentRefundError {}

impl From<RefundError> for PaymentRefundError {
    fn from(e: RefundError) -> Self {
        Self::Refund(e)
    }
}

/// Refund `satoshis` to the client from the payment output `payment` of
/// `payment_satoshis`, spending that output and no other.
///
/// The arguments after `payment_satoshis` are [`super::issue_refund`]'s. The
/// refund's transaction has one input, the payment output, signed with the
/// key derived from the derivation data the server returns for it, and pays
/// the client at output 0; when the refund is less than
/// [`largest_full_refund`], the rest returns to the server's wallet as change.
/// The action is labelled [`PaymentOutpoint::refund_label`].
///
/// Before any call: a txid that is not 64 hex characters, a refund of 0, or a
/// refund above [`largest_full_refund`] of `payment_satoshis` is an error.
/// A server that refuses the output answers
/// [`PaymentRefundError::InputUnavailable`]. A template with any other input
/// or output, whose input is not `payment_satoshis`, whose input was not paid
/// by `client_identity_key`, or whose fee is not [`payment_refund_fee`], is
/// aborted and answers [`PaymentRefundError::UnexpectedTemplate`].
///
/// The fee is [`payment_refund_fee`], 23 satoshis: the fee model of a storage
/// server that builds at [`REFUND_FEE_RATE_SATS_PER_KB`] and counts a
/// [`REFUND_UNLOCK_BYTES`] unlock, as the `bsv-wallet-infra-cloudflare`
/// storage server does. The default server (`storage_url: None`) is not
/// established to use this fee model. A server whose fee differs answers
/// [`PaymentRefundError::UnexpectedTemplate`], with nothing signed.
///
/// The refund names the payment's own output as an input, an output the
/// server received as a wallet payment. It needs a storage server that lets
/// such an output be named as an input, as the `bsv-wallet-infra-cloudflare`
/// storage server does. The default server (`storage_url: None`) is not
/// established to. A server that refuses it answers the error of its
/// `createAction`, [`PaymentRefundError::Refund`] with
/// [`RefundError::CreateAction`] and the server's words, with nothing signed.
///
/// Once the refund is signed, every error carries its txid
/// ([`PaymentRefundError::txid`]). The AtomicBEEF is built before the refund
/// is handed to the server; when it cannot be, the action is aborted
/// ([`PaymentRefundError::NotSent`]). A failed `processAction` call is
/// [`PaymentRefundError::ProcessAction`], and a `failed` answer for the
/// refund is [`PaymentRefundError::SendFailed`].
///
/// `Ok` means the calls were made and the signed refund was handed to the
/// server. It does not say what became of it: read that with
/// [`refund_status`] and the returned `txid`, and that answer is not final
/// either.
///
/// A refund is retried only through this function, on the same output, never
/// from other coins.
#[allow(clippy::too_many_arguments)]
pub async fn issue_refund_from_payment(
    server_key: &str,
    client_identity_key: &str,
    payment: &PaymentOutpoint,
    payment_satoshis: u64,
    satoshis: u64,
    description: &str,
    originator: &str,
    storage_url: Option<&str>,
) -> Result<RefundInfo, PaymentRefundError> {
    check_request(payment, payment_satoshis, satoshis)?;

    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let wallet = ProtoWallet::new(Some(private_key.clone()));
    let server_identity = wallet.identity_key().to_hex();

    let refund_prefix = create_nonce(&wallet, None, Some(originator))
        .await
        .map_err(|e| RefundError::KeyDerivation(format!("Nonce creation: {}", e)))?;
    let mut suffix_bytes = [0u8; 32];
    getrandom::getrandom(&mut suffix_bytes)
        .map_err(|e| RefundError::KeyDerivation(format!("RNG: {}", e)))?;
    let refund_suffix = to_base64(&suffix_bytes);
    let locking_script =
        refund_locking_script(&wallet, client_identity_key, &refund_prefix, &refund_suffix)
            .map_err(|e| RefundError::KeyDerivation(e.0))?;

    let (client, auth) = connect(private_key, &server_identity, storage_url)
        .await
        .map_err(RefundError::CreateAction)?;
    let mut storage = Remote { client, auth };

    let refund = Refund {
        client_identity_key,
        payment,
        payment_satoshis,
        satoshis,
        locking_script: &locking_script,
    };
    let (txid, beef_bytes) = refund_with(&mut storage, &wallet, &refund, description).await?;
    Ok(RefundInfo {
        transaction: to_base64(&beef_bytes),
        derivation_prefix: refund_prefix,
        derivation_suffix: refund_suffix,
        sender_identity_key: server_identity,
        satoshis,
        txid,
    })
}

/// What the storage server lists for the refund `refund_txid` of `payment`,
/// read from its `listActions` under the refund's label.
///
/// The answer is the [`RefundStatus`] of the action whose txid is
/// `refund_txid`; [`RefundStatus::Missing`] when there is none. No answer is
/// final.
///
/// Each call makes three calls to the storage server (`makeAvailable`,
/// `findOrInsertUser`, `listActions`), and the server reads through the
/// wallet's live actions to answer `listActions`, so a call costs in
/// proportion to the wallet's history. Read it when a refund's state is
/// needed, not on a schedule.
pub async fn refund_status(
    server_key: &str,
    payment: &PaymentOutpoint,
    refund_txid: &str,
    storage_url: Option<&str>,
) -> Result<RefundStatus, PaymentRefundError> {
    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let server_identity = ProtoWallet::new(Some(private_key.clone()))
        .identity_key()
        .to_hex();
    let (mut storage_client, auth_json) = connect(private_key, &server_identity, storage_url)
        .await
        .map_err(PaymentRefundError::ListActions)?;
    let result: Value = storage_client
        .rpc_call("listActions", vec![auth_json, list_actions_args(payment)])
        .await
        .map_err(|e| PaymentRefundError::ListActions(e.to_string()))?;
    status_from_list(&result, refund_txid)
}

/// The figures of one refund from a payment.
struct Refund<'a> {
    client_identity_key: &'a str,
    payment: &'a PaymentOutpoint,
    payment_satoshis: u64,
    satoshis: u64,
    locking_script: &'a str,
}

/// The storage calls a refund from a payment makes, after the session.
trait RefundStorage {
    async fn create_action(&mut self, args: Value) -> Result<Value, String>;
    async fn abort_action(&mut self, reference: &str);
    async fn process_action(&mut self, args: Value) -> Result<Value, String>;
    async fn relinquish_output(&mut self, output: &str);
}

/// The storage server, through a client with a session.
struct Remote {
    client: WorkerStorageClient,
    auth: Value,
}

impl RefundStorage for Remote {
    async fn create_action(&mut self, args: Value) -> Result<Value, String> {
        self.client
            .create_action(self.auth.clone(), args)
            .await
            .map_err(|e| e.to_string())
    }

    /// Best effort: release the inputs of an action that will not be sent.
    async fn abort_action(&mut self, reference: &str) {
        let _ = self
            .client
            .rpc_call::<Value>(
                "abortAction",
                vec![self.auth.clone(), json!({ "reference": reference })],
            )
            .await;
    }

    async fn process_action(&mut self, args: Value) -> Result<Value, String> {
        self.client
            .process_action(self.auth.clone(), args)
            .await
            .map_err(|e| e.to_string())
    }

    /// Best effort, as `issue_refund`: the refund's output is the client's.
    async fn relinquish_output(&mut self, output: &str) {
        let args = json!({ "basket": "default", "output": output });
        let _ = self.client.relinquish_output(self.auth.clone(), args).await;
    }
}

/// The refund's steps from `createAction` on: the signed refund's txid and
/// its AtomicBEEF.
async fn refund_with<S: RefundStorage>(
    storage: &mut S,
    wallet: &ProtoWallet,
    refund: &Refund<'_>,
    description: &str,
) -> Result<(String, Vec<u8>), PaymentRefundError> {
    let payment = refund.payment;
    let args = create_args(refund.locking_script, refund.satoshis, description, payment);
    let template = storage
        .create_action(args)
        .await
        .map_err(|e| classify_create_error(payment, &e))?;
    let reference = template
        .get("reference")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if let Err(msg) = check_template(&template, refund) {
        abort(storage, &reference).await;
        return Err(PaymentRefundError::UnexpectedTemplate(msg));
    }

    let signed_tx = match signer::sign_create_action_template(wallet, &template) {
        Ok(tx) => tx,
        Err(e) => {
            abort(storage, &reference).await;
            return Err(RefundError::Signing(e).into());
        }
    };
    let txid = signer::compute_txid(&signed_tx);

    let beef = check_signed(&signed_tx, refund)
        .and_then(|()| atomic_beef(&template, signed_tx.clone(), &txid).map_err(|e| e.to_string()));
    let beef_bytes = match beef {
        Ok(bytes) => bytes,
        Err(debug) => {
            abort(storage, &reference).await;
            return Err(PaymentRefundError::NotSent { txid, debug });
        }
    };

    let process_args = json!({
        "reference": reference,
        "txid": txid,
        "rawTx": signed_tx,
        "sendWith": [],
        "isNewTx": true, "isNoSend": false,
        "isDelayed": false, "isSendWith": false,
    });
    let answer = match storage.process_action(process_args).await {
        Ok(answer) => answer,
        Err(debug) => return Err(PaymentRefundError::ProcessAction { txid, debug }),
    };
    if let Some(debug) = failed_in_answer(&answer, &txid) {
        return Err(PaymentRefundError::SendFailed { txid, debug });
    }

    storage.relinquish_output(&format!("{}.0", txid)).await;
    Ok((txid, beef_bytes))
}

/// A storage client with a session, and the `auth` member of its calls.
async fn connect(
    private_key: PrivateKey,
    server_identity: &str,
    storage_url: Option<&str>,
) -> Result<(WorkerStorageClient, Value), String> {
    let storage_wallet = ProtoWallet::new(Some(private_key));
    let mut client = match storage_url {
        Some(url) => WorkerStorageClient::new(storage_wallet, url),
        None => WorkerStorageClient::mainnet(storage_wallet),
    };
    client.make_available().await.map_err(|e| e.to_string())?;
    let user = client
        .find_or_insert_user(server_identity)
        .await
        .map_err(|e| e.to_string())?;
    let user_id = user.get("userId").and_then(|v| v.as_i64());
    Ok((
        client,
        json!({ "identityKey": server_identity, "userId": user_id }),
    ))
}

/// Release the inputs of an action that will not be sent, when the server
/// named it.
async fn abort<S: RefundStorage>(storage: &mut S, reference: &str) {
    if !reference.is_empty() {
        storage.abort_action(reference).await;
    }
}

/// The checks made before any call.
fn check_request(
    payment: &PaymentOutpoint,
    payment_satoshis: u64,
    satoshis: u64,
) -> Result<(), PaymentRefundError> {
    if payment.txid.len() != 64 || !payment.txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PaymentRefundError::InvalidOutpoint(payment.txid.clone()));
    }
    if satoshis == 0 {
        return Err(PaymentRefundError::ZeroAmount);
    }
    let largest = largest_full_refund(payment_satoshis);
    if satoshis > largest {
        return Err(PaymentRefundError::AboveLargest {
            asked: satoshis,
            largest,
        });
    }
    Ok(())
}

/// The `createAction` arguments: [`super::issue_refund`]'s, with the payment
/// output as the one input, the refund's label and [`NAMED_INPUTS_ONLY`].
fn create_args(
    locking_script: &str,
    satoshis: u64,
    description: &str,
    payment: &PaymentOutpoint,
) -> Value {
    json!({
        "description": description,
        "version": 1, "lockTime": 0,
        "inputs": [{
            "outpoint": payment.outpoint(),
            "inputDescription": "payment refunded",
        }],
        "labels": [payment.refund_label()],
        "outputs": [{
            "lockingScript": locking_script,
            "satoshis": satoshis,
            "outputDescription": "BRC-29 refund payment",
            "tags": [],
        }],
        "options": {
            "randomizeOutputs": false,
            "returnTXIDOnly": false,
            "knownTxids": [],
            NAMED_INPUTS_ONLY: true,
        },
        "isNewTx": true, "isNoSend": false, "isDelayed": false,
        "isSendWith": false, "isRemixChange": false,
        "isSignAction": false, "includeAllSourceTransactions": true,
    })
}

/// A failed `createAction`: the server's refusal of the named output is
/// [`PaymentRefundError::InputUnavailable`], anything else
/// [`RefundError::CreateAction`].
fn classify_create_error(payment: &PaymentOutpoint, text: &str) -> PaymentRefundError {
    let needle = format!("explicit input {} is unavailable", payment.outpoint());
    if text.to_ascii_lowercase().contains(&needle) {
        PaymentRefundError::InputUnavailable {
            debug: text.to_string(),
        }
    } else {
        PaymentRefundError::Refund(RefundError::CreateAction(text.to_string()))
    }
}

/// The template spends the payment alone, at its satoshis and paid by the
/// client, pays the refund at output 0, has at most one more output, the
/// server's change, and leaves exactly [`payment_refund_fee`] as fee.
fn check_template(template: &Value, refund: &Refund<'_>) -> Result<(), String> {
    let payment = refund.payment;
    let inputs = template
        .get("inputs")
        .and_then(|v| v.as_array())
        .ok_or("no inputs")?;
    if inputs.len() != 1 {
        return Err(format!("{} inputs, not 1", inputs.len()));
    }
    let input = &inputs[0];
    let txid = input.get("sourceTxid").and_then(|v| v.as_str());
    let vout = input.get("sourceVout").and_then(|v| v.as_u64());
    if !txid.is_some_and(|t| t.eq_ignore_ascii_case(&payment.txid))
        || vout != Some(u64::from(payment.vout))
    {
        return Err("the input is not the payment output".into());
    }
    let source = input.get("sourceSatoshis").and_then(|v| v.as_u64());
    if source != Some(refund.payment_satoshis) {
        return Err(format!(
            "the input is {source:?} satoshis, not {}",
            refund.payment_satoshis
        ));
    }
    let payer = input.get("senderIdentityKey").and_then(|v| v.as_str());
    if !payer.is_some_and(|k| k.eq_ignore_ascii_case(refund.client_identity_key)) {
        return Err("the input was not paid by the client".into());
    }

    let outputs = template
        .get("outputs")
        .and_then(|v| v.as_array())
        .ok_or("no outputs")?;
    let first = outputs.first().ok_or("no outputs")?;
    let first_script = first.get("lockingScript").and_then(|v| v.as_str());
    let first_sats = first.get("satoshis").and_then(|v| v.as_u64());
    if !first_script.is_some_and(|s| s.eq_ignore_ascii_case(refund.locking_script))
        || first_sats != Some(refund.satoshis)
    {
        return Err("output 0 is not the refund".into());
    }
    let change = match outputs.get(1..).unwrap_or_default() {
        [] => 0,
        [change] => {
            let script = change
                .get("lockingScript")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let suffix = change.get("derivationSuffix").and_then(|v| v.as_str());
            if !script.is_empty() || suffix.is_none_or(str::is_empty) {
                return Err("output 1 is not the server's change".into());
            }
            change
                .get("satoshis")
                .and_then(|v| v.as_u64())
                .ok_or("output 1 has no satoshis")?
        }
        more => return Err(format!("{} outputs, not 1 or 2", more.len() + 1)),
    };
    let fee = refund
        .payment_satoshis
        .checked_sub(refund.satoshis)
        .and_then(|rest| rest.checked_sub(change));
    if fee != Some(payment_refund_fee()) {
        return Err(format!(
            "the fee is {fee:?} satoshis, not {}",
            payment_refund_fee()
        ));
    }
    Ok(())
}

/// The signed transaction spends the payment output alone and pays the
/// refund at output 0.
fn check_signed(raw: &[u8], refund: &Refund<'_>) -> Result<(), String> {
    let tx = Transaction::from_binary(raw).map_err(|e| format!("the signed refund: {e}"))?;
    if tx.inputs().len() != 1 {
        return Err(format!(
            "the signed refund has {} inputs",
            tx.inputs().len()
        ));
    }
    let input = &tx.inputs()[0];
    let txid = input
        .get_source_txid()
        .map_err(|e| e.to_string())?
        .to_string();
    if !txid.eq_ignore_ascii_case(&refund.payment.txid)
        || input.source_output_index != refund.payment.vout
    {
        return Err("the signed refund does not spend the payment output".into());
    }
    let first = tx
        .outputs()
        .first()
        .ok_or("the signed refund has no outputs")?;
    if first.satoshis != Some(refund.satoshis)
        || !hex::encode(first.locking_script.to_binary())
            .eq_ignore_ascii_case(refund.locking_script)
    {
        return Err("the signed refund's output 0 is not the refund".into());
    }
    Ok(())
}

/// The template's `inputBeef` with the signed refund merged in, as AtomicBEEF
/// for `txid`.
fn atomic_beef(template: &Value, signed_tx: Vec<u8>, txid: &str) -> Result<Vec<u8>, RefundError> {
    let input_beef = template
        .get("inputBeef")
        .and_then(|v| v.as_array())
        .ok_or(RefundError::BeefConstruction("Missing inputBeef".into()))?;
    let bytes = input_beef
        .iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| {
                    RefundError::BeefConstruction(format!(
                        "inputBeef[{}]: invalid byte value: {}",
                        i, v
                    ))
                })
        })
        .collect::<Result<Vec<u8>, _>>()?;
    let mut beef =
        Beef::from_binary(&bytes).map_err(|e| RefundError::BeefConstruction(e.to_string()))?;
    beef.merge_raw_tx(signed_tx, None)
        .map_err(|e| RefundError::BeefConstruction(e.to_string()))?;
    let subject =
        bsv_sdk::Txid::from_hex(txid).map_err(|e| RefundError::BeefConstruction(e.to_string()))?;
    beef.to_binary_atomic(subject)
        .map_err(|e| RefundError::BeefConstruction(e.to_string()))
}

/// The server's log when its `processAction` answer lists the refund `txid`
/// as `failed`.
fn failed_in_answer(answer: &Value, txid: &str) -> Option<String> {
    let failed = answer
        .get("sendWithResults")
        .and_then(|v| v.as_array())?
        .iter()
        .any(|r| {
            r.get("txid")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case(txid))
                && r.get("status").and_then(|v| v.as_str()) == Some("failed")
        });
    failed.then(|| {
        answer
            .get("log")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    })
}

/// The `listActions` arguments: the refund's label.
fn list_actions_args(payment: &PaymentOutpoint) -> Value {
    json!({
        "labels": [payment.refund_label()],
        "labelQueryMode": "any",
        "limit": 100,
    })
}

/// The status of the action `refund_txid` in a `listActions` answer.
fn status_from_list(result: &Value, refund_txid: &str) -> Result<RefundStatus, PaymentRefundError> {
    let actions = result
        .get("actions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| PaymentRefundError::ListActions("no actions list".into()))?;
    let action = actions.iter().find(|a| {
        a.get("txid")
            .and_then(|v| v.as_str())
            .is_some_and(|t| t.eq_ignore_ascii_case(refund_txid))
    });
    Ok(match action {
        None => RefundStatus::Missing,
        Some(a) => match a.get("status").and_then(|v| v.as_str()) {
            Some("unproven") | Some("completed") => RefundStatus::Taken,
            Some("sending") => RefundStatus::NotTaken,
            Some("failed") => RefundStatus::Failed,
            _ => RefundStatus::Unknown,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_middleware_core::brc29::expected_locking_script;
    use bsv_sdk::script::{LockingScript, UnlockingScript};
    use bsv_sdk::transaction::{TransactionInput, TransactionOutput};

    const SERVER_KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const CLIENT_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const PAYMENT_PREFIX: &str = "AuW008NjJR5zmQ1fBXXsJeQyesmDn08TIPl82TlMe9Y=";
    const PAYMENT_SUFFIX: &str = "Gt1QNh3NX8z6RbHpOy38SzfTzBC4nr2/awhY+Iufi9c=";

    fn identity(key: &str) -> String {
        PrivateKey::from_hex(key).unwrap().public_key().to_hex()
    }

    fn payment() -> PaymentOutpoint {
        PaymentOutpoint {
            txid: "ab".repeat(32),
            vout: 0,
        }
    }

    /// One output of the stub's wallet.
    struct Coin {
        txid: String,
        vout: u32,
        satoshis: u64,
        locking_script: String,
        sender_identity_key: Option<String>,
    }

    /// A stub of the storage server's `createAction`, written from its steps
    /// (lock each named input; while the inputs do not cover the outputs and
    /// the fee, select one more coin; change is what is left; no change
    /// output at 0): every input counted at a 106-byte unlock, the outputs
    /// counted with one change output, 101 satoshis per 1,000 bytes rounded
    /// up. Its own arithmetic, not this module's.
    struct StubStorage {
        coins: Vec<Coin>,
    }

    impl StubStorage {
        /// The template, and whether a coin was selected beside the named
        /// inputs.
        fn create_action(&self, args: &Value) -> (Value, bool) {
            let outputs = args["outputs"].as_array().unwrap();
            let out_total: u64 = outputs
                .iter()
                .map(|o| o["satoshis"].as_u64().unwrap())
                .sum();
            let out_bytes: u64 = outputs
                .iter()
                .map(|o| {
                    let len = o["lockingScript"].as_str().unwrap().len() as u64 / 2;
                    8 + 1 + len
                })
                .sum();
            let mut used: Vec<&Coin> = args["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| {
                    let op = i["outpoint"].as_str().unwrap();
                    self.coins
                        .iter()
                        .find(|c| format!("{}.{}", c.txid, c.vout) == op)
                        .expect("named input is tracked")
                })
                .collect();
            let named = used.len();
            let fee = |n_in: usize| {
                let size = 4 + 1 + 1 + 4 + n_in as u64 * (32 + 4 + 1 + 106 + 4) + out_bytes + 34;
                (size * 101).div_ceil(1000)
            };
            loop {
                let have: u64 = used.iter().map(|c| c.satoshis).sum();
                if have >= out_total + fee(used.len()) {
                    break;
                }
                let next = self
                    .coins
                    .iter()
                    .find(|c| !used.iter().any(|u| std::ptr::eq(*u, *c)))
                    .expect("a coin to select");
                used.push(next);
            }
            let have: u64 = used.iter().map(|c| c.satoshis).sum();
            let change = have - out_total - fee(used.len());
            let mut outs: Vec<Value> = outputs
                .iter()
                .map(|o| json!({"satoshis": o["satoshis"], "lockingScript": o["lockingScript"]}))
                .collect();
            if change > 0 {
                outs.push(json!({
                    "satoshis": change, "lockingScript": "",
                    "derivationSuffix": "Y2hhbmdl", "purpose": "change",
                }));
            }
            let inputs: Vec<Value> = used
                .iter()
                .enumerate()
                .map(|(vin, c)| {
                    json!({
                        "vin": vin, "sourceTxid": c.txid, "sourceVout": c.vout,
                        "sourceSatoshis": c.satoshis, "sourceLockingScript": c.locking_script,
                        "unlockingScriptLength": 106, "providedBy": "storage", "type": "P2PKH",
                        "derivationPrefix": PAYMENT_PREFIX, "derivationSuffix": PAYMENT_SUFFIX,
                        "senderIdentityKey": c.sender_identity_key,
                    })
                })
                .collect();
            let template = json!({
                "reference": "ref", "version": 1, "lockTime": 0,
                "derivationPrefix": "c2VydmVy", "inputs": inputs, "outputs": outs,
            });
            (template, used.len() > named)
        }
    }

    /// The stub holding a client's BRC-29 payment of `payment_satoshis` to
    /// the server at `<txid>.0`, and one more coin of the server's.
    fn stub_with_payment(payment_satoshis: u64) -> (StubStorage, PaymentOutpoint) {
        let client = identity(CLIENT_KEY);
        let script =
            expected_locking_script(SERVER_KEY, &client, PAYMENT_PREFIX, PAYMENT_SUFFIX).unwrap();
        let payment = PaymentOutpoint {
            txid: "cd".repeat(32),
            vout: 0,
        };
        let coins = vec![
            Coin {
                txid: payment.txid.clone(),
                vout: 0,
                satoshis: payment_satoshis,
                locking_script: script.clone(),
                sender_identity_key: Some(client),
            },
            Coin {
                txid: "ef".repeat(32),
                vout: 1,
                satoshis: 1_000_000,
                locking_script: script,
                sender_identity_key: None,
            },
        ];
        (StubStorage { coins }, payment)
    }

    fn refund_script() -> String {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        refund_locking_script(&wallet, &identity(CLIENT_KEY), "p", "s").unwrap()
    }

    /// What the fake server's `processAction` answers.
    #[derive(Clone, Copy)]
    enum Answer {
        /// The server's answer for a refund it stored: `sending`.
        Sending,
        /// The server's answer when its own script check refused the refund.
        Failed,
        /// The call fails.
        Error,
    }

    /// The stub's template written in the server's shape: every member of
    /// its input and output records, and the `inputBeef` bytes.
    fn server_shape(mut template: Value, input_beef: Option<&[u8]>) -> Value {
        for input in template["inputs"].as_array_mut().unwrap() {
            let input = input.as_object_mut().unwrap();
            input.remove("type");
            input.insert("inputType".into(), json!("P2PKH"));
            input.insert("sourceTransaction".into(), Value::Null);
            input.insert("spendingDescription".into(), json!("payment refunded"));
        }
        for (vout, output) in template["outputs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            let change = output["lockingScript"] == json!("");
            let output = output.as_object_mut().unwrap();
            output.insert("vout".into(), json!(vout));
            output.insert("tags".into(), json!([]));
            output.insert("customInstructions".into(), Value::Null);
            if change {
                output.insert("providedBy".into(), json!("storage"));
                output.insert("basket".into(), json!("default"));
                output.insert("outputDescription".into(), json!(""));
            } else {
                output.insert("providedBy".into(), json!("you"));
                output.insert("purpose".into(), Value::Null);
                output.insert("derivationSuffix".into(), Value::Null);
                output.insert("basket".into(), Value::Null);
                output.insert("outputDescription".into(), json!("BRC-29 refund payment"));
            }
        }
        template["inputBeef"] = match input_beef {
            Some(bytes) => json!(bytes),
            None => Value::Null,
        };
        template["noSendChangeOutputVouts"] = Value::Null;
        template
    }

    /// A fake storage server: the stub's `createAction` in the server's
    /// shape, and a record of every call.
    struct FakeServer {
        stub: StubStorage,
        payment: PaymentOutpoint,
        input_beef: Vec<u8>,
        answer: Answer,
        calls: Vec<String>,
        processed: Option<String>,
    }

    impl RefundStorage for FakeServer {
        async fn create_action(&mut self, args: Value) -> Result<Value, String> {
            self.calls.push("createAction".into());
            let (template, _) = self.stub.create_action(&args);
            Ok(server_shape(template, Some(&self.input_beef)))
        }

        async fn abort_action(&mut self, reference: &str) {
            self.calls.push(format!("abortAction {reference}"));
        }

        async fn process_action(&mut self, args: Value) -> Result<Value, String> {
            self.calls.push("processAction".into());
            let raw: Vec<u8> = serde_json::from_value(args["rawTx"].clone()).unwrap();
            let txid = args["txid"].as_str().unwrap().to_string();
            assert_eq!(signer::compute_txid(&raw), txid);
            self.processed = Some(txid.clone());
            match self.answer {
                Answer::Sending => Ok(json!({
                    "sendWithResults": [{"txid": txid, "status": "sending"}],
                    "notDelayedResults": null, "log": null,
                })),
                Answer::Failed => Ok(json!({
                    "sendWithResults": [{"txid": txid, "status": "failed"}],
                    "notDelayedResults": null, "log": "script refused",
                })),
                Answer::Error => Err("RPC error: connection reset".into()),
            }
        }

        async fn relinquish_output(&mut self, output: &str) {
            self.calls.push(format!("relinquishOutput {output}"));
        }
    }

    /// A fake server holding a client's BRC-29 payment of `payment_satoshis`
    /// in a real parent transaction, carried in its `inputBeef`.
    fn server_with_payment(payment_satoshis: u64, answer: Answer) -> FakeServer {
        let client = identity(CLIENT_KEY);
        let script =
            expected_locking_script(SERVER_KEY, &client, PAYMENT_PREFIX, PAYMENT_SUFFIX).unwrap();
        let mut parent = Transaction::new();
        let mut input =
            TransactionInput::new(bsv_sdk::Txid::from_hex(&"00".repeat(32)).unwrap(), 0);
        input.set_unlocking_script(UnlockingScript::new());
        parent.add_input(input).unwrap();
        parent
            .add_output(TransactionOutput::new(
                payment_satoshis,
                LockingScript::from_hex(&script).unwrap(),
            ))
            .unwrap();
        let mut beef = Beef::new();
        beef.merge_raw_tx(parent.to_binary(), None).unwrap();
        let payment = PaymentOutpoint {
            txid: parent.id(),
            vout: 0,
        };
        let coins = vec![
            Coin {
                txid: payment.txid.clone(),
                vout: 0,
                satoshis: payment_satoshis,
                locking_script: script.clone(),
                sender_identity_key: Some(client),
            },
            Coin {
                txid: "ef".repeat(32),
                vout: 1,
                satoshis: 1_000_000,
                locking_script: script,
                sender_identity_key: None,
            },
        ];
        FakeServer {
            stub: StubStorage { coins },
            payment,
            input_beef: beef.to_binary().unwrap(),
            answer,
            calls: Vec::new(),
            processed: None,
        }
    }

    /// Run the refund's steps against `server`.
    async fn run(
        server: &mut FakeServer,
        payment_satoshis: u64,
        satoshis: u64,
    ) -> Result<(String, Vec<u8>), PaymentRefundError> {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let script = refund_script();
        let payment = server.payment.clone();
        let r = refund(&client, &payment, payment_satoshis, satoshis, &script);
        refund_with(server, &wallet, &r, "a refund").await
    }

    /// The whole flow against the server's shape: the refund is handed over
    /// once, its output relinquished, and its AtomicBEEF carries it.
    #[tokio::test]
    async fn a_refund_runs_against_the_servers_shape() {
        for (payment_satoshis, satoshis) in [(1_000, 977), (1_000, 600)] {
            let mut server = server_with_payment(payment_satoshis, Answer::Sending);
            let (txid, beef) = run(&mut server, payment_satoshis, satoshis).await.unwrap();
            assert_eq!(server.processed.as_deref(), Some(txid.as_str()));
            assert_eq!(
                server.calls,
                vec![
                    "createAction".to_string(),
                    "processAction".into(),
                    format!("relinquishOutput {txid}.0"),
                ]
            );
            let read = Beef::from_binary(&beef).unwrap();
            let txid_of = |hex: &str| bsv_sdk::Txid::from_hex(hex).unwrap();
            assert!(read.find_txid(txid_of(&txid)).is_some());
            assert!(read.find_txid(txid_of(&server.payment.txid)).is_some());
        }
    }

    /// A `failed` answer from `processAction` is an error carrying the
    /// refund's txid and the server's log, never `Ok`.
    #[tokio::test]
    async fn a_failed_answer_is_an_error_carrying_the_txid() {
        let mut server = server_with_payment(1_000, Answer::Failed);
        let err = run(&mut server, 1_000, 977).await.unwrap_err();
        let processed = server.processed.clone().unwrap();
        match &err {
            PaymentRefundError::SendFailed { txid, debug } => {
                assert_eq!(txid, &processed);
                assert_eq!(debug, "script refused");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(err.txid(), Some(processed.as_str()));
        assert_eq!(server.calls, vec!["createAction", "processAction"]);
    }

    /// A failed `processAction` call is an error carrying the refund's txid.
    #[tokio::test]
    async fn a_failed_process_call_carries_the_txid() {
        let mut server = server_with_payment(1_000, Answer::Error);
        let err = run(&mut server, 1_000, 600).await.unwrap_err();
        let processed = server.processed.clone().unwrap();
        assert!(
            matches!(&err, PaymentRefundError::ProcessAction { txid, .. } if *txid == processed),
            "{err:?}"
        );
        assert_eq!(err.txid(), Some(processed.as_str()));
    }

    /// The AtomicBEEF is built before the refund is handed over: when it
    /// cannot be, the action is aborted, `processAction` is never called,
    /// and the error carries the signed refund's txid.
    #[tokio::test]
    async fn the_beef_is_built_before_the_refund_is_handed_over() {
        let mut server = server_with_payment(1_000, Answer::Sending);
        server.input_beef = vec![1, 2, 3];
        let err = run(&mut server, 1_000, 977).await.unwrap_err();
        assert_eq!(server.calls, vec!["createAction", "abortAction ref"]);
        assert!(server.processed.is_none());

        // The signer is deterministic: the same template signs to the same txid.
        let script = refund_script();
        let (t, _) =
            server
                .stub
                .create_action(&create_args(&script, 977, "a refund", &server.payment));
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let raw = signer::sign_create_action_template(&wallet, &t).unwrap();
        let signed = signer::compute_txid(&raw);
        assert!(
            matches!(&err, PaymentRefundError::NotSent { txid, .. } if *txid == signed),
            "{err:?}"
        );
        assert_eq!(err.txid(), Some(signed.as_str()));
    }

    /// A template the checks refuse is aborted before anything is signed.
    #[tokio::test]
    async fn another_payer_is_aborted_before_signing() {
        let mut server = server_with_payment(1_000, Answer::Sending);
        server.stub.coins[0].sender_identity_key = Some(identity(SERVER_KEY));
        let err = run(&mut server, 1_000, 600).await.unwrap_err();
        assert!(
            matches!(err, PaymentRefundError::UnexpectedTemplate(_)),
            "{err:?}"
        );
        assert_eq!(err.txid(), None);
        assert_eq!(server.calls, vec!["createAction", "abortAction ref"]);
    }

    #[test]
    fn the_answer_is_read_for_the_refund_only() {
        let txid = "12".repeat(32);
        let failed = |t: &str| json!({"sendWithResults": [{"txid": t, "status": "failed"}]});
        assert_eq!(failed_in_answer(&failed(&txid), &txid).as_deref(), Some(""));
        assert_eq!(
            failed_in_answer(&failed(&txid.to_ascii_uppercase()), &txid).as_deref(),
            Some("")
        );
        assert_eq!(failed_in_answer(&failed(&"34".repeat(32)), &txid), None);
        let sending = json!({"sendWithResults": [{"txid": txid, "status": "sending"}]});
        assert_eq!(failed_in_answer(&sending, &txid), None);
        assert_eq!(failed_in_answer(&json!({}), &txid), None);
        assert_eq!(failed_in_answer(&Value::Null, &txid), None);
    }

    /// The figures of a refund of `satoshis` from `payment`, to the client.
    fn refund<'a>(
        client: &'a str,
        payment: &'a PaymentOutpoint,
        payment_satoshis: u64,
        satoshis: u64,
        locking_script: &'a str,
    ) -> Refund<'a> {
        Refund {
            client_identity_key: client,
            payment,
            payment_satoshis,
            satoshis,
            locking_script,
        }
    }

    #[test]
    fn the_fee_is_23_satoshis() {
        assert_eq!(payment_refund_fee(), 23);
        assert_eq!(largest_full_refund(1_000), 977);
        assert_eq!(largest_full_refund(24), 1);
        assert_eq!(largest_full_refund(23), 0);
        assert_eq!(largest_full_refund(0), 0);
    }

    /// At the largest refund the model of the server's selection adds no
    /// coin and makes no change: the signed refund spends the payment alone
    /// and pays the client all of it but the fee.
    #[test]
    fn at_the_largest_refund_the_model_server_adds_no_coin() {
        for payment_satoshis in [24, 100, 1_000, 123_457, 50_000_000] {
            let (stub, payment) = stub_with_payment(payment_satoshis);
            let largest = largest_full_refund(payment_satoshis);
            let script = refund_script();
            let args = create_args(&script, largest, "refund", &payment);
            let (template, added) = stub.create_action(&args);
            assert!(!added, "a coin was selected at {payment_satoshis}");
            let client = identity(CLIENT_KEY);
            let r = refund(&client, &payment, payment_satoshis, largest, &script);
            check_template(&template, &r).unwrap();

            let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
            let raw = signer::sign_create_action_template(&wallet, &template).unwrap();
            check_signed(&raw, &r).unwrap();
            let tx = Transaction::from_binary(&raw).unwrap();
            assert_eq!(tx.inputs().len(), 1);
            assert_eq!(tx.inputs()[0].source_output_index, 0);
            assert_eq!(tx.outputs().len(), 1);
            assert_eq!(tx.outputs()[0].satoshis, Some(largest));
            assert_eq!(payment_satoshis - largest, payment_refund_fee());
            assert_eq!(
                hex::encode(tx.outputs()[0].locking_script.to_binary()),
                script
            );
        }
    }

    /// One satoshi above the largest refund, the server would select another
    /// coin: the request is refused before any call, and such a template is
    /// refused too.
    #[test]
    fn above_the_largest_refund_is_refused_before_any_call() {
        let (stub, payment) = stub_with_payment(1_000);
        let script = refund_script();
        let over = largest_full_refund(1_000) + 1;
        match check_request(&payment, 1_000, over) {
            Err(PaymentRefundError::AboveLargest { asked, largest }) => {
                assert_eq!((asked, largest), (978, 977));
            }
            other => panic!("{other:?}"),
        }
        let (template, added) = stub.create_action(&create_args(&script, over, "r", &payment));
        assert!(added);
        let client = identity(CLIENT_KEY);
        let r = refund(&client, &payment, 1_000, over, &script);
        let err = check_template(&template, &r).unwrap_err();
        assert!(err.contains("2 inputs"), "{err}");
        // Signed anyway, such a template is refused before it is handed over.
        let mut template = template;
        template["inputs"][1]["senderIdentityKey"] = json!(client);
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let raw = signer::sign_create_action_template(&wallet, &template).unwrap();
        let err = check_signed(&raw, &r).unwrap_err();
        assert!(err.contains("2 inputs"), "{err}");
    }

    /// Below the largest refund the rest returns as the server's change,
    /// which the signer locks to the server's wallet.
    #[test]
    fn below_the_largest_refund_the_rest_is_change() {
        let (stub, payment) = stub_with_payment(1_000);
        let script = refund_script();
        let args = create_args(&script, 600, "refund", &payment);
        let (template, added) = stub.create_action(&args);
        assert!(!added);
        let client = identity(CLIENT_KEY);
        check_template(&template, &refund(&client, &payment, 1_000, 600, &script)).unwrap();
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let raw = signer::sign_create_action_template(&wallet, &template).unwrap();
        let tx = Transaction::from_binary(&raw).unwrap();
        assert_eq!(tx.inputs().len(), 1);
        assert_eq!(tx.outputs().len(), 2);
        assert_eq!(tx.outputs()[0].satoshis, Some(600));
        assert_eq!(tx.outputs()[1].satoshis, Some(1_000 - 600 - 23));
        assert_eq!(tx.outputs()[1].locking_script.to_binary().len(), 25);
    }

    #[test]
    fn the_request_checks() {
        assert!(check_request(&payment(), 1_000, 977).is_ok());
        assert!(matches!(
            check_request(&payment(), 1_000, 0),
            Err(PaymentRefundError::ZeroAmount)
        ));
        assert!(matches!(
            check_request(&payment(), 23, 1),
            Err(PaymentRefundError::AboveLargest { largest: 0, .. })
        ));
        for bad in ["", "ab", &"zz".repeat(32), &"ab".repeat(33)] {
            let p = PaymentOutpoint {
                txid: bad.to_string(),
                vout: 0,
            };
            assert!(matches!(
                check_request(&p, 1_000, 1),
                Err(PaymentRefundError::InvalidOutpoint(_))
            ));
        }
    }

    /// The request names the payment output as its one input, labels the
    /// action, and carries the named-inputs member in its options.
    #[test]
    fn the_create_request() {
        let p = PaymentOutpoint {
            txid: "AB".repeat(32),
            vout: 3,
        };
        let args = create_args("76a914", 500, "refund", &p);
        let outpoint = format!("{}.3", "ab".repeat(32));
        assert_eq!(
            args["inputs"],
            json!([{"outpoint": outpoint, "inputDescription": "payment refunded"}])
        );
        assert_eq!(args["labels"], json!([format!("refund {outpoint}")]));
        assert_eq!(args["options"][NAMED_INPUTS_ONLY], json!(true));
        assert_eq!(args["outputs"][0]["satoshis"], json!(500));
        assert_eq!(args["includeAllSourceTransactions"], json!(true));
    }

    /// The server's own argument types read the request, the unknown options
    /// member ignored and the one input kept.
    #[test]
    fn the_wallet_types_read_the_request() {
        let p = payment();
        let args = create_args(&refund_script(), 500, "a refund", &p);
        let read: bsv_sdk::wallet::CreateActionArgs = serde_json::from_value(args).unwrap();
        let inputs = read.inputs.unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].outpoint.to_string(), p.outpoint());
        assert_eq!(read.labels.unwrap(), vec![p.refund_label()]);
    }

    #[test]
    fn an_unavailable_input_is_one_typed_error() {
        let p = payment();
        let text = format!(
            "RPC error: JSON-RPC error -32602: createAction: explicit input {} is unavailable \
             (already spent or locked by transaction_id 7)",
            p.outpoint()
        );
        match classify_create_error(&p, &text) {
            PaymentRefundError::InputUnavailable { debug } => assert_eq!(debug, text),
            other => panic!("{other:?}"),
        }
        let e = classify_create_error(&p, &text);
        assert_eq!(e.to_string(), "the payment output is unavailable");

        let other = format!("{} is unavailable", "cd".repeat(32));
        assert!(matches!(
            classify_create_error(&p, &other),
            PaymentRefundError::Refund(RefundError::CreateAction(_))
        ));
        assert!(matches!(
            classify_create_error(&p, "Insufficient funds"),
            PaymentRefundError::Refund(RefundError::CreateAction(_))
        ));
    }

    #[test]
    fn the_template_checks() {
        let (stub, p) = stub_with_payment(1_000);
        let script = refund_script();
        let client = identity(CLIENT_KEY);
        let r = refund(&client, &p, 1_000, 600, &script);
        let (good, _) = stub.create_action(&create_args(&script, 600, "r", &p));
        assert!(check_template(&good, &r).is_ok());

        let mut t = good.clone();
        t["inputs"][0]["sourceVout"] = json!(1);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["inputs"][0]["sourceSatoshis"] = json!(999);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["outputs"][0]["satoshis"] = json!(601);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["outputs"][1]["lockingScript"] = json!(script);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        let change = t["outputs"][1].clone();
        t["outputs"].as_array_mut().unwrap().push(change);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["inputs"] = json!([]);
        assert!(check_template(&t, &r).is_err());

        // An input paid by another key, or by none.
        let mut t = good.clone();
        t["inputs"][0]["senderIdentityKey"] = json!(identity(SERVER_KEY));
        let err = check_template(&t, &r).unwrap_err();
        assert!(err.contains("not paid by the client"), "{err}");
        let mut t = good.clone();
        t["inputs"][0]["senderIdentityKey"] = Value::Null;
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["inputs"][0]["senderIdentityKey"] = json!(client.to_ascii_uppercase());
        assert!(check_template(&t, &r).is_ok());

        // A change of any other amount, or none, leaves another fee.
        for change in [376, 378, 0] {
            let mut t = good.clone();
            t["outputs"][1]["satoshis"] = json!(change);
            let err = check_template(&t, &r).unwrap_err();
            assert!(err.contains("the fee is"), "{change}: {err}");
        }
        let mut t = good;
        t["outputs"].as_array_mut().unwrap().truncate(1);
        let err = check_template(&t, &r).unwrap_err();
        assert!(err.contains("the fee is"), "{err}");
    }

    /// The template as the server writes it (every member of its input and
    /// output records, `derivationSuffix: null` on the refund's output, the
    /// `inputBeef` bytes) passes the checks.
    #[test]
    fn the_template_checks_read_the_servers_shape() {
        for (payment_satoshis, satoshis) in [(1_000, 977), (1_000, 600), (24, 1)] {
            let server = server_with_payment(payment_satoshis, Answer::Sending);
            let script = refund_script();
            let client = identity(CLIENT_KEY);
            let p = server.payment.clone();
            let r = refund(&client, &p, payment_satoshis, satoshis, &script);
            let (t, _) = server
                .stub
                .create_action(&create_args(&script, satoshis, "r", &p));
            let t = server_shape(t, Some(&server.input_beef));
            assert_eq!(t["outputs"][0]["derivationSuffix"], Value::Null);
            assert!(t["inputBeef"].is_array());
            check_template(&t, &r).unwrap();
        }
    }

    /// The signed transaction is read back: one input, the payment output,
    /// and the refund at output 0.
    #[test]
    fn the_signed_refund_checks() {
        let (stub, p) = stub_with_payment(1_000);
        let script = refund_script();
        let client = identity(CLIENT_KEY);
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let (t, _) = stub.create_action(&create_args(&script, 600, "r", &p));
        let raw = signer::sign_create_action_template(&wallet, &t).unwrap();
        check_signed(&raw, &refund(&client, &p, 1_000, 600, &script)).unwrap();
        assert!(check_signed(&raw, &refund(&client, &p, 1_000, 601, &script)).is_err());
        let other = PaymentOutpoint {
            txid: p.txid.clone(),
            vout: 1,
        };
        let err = check_signed(&raw, &refund(&client, &other, 1_000, 600, &script)).unwrap_err();
        assert!(err.contains("does not spend the payment output"), "{err}");
        assert!(check_signed(&raw[..10], &refund(&client, &p, 1_000, 600, &script)).is_err());
    }

    #[test]
    fn the_status_words() {
        let refund = "12".repeat(32);
        let list = |status: &str| {
            json!({"totalActions": 2, "actions": [
                {"txid": "34".repeat(32), "status": "unproven"},
                {"txid": refund.to_ascii_uppercase(), "status": status},
            ]})
        };
        let read = |status: &str| status_from_list(&list(status), &refund).unwrap();
        assert_eq!(read("unproven"), RefundStatus::Taken);
        assert_eq!(read("completed"), RefundStatus::Taken);
        assert_eq!(read("sending"), RefundStatus::NotTaken);
        assert_eq!(read("failed"), RefundStatus::Failed);
        for other in [
            "unsigned",
            "unprocessed",
            "nosend",
            "nonfinal",
            "",
            "Sending",
        ] {
            assert_eq!(read(other), RefundStatus::Unknown, "{other}");
        }
        let no_status = json!({"actions": [{"txid": refund}]});
        assert_eq!(
            status_from_list(&no_status, &refund).unwrap(),
            RefundStatus::Unknown
        );
        let other_only = json!({"actions": [{"txid": "34".repeat(32), "status": "sending"}]});
        assert_eq!(
            status_from_list(&other_only, &refund).unwrap(),
            RefundStatus::Missing
        );
        assert_eq!(
            status_from_list(&json!({"actions": []}), &refund).unwrap(),
            RefundStatus::Missing
        );
        assert!(matches!(
            status_from_list(&json!({}), &refund),
            Err(PaymentRefundError::ListActions(_))
        ));
    }

    /// The status read from `listActions` as the server writes it.
    #[test]
    fn the_status_reads_the_servers_list() {
        let p = payment();
        let refund = "12".repeat(32);
        let list = json!({
            "totalActions": 2,
            "actions": [
                {"txid": "34".repeat(32), "satoshis": -500, "status": "completed",
                 "isOutgoing": true, "description": "another", "version": 1, "lockTime": 0},
                {"txid": refund, "satoshis": -977, "status": "unproven", "isOutgoing": true,
                 "description": "a refund", "labels": [p.refund_label()],
                 "version": 1, "lockTime": 0},
            ]
        });
        assert_eq!(
            status_from_list(&list, &refund).unwrap(),
            RefundStatus::Taken
        );
        let none = json!({"totalActions": 0, "actions": []});
        assert_eq!(
            status_from_list(&none, &refund).unwrap(),
            RefundStatus::Missing
        );
    }

    #[test]
    fn the_status_request_lists_by_the_label() {
        let p = payment();
        assert_eq!(
            list_actions_args(&p),
            json!({"labels": [p.refund_label()], "labelQueryMode": "any", "limit": 100})
        );
    }
}
