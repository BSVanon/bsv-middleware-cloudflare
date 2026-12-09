//! The full check runs an unproven spend under bsv-rs 0.9's default
//! evaluation mode, with the door's per-stack memory budget
//! (`DEFAULT_STACK_MEMORY_LIMIT`): an unlocking script must be push-only at
//! a transaction version of 1 or below alone; the Chronicle opcodes run at
//! every version; a script step's working memory counts against the budget,
//! as an element's storage does.
use bsv_middleware_core::{
    expected_locking_script, verify_brc29_payment_verified, LookupFn, MerkleRoot, PaymentVerdict,
    UnverifiableReason, DEFAULT_STACK_MEMORY_LIMIT,
};
use bsv_sdk::primitives::{sha256d, to_var_int, PrivateKey};
use bsv_sdk::wallet::ProtoWallet;

const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";
const PRICE: u64 = 100;

fn sender() -> String {
    ProtoWallet::new(Some(PrivateKey::from_hex(SENDER_KEY).unwrap()))
        .identity_key()
        .to_hex()
}

fn server_script() -> Vec<u8> {
    hex::decode(expected_locking_script(SERVER_KEY, &sender(), "prefix", "suffix").unwrap())
        .unwrap()
}

/// A raw transaction, each input with its unlocking script, every sequence final.
fn tx(version: u32, inputs: &[([u8; 32], u32, Vec<u8>)], outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut v = version.to_le_bytes().to_vec();
    v.extend(to_var_int(inputs.len() as u64));
    for (prev, vout, unlock) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.extend(to_var_int(unlock.len() as u64));
        v.extend_from_slice(unlock);
        v.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    v.extend(to_var_int(outputs.len() as u64));
    for (sats, script) in outputs {
        v.extend_from_slice(&sats.to_le_bytes());
        v.extend(to_var_int(script.len() as u64));
        v.extend_from_slice(script);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

/// The payment a spend of `lock` makes: a V2 BEEF of the funding transaction
/// (proven by a one-leaf BUMP) and the unproven spend paying the server at
/// output 0, written in that order.
fn payment(lock: Vec<u8>, version: u32, unlock: Vec<u8>) -> (Vec<u8>, String) {
    let funding = tx(1, &[([0xAA; 32], 0, vec![0x51])], &[(PRICE, lock)]);
    let id = sha256d(&funding);
    let spend = tx(version, &[(id, 0, unlock)], &[(PRICE, server_script())]);
    let mut v = 0xEFBE_0002u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend(to_var_int(800_000));
    v.extend_from_slice(&[1, 1, 0, 2]);
    v.extend_from_slice(&id);
    v.push(2);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&funding);
    v.push(0);
    v.extend_from_slice(&spend);
    let mut root = id;
    root.reverse();
    (v, hex::encode(root))
}

async fn verify(bytes: &[u8], root: String) -> Result<u64, PaymentVerdict> {
    let service = LookupFn(move |_height: u32| {
        let root = root.clone();
        async move { Ok(Some(MerkleRoot::new(root))) }
    });
    verify_brc29_payment_verified(
        SERVER_KEY,
        &sender(),
        "prefix",
        "suffix",
        bytes,
        0,
        PRICE,
        Some(&service),
        None,
    )
    .await
    .unwrap()
    .map(|v| v.satoshis)
}

fn spend_refused(word: &PaymentVerdict) -> &str {
    match word {
        PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SpendRefused { why, .. },
        } => why,
        other => panic!("not a refused spend: {other:?}"),
    }
}

#[tokio::test]
async fn an_unlocking_script_is_push_only_at_version_1_alone() {
    // Unlocking OP_NOP against OP_TRUE.
    let (v2, root) = payment(vec![0x51], 2, vec![0x61]);
    assert_eq!(verify(&v2, root).await, Ok(PRICE));
    let (v1, root) = payment(vec![0x51], 1, vec![0x61]);
    let word = verify(&v1, root).await.unwrap_err();
    assert!(spend_refused(&word).contains("push"), "{word:?}");
}

#[tokio::test]
async fn the_chronicle_opcodes_run_at_every_version() {
    // OP_NOP OP_1 OP_2MUL OP_2 OP_EQUAL
    for version in [1, 2] {
        let (bytes, root) = payment(vec![0x61, 0x51, 0x8d, 0x52, 0x87], version, vec![]);
        assert_eq!(verify(&bytes, root).await, Ok(PRICE), "version {version}");
    }
}

/// OP_1, doubled `k` times by OP_DUP OP_CAT, then `tail`.
fn doubling(k: usize, tail: &[u8]) -> Vec<u8> {
    let mut lock = vec![0x51];
    for _ in 0..k {
        lock.extend_from_slice(&[0x76, 0x7e]);
    }
    lock.extend_from_slice(tail);
    lock
}

#[tokio::test]
async fn a_steps_working_memory_counts_against_the_memory_budget() {
    // OP_DUP OP_MUL OP_DROP OP_1 over an element of 2^k bytes: at k = 17 the
    // stack holds well under the budget, the multiplication's working set
    // does not.
    let (bytes, root) = payment(doubling(16, &[0x76, 0x95, 0x75, 0x51]), 1, vec![]);
    assert_eq!(verify(&bytes, root).await, Ok(PRICE));
    let (bytes, root) = payment(doubling(17, &[0x76, 0x95, 0x75, 0x51]), 1, vec![]);
    let word = verify(&bytes, root).await.unwrap_err();
    assert!(word.is_memory_decline(), "{word:?}");
    assert!(matches!(
        word,
        PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::MemoryNotJudged { budget, attempted, .. },
        } if budget == DEFAULT_STACK_MEMORY_LIMIT as u64 && attempted > budget
    ));
    // An element's storage past the budget is declined as before.
    let (bytes, root) = payment(doubling(20, &[0x75, 0x51]), 1, vec![]);
    assert!(verify(&bytes, root).await.unwrap_err().is_memory_decline());
}
