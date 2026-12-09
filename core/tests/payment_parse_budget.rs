//! The output check reads a payment under bsv-rs's proportional parse budget
//! at `PAYMENT_PARSE_OVERHEAD_MULTIPLE`, and that budget refuses no payment
//! within the door's figure: the widest payment of each shape near the
//! figure, and the reader's own worst element shapes, are read as without it.

use bsv_middleware_core::{
    payment_subject_txid, DEFAULT_PAYMENT_BYTES_LIMIT, PAYMENT_PARSE_OVERHEAD_MULTIPLE,
};
use bsv_sdk::primitives::{sha256d, to_var_int};
use bsv_sdk::script::LockingScript;
use bsv_sdk::transaction::{
    Beef, BeefParseBudget, MerkleHash, MerklePath, MerklePathLeaf, Transaction, TransactionInput,
    TransactionOutput,
};

fn one_input() -> TransactionInput {
    TransactionInput::new(bsv_sdk::Txid::from_hex(&"11".repeat(32)).unwrap(), 0)
}

/// A V2 BEEF of raw BUMPs and entries (a format byte and its body), in order.
fn written(bumps: &[Vec<u8>], entries: &[Vec<u8>]) -> Vec<u8> {
    let mut v = 0xEFBE_0002u32.to_le_bytes().to_vec();
    v.extend(to_var_int(bumps.len() as u64));
    for bump in bumps {
        v.extend_from_slice(bump);
    }
    v.extend(to_var_int(entries.len() as u64));
    for entry in entries {
        v.extend_from_slice(entry);
    }
    v
}

/// Payments near the door's figure, each the widest of its shape, and the
/// two element shapes that need the largest multiples the reader accepts.
fn shapes() -> Vec<(String, Vec<u8>)> {
    let mut shapes = Vec::new();
    // One transaction of 68,000 outputs with an empty locking script.
    let mut tx = Transaction::new();
    tx.add_input(one_input()).unwrap();
    for _ in 0..68_000 {
        tx.add_output(TransactionOutput::new(0, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_transaction(tx);
    shapes.push(("68,000 empty outputs".into(), beef.to_binary().unwrap()));
    // One transaction of 14,900 inputs with an empty unlocking script.
    let mut tx = Transaction::new();
    for i in 0..14_900u32 {
        let mut input =
            TransactionInput::new(bsv_sdk::Txid::from_hex(&"11".repeat(32)).unwrap(), i);
        input.unlocking_script = Some(bsv_sdk::script::UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    let mut beef = Beef::new();
    beef.merge_transaction(tx);
    shapes.push(("14,900 inputs".into(), beef.to_binary().unwrap()));
    // 9,000 small transactions.
    let mut beef = Beef::new();
    for i in 0..9_000u32 {
        let mut tx = Transaction::new();
        tx.add_input(one_input()).unwrap();
        tx.set_lock_time(i);
        tx.add_output(TransactionOutput::new(
            0,
            LockingScript::from_binary(&[0x51, 0x51]).unwrap(),
        ))
        .unwrap();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    shapes.push(("9,000 small transactions".into(), beef.to_binary().unwrap()));
    // One proven transaction under a BUMP of 16,384 leaves.
    let mut tx = Transaction::new();
    tx.add_input(one_input()).unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    let n = 16_384u64;
    let mut level0 = vec![MerklePathLeaf::new_txid(0, tx.txid())];
    for offset in 1..n {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&offset.to_le_bytes());
        h[31] = 0xab;
        level0.push(MerklePathLeaf::new(
            offset,
            MerkleHash::from_hex(&hex::encode(h)).unwrap(),
        ));
    }
    let mut path = vec![level0];
    for _ in 1..n.trailing_zeros() {
        path.push(vec![]);
    }
    let mut beef = Beef::new();
    let index = beef.merge_bump(MerklePath::new(900_000, path).unwrap());
    beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    shapes.push(("a BUMP of 16,384 leaves".into(), beef.to_binary().unwrap()));
    // 50,000 transactions with no input and no output.
    let entries: Vec<Vec<u8>> = (0..50_000u32)
        .map(|i| {
            let mut entry = vec![0u8];
            entry.extend_from_slice(&1u32.to_le_bytes());
            entry.extend_from_slice(&[0, 0]);
            entry.extend_from_slice(&i.to_le_bytes());
            entry
        })
        .collect();
    shapes.push(("50,000 empty transactions".into(), written(&[], &entries)));
    // A BUMP of 64 levels, its one proven leaf at offset 0 and every
    // sibling a duplicate.
    let raw = tx.to_binary();
    let mut bump = to_var_int(0);
    bump.push(64);
    bump.extend_from_slice(&[2, 0, 2]);
    bump.extend_from_slice(&sha256d(&raw));
    bump.extend_from_slice(&[1, 1]);
    for _ in 1..64 {
        bump.extend_from_slice(&[1, 1, 1]);
    }
    let mut entry = vec![1u8, 0];
    entry.extend_from_slice(&raw);
    shapes.push((
        "a BUMP of 64 levels of duplicates".into(),
        written(&[bump], &[entry]),
    ));
    shapes
}

#[test]
fn the_widest_payments_within_the_figure_are_read_under_the_parse_budget() {
    let budget = BeefParseBudget::per_element_overhead_multiple(PAYMENT_PARSE_OVERHEAD_MULTIPLE);
    for (name, bytes) in shapes() {
        assert!(
            bytes.len() <= DEFAULT_PAYMENT_BYTES_LIMIT,
            "{name}: {} bytes",
            bytes.len()
        );
        assert!(
            Beef::from_binary(&bytes).is_ok(),
            "{name}: the reader reads it"
        );
        assert!(
            Beef::from_binary_with_parse_budget(&bytes, &budget).is_ok(),
            "{name}: within the budget"
        );
        let reference = Transaction::from_beef_subject(&bytes, None).unwrap().id();
        assert_eq!(payment_subject_txid(&bytes), Ok(reference), "{name}");
    }
}

/// The multiple carries headroom above the worst shape bsv-rs's reader
/// accepts (68, bsv-rs 0.9.5's stated figure on any target), and a parse of a payment at the door's figure under it holds
/// under half of a Worker isolate's memory (128 MB, "Memory per isolate",
/// https://developers.cloudflare.com/workers/platform/limits/):
/// 614,400 × 96 = 58,982,400 bytes, under 64,000,000.
#[test]
fn the_multiple_carries_headroom_and_holds_under_half_an_isolate() {
    assert_eq!(PAYMENT_PARSE_OVERHEAD_MULTIPLE, 96);
    // bsv-rs 0.9.5's stated figure: the least multiple that admits every
    // element its reader admits, on any target (its rustdoc of
    // `BeefParseBudget::per_element_overhead_multiple`).
    const BSV_RS_ANY_TARGET: u64 = 68;
    const _: () = assert!(PAYMENT_PARSE_OVERHEAD_MULTIPLE >= BSV_RS_ANY_TARGET);
    let source = include_str!("../src/brc29.rs");
    let doc = &source[..source
        .find("pub const PAYMENT_PARSE_OVERHEAD_MULTIPLE")
        .unwrap()];
    let doc = &doc[doc.rfind("\n\n").unwrap()..];
    for stated in ["bsv-rs 0.9.5", "68", "every element"] {
        assert!(doc.contains(stated), "the constant's doc states {stated}");
    }
    let held = DEFAULT_PAYMENT_BYTES_LIMIT as u64 * PAYMENT_PARSE_OVERHEAD_MULTIPLE;
    assert_eq!(held, 58_982_400);
    assert!(held < 128_000_000 / 2);
}
