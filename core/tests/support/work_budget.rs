// Adapted from the L2-budget scratch harness: the work budget on the core's
// payment path. Phantom outpoints, throwaway keys, nothing broadcast.
use std::collections::HashMap;
use std::sync::Arc;

use bsv_middleware_core::brc29::expected_locking_script;
use bsv_middleware_core::{
    verify_brc29_payment_verified, LookupFn, MerkleRoot, PaymentFault, PaymentVerdict,
    VerifiedPayment,
};
use bsv_sdk::primitives::bsv::sighash::{
    build_sighash_preimage_original, SighashParams, TxInput, TxOutput, TxSighashCache, SIGHASH_ALL,
    SIGHASH_CHRONICLE, SIGHASH_FORKID,
};
use bsv_sdk::primitives::bsv::tx_signature::TransactionSignature;
use bsv_sdk::primitives::{sha256d, to_hex, PrivateKey, Writer};
use bsv_sdk::script::Script;
use serde_json::Value;

const VECTORS: &str = include_str!("../../conformance/brc29-payment-vectors.json");

#[derive(Clone)]
struct Payment {
    server_key: String,
    sender: String,
    prefix: String,
    suffix: String,
    beef: Vec<u8>,
    output_index: usize,
    required: u64,
    roots: HashMap<u32, String>,
}

async fn run(
    p: &Payment,
    limit: Option<u64>,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
    verify_brc29_payment_verified(
        &p.server_key,
        &p.sender,
        &p.prefix,
        &p.suffix,
        &p.beef,
        p.output_index,
        p.required,
        Some(&service),
        limit,
    )
    .await
}

async fn verifies(p: &Payment, limit: Option<u64>) -> bool {
    matches!(run(p, limit).await, Ok(Ok(_)))
}

/// The smallest work limit that still answers Verified (None must verify).
async fn smallest_limit(p: &Payment) -> u64 {
    assert!(verifies(p, None).await, "verifies unbounded");
    if verifies(p, Some(0)).await {
        return 0;
    }
    let mut hi = 1u64;
    while !verifies(p, Some(hi)).await {
        hi *= 2;
        assert!(hi < 1 << 50);
    }
    let mut lo = hi / 2;
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if verifies(p, Some(mid)).await {
            hi = mid
        } else {
            lo = mid
        }
    }
    hi
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap()
}

fn vector_payment(case: &Value) -> Payment {
    let lookup = &case["header_service"]["lookup"];
    let mut roots = HashMap::new();
    if !lookup.is_null() && s(lookup, "answer") == "root" {
        roots.insert(
            lookup["height"].as_u64().unwrap() as u32,
            s(lookup, "merkle_root").to_string(),
        );
    }
    Payment {
        server_key: s(case, "server_private_key").into(),
        sender: s(case, "sender_identity_key").into(),
        prefix: s(case, "derivation_prefix").into(),
        suffix: s(case, "derivation_suffix").into(),
        beef: hex::decode(s(&case["transaction"], "beef_hex")).unwrap(),
        output_index: case["output_index"].as_u64().unwrap() as usize,
        required: case["required_satoshis"].as_u64().unwrap(),
        roots,
    }
}

/// The keys and derivation of the `exact-amount` vector (the derived script is theirs).
fn derivation() -> (String, String, String, String, Vec<u8>) {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    let case = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| s(c, "name") == "exact-amount")
        .unwrap();
    let script = expected_locking_script(
        s(case, "server_private_key"),
        s(case, "sender_identity_key"),
        s(case, "derivation_prefix"),
        s(case, "derivation_suffix"),
    )
    .unwrap();
    (
        s(case, "server_private_key").into(),
        s(case, "sender_identity_key").into(),
        s(case, "derivation_prefix").into(),
        s(case, "derivation_suffix").into(),
        hex::decode(script).unwrap(),
    )
}

fn p2pkh(pubkey: &[u8]) -> Vec<u8> {
    let mut lock = Script::new();
    lock.write_opcode(0x76)
        .write_opcode(0xa9)
        .write_bin(&bsv_sdk::primitives::hash160(pubkey))
        .write_opcode(0x88)
        .write_opcode(0xac);
    lock.to_binary()
}

fn serialize(
    version: i32,
    inputs: &[TxInput],
    unlocks: &[Vec<u8>],
    outputs: &[TxOutput],
    locktime: u32,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_i32_le(version).write_var_int(inputs.len() as u64);
    for (i, input) in inputs.iter().enumerate() {
        w.write_bytes(&input.txid)
            .write_u32_le(input.output_index)
            .write_var_bytes(&unlocks[i])
            .write_u32_le(input.sequence);
    }
    w.write_var_int(outputs.len() as u64);
    for out in outputs {
        w.write_u64_le(out.satoshis).write_var_bytes(&out.script);
    }
    w.write_u32_le(locktime);
    w.into_bytes()
}

/// A proven parent with `k` P2PKH outputs at the root of `hops` unproven
/// transactions, each spending all `k` outputs of the one before (FORKID
/// signatures, the wallet's), the last paying output 0 to the derived script.
fn honest(k: usize, hops: usize) -> Payment {
    honest_with_lock(k, hops, 0)
}

fn honest_with_lock(k: usize, hops: usize, locktime: u32) -> Payment {
    const REQUIRED: u64 = 1000;
    let (server_key, sender, prefix, suffix, derived) = derivation();
    let key = PrivateKey::from_hex(&format!("{:064x}", 7)).unwrap();
    let pubkey = key.public_key().to_compressed();
    let lock = p2pkh(&pubkey);
    let scope = SIGHASH_ALL | SIGHASH_FORKID;
    // The proven parent: one phantom input, k P2PKH outputs of 1000 + k sats.
    let parent_outputs: Vec<TxOutput> = (0..k)
        .map(|_| TxOutput {
            satoshis: 100_000,
            script: lock.clone(),
        })
        .collect();
    let parent = serialize(
        2,
        &[TxInput {
            txid: [0xaa; 32],
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![]],
        &parent_outputs,
        0,
    );
    let root = sha256d(&parent);
    let mut prev_txid = root;
    let mut prev_outputs = parent_outputs;
    let mut unproven = Vec::new();
    for hop in 0..hops {
        let last = hop + 1 == hops;
        let inputs: Vec<TxInput> = (0..prev_outputs.len())
            .map(|i| TxInput {
                txid: prev_txid,
                output_index: i as u32,
                script: vec![],
                sequence: if locktime == 0 { u32::MAX } else { 0xfffffffe },
            })
            .collect();
        let outputs: Vec<TxOutput> = if last {
            vec![
                TxOutput {
                    satoshis: REQUIRED,
                    script: derived.clone(),
                },
                TxOutput {
                    satoshis: 1,
                    script: lock.clone(),
                },
            ]
        } else {
            (0..k)
                .map(|_| TxOutput {
                    satoshis: 100_000 - 1 - hop as u64,
                    script: lock.clone(),
                })
                .collect()
        };
        let cache = Arc::new(TxSighashCache::new(
            2,
            inputs.clone(),
            outputs.clone(),
            locktime,
        ));
        let unlocks: Vec<Vec<u8>> = (0..inputs.len())
            .map(|i| {
                let digest =
                    cache.sighash_dispatched_for_signing(i, &lock, prev_outputs[i].satoshis, scope);
                let sig = TransactionSignature::new(key.sign(&digest).unwrap(), scope)
                    .to_checksig_format();
                let mut u = Script::new();
                u.write_bin(&sig).write_bin(&pubkey);
                u.to_binary()
            })
            .collect();
        let raw = serialize(2, &inputs, &unlocks, &outputs, locktime);
        prev_txid = sha256d(&raw);
        prev_outputs = outputs;
        unproven.push(raw);
    }
    let beef = beef(&parent, &unproven, 800_000, &root);
    let mut shown = root;
    shown.reverse();
    Payment {
        server_key,
        sender,
        prefix,
        suffix,
        beef,
        output_index: 0,
        required: REQUIRED,
        roots: HashMap::from([(800_000, to_hex(&shown))]),
    }
}

fn beef(parent: &[u8], unproven: &[Vec<u8>], height: u64, root: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u32_le(0xefbe_0002)
        .write_var_int(1)
        .write_var_int(height)
        .write_bytes(&[1, 1, 0, 2])
        .write_bytes(root)
        .write_var_int(1 + unproven.len() as u64)
        .write_bytes(&[1, 0])
        .write_bytes(parent);
    for raw in unproven {
        w.write_u8(0).write_bytes(raw);
    }
    w.into_bytes()
}

/// The 0.4.5 witness body (`tests/script_work_budget.rs`): one input, `n`
/// original-digest checks over a 1 MB subject; here output 0 pays the derived
/// script for the quoted amount so the body is a payment in every other respect.
fn hostile(n: usize) -> (Payment, u64) {
    const REQUIRED: u64 = 1000;
    let (server_key, sender, prefix, suffix, derived) = derivation();
    let scope = SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE;
    let key = PrivateKey::from_hex(&format!("{:064x}", 42)).unwrap();
    let pubkey = key.public_key().to_compressed();
    let mut lock = Script::new();
    for _ in 0..n {
        lock.write_opcode(0x76)
            .write_bin(&pubkey)
            .write_opcode(0xad);
    }
    lock.write_opcode(0x75).write_opcode(0x51);
    let locking = lock.to_binary();
    let parent = serialize(
        2,
        &[TxInput {
            txid: [0xaa; 32],
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![]],
        &[TxOutput {
            satoshis: REQUIRED + 100,
            script: locking.clone(),
        }],
        0,
    );
    let root = sha256d(&parent);
    let inputs = vec![TxInput {
        txid: root,
        output_index: 0,
        script: vec![],
        sequence: u32::MAX,
    }];
    let outputs = vec![
        TxOutput {
            satoshis: REQUIRED,
            script: derived,
        },
        TxOutput {
            satoshis: 1,
            script: vec![0; 1_000_000 - 64],
        },
    ];
    let params = SighashParams {
        version: 2,
        inputs: &inputs,
        outputs: &outputs,
        locktime: 0,
        input_index: 0,
        subscript: &locking,
        satoshis: REQUIRED + 100,
        scope,
    };
    let work =
        (build_sighash_preimage_original(&params).len() as u64 + 32) * n as u64 + 3 * n as u64 + 3;
    let cache = TxSighashCache::new(2, inputs.clone(), outputs.clone(), 0);
    let digest = cache.sighash_dispatched_for_signing(0, &locking, REQUIRED + 100, scope);
    let sig = TransactionSignature::new(key.sign(&digest).unwrap(), scope).to_checksig_format();
    let mut unlock = Script::new();
    unlock.write_bin(&sig);
    let raw = serialize(2, &inputs, &[unlock.to_binary()], &outputs, 0);
    let beef = beef(&parent, &[raw], 800_000, &root);
    let mut shown = root;
    shown.reverse();
    (
        Payment {
            server_key,
            sender,
            prefix,
            suffix,
            beef,
            output_index: 0,
            required: REQUIRED,
            roots: HashMap::from([(800_000, to_hex(&shown))]),
        },
        work,
    )
}

#[tokio::test]
async fn vectors_keep_their_words_with_default_and_fleet_budget() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        if s(case, "stage") == "config" {
            continue;
        }
        let p = vector_payment(case);
        for limit in [None, Some(1_000_000)] {
            let word = match run(&p, limit).await.unwrap() {
                Ok(_) => "Verified",
                Err(ref word) => word.word(),
            };
            assert_eq!(word, s(&case["expected"], "word"));
        }
    }
}

#[tokio::test]
async fn honest_p2pkh_verifies_at_490_and_declines_at_489() {
    let p = honest(1, 1);
    assert_eq!(smallest_limit(&p).await, 490);
    assert!(verifies(&p, Some(490)).await);
    let refused = run(&p, Some(489)).await.unwrap().unwrap_err();
    assert!(!refused.is_server_side_unverifiable());
    assert!(refused.to_string().contains("work resource bound"));
}

/// [`run`] at a door that names the most it reads of a payment.
async fn run_reading(
    p: &Payment,
    limit: Option<u64>,
    payment_bytes_limit: Option<usize>,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
    bsv_middleware_core::verify_brc29_payment_stream_with_limits(
        &p.server_key,
        &p.sender,
        &p.prefix,
        &p.suffix,
        &mut bsv_middleware_core::SliceSource::new(&p.beef),
        p.output_index,
        p.required,
        Some(&service),
        limit,
        None,
        payment_bytes_limit,
    )
    .await
}

/// The hostile body is longer than the default figure (its subject alone
/// is a megabyte): the default does not read it, and a door that names a
/// figure above it reads it to the work decline.
#[tokio::test]
async fn hostile_body_declines_at_one_million() {
    let (p, _) = hostile(10_000);
    assert!(p.beef.len() > bsv_middleware_core::DEFAULT_PAYMENT_BYTES_LIMIT);
    assert!(run(&p, Some(1_000_000))
        .await
        .unwrap()
        .unwrap_err()
        .is_size_decline());
    let figure = Some(2 * 1024 * 1024);
    let mut best = std::time::Duration::MAX;
    for _ in 0..3 {
        let start = std::time::Instant::now();
        let word = run_reading(&p, Some(1_000_000), figure)
            .await
            .unwrap()
            .unwrap_err();
        best = best.min(start.elapsed());
        assert!(!word.is_server_side_unverifiable());
        let reason = word.to_string();
        assert!(
            reason.contains("work resource bound") && reason.contains("work_spent: Some(4)"),
            "{reason}"
        );
    }
    println!(
        "HOSTILE bytes={} limit=1000000 decline_ms_best_of_3={:.3}",
        p.beef.len(),
        best.as_secs_f64() * 1000.0
    );
    // Timing is measured in release on the reporting host, not asserted on shared CI.
}

#[tokio::test]
#[ignore = "release control: 10,000 original-digest checks take minutes"]
async fn hostile_body_default_has_no_budget_and_verifies() {
    let (p, _) = hostile(10_000);
    let figure = Some(2 * 1024 * 1024);
    assert!(matches!(run_reading(&p, None, figure).await, Ok(Ok(_))));
}

struct TipService<'a> {
    payment: &'a Payment,
    tip: Option<bsv_middleware_core::ChainTip>,
}
impl bsv_middleware_core::HeaderService for TipService<'_> {
    async fn merkle_root(
        &self,
        height: u32,
    ) -> Result<Option<MerkleRoot>, bsv_middleware_core::ServiceError> {
        Ok(self
            .payment
            .roots
            .get(&height)
            .cloned()
            .map(MerkleRoot::new))
    }
    async fn mining_tip(
        &self,
    ) -> Result<Option<bsv_middleware_core::ChainTip>, bsv_middleware_core::ServiceError> {
        Ok(self.tip)
    }
}

async fn refusal(
    p: &Payment,
    tip: Option<bsv_middleware_core::ChainTip>,
    name: &str,
    server: bool,
) {
    let service = TipService { payment: p, tip };
    let word = bsv_middleware_core::verify_brc29_payment_verified(
        &p.server_key,
        &p.sender,
        &p.prefix,
        &p.suffix,
        &p.beef,
        0,
        p.required,
        Some(&service),
        None,
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(word.to_string().contains(name), "{name}: {word}");
    assert_eq!(word.is_server_side_unverifiable(), server, "{word}");
}

#[tokio::test]
async fn mining_refusals_reach_the_correct_class() {
    use bsv_middleware_core::ChainTip;
    let tip = Some(ChainTip {
        height: 800_050,
        median_time_past: 1_700_000_000,
        genesis_height: 620_538,
        csv_height: 419_328,
        next_block_time: None,
    });
    let mut p = honest(1, 1);
    let derived = derivation().4;
    let ordinary = TxInput {
        txid: [0xaa; 32],
        output_index: 0,
        script: vec![],
        sequence: u32::MAX,
    };
    let null = TxInput {
        txid: [0; 32],
        output_index: u32::MAX,
        script: vec![],
        sequence: u32::MAX,
    };
    let output = TxOutput {
        satoshis: 1000,
        script: derived.clone(),
    };
    let parent = serialize(
        2,
        std::slice::from_ref(&ordinary),
        &[vec![]],
        std::slice::from_ref(&output),
        0,
    );
    let root = sha256d(&parent);
    let spending = TxInput {
        txid: root,
        output_index: 0,
        script: vec![],
        sequence: u32::MAX,
    };
    let mut shaped = |inputs: &[TxInput], outputs: &[TxOutput], locktime| {
        let raw = serialize(2, inputs, &vec![vec![]; inputs.len()], outputs, locktime);
        p.beef = beef(&parent, &[raw], 800_000, &root);
        p.roots = HashMap::from([(800_000, {
            let mut shown = root;
            shown.reverse();
            to_hex(&shown)
        })]);
        p.clone()
    };
    refusal(
        &shaped(
            std::slice::from_ref(&null),
            std::slice::from_ref(&output),
            0,
        ),
        tip,
        "UnprovenCoinbase",
        false,
    )
    .await;
    refusal(
        &shaped(&[spending.clone(), null], std::slice::from_ref(&output), 0),
        tip,
        "NullOutpoint",
        false,
    )
    .await;
    refusal(
        &shaped(
            &[spending.clone(), spending.clone()],
            std::slice::from_ref(&output),
            0,
        ),
        tip,
        "DuplicateInput",
        false,
    )
    .await;
    refusal(
        &shaped(
            std::slice::from_ref(&spending),
            &[TxOutput {
                satoshis: 2_100_000_000_000_001,
                script: derived.clone(),
            }],
            0,
        ),
        tip,
        "ValueOutOfRange",
        false,
    )
    .await;
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([1; 20]);
    p2sh.push(0x87);
    refusal(
        &shaped(
            std::slice::from_ref(&spending),
            &[TxOutput {
                satoshis: 1000,
                script: p2sh,
            }],
            0,
        ),
        tip,
        "P2shOutput",
        false,
    )
    .await;
    let mut locked = spending.clone();
    locked.sequence = 0;
    let time_locked = shaped(
        std::slice::from_ref(&locked),
        std::slice::from_ref(&output),
        800_051,
    );
    refusal(&time_locked, tip, "NonFinal", false).await;
    refusal(&time_locked, None, "Finality", true).await;
    let coinbase = serialize(
        2,
        &[TxInput {
            txid: [0; 32],
            output_index: u32::MAX,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![1, 1]],
        std::slice::from_ref(&output),
        0,
    );
    let root = sha256d(&coinbase);
    let subject = serialize(
        2,
        &[TxInput {
            txid: root,
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![]],
        std::slice::from_ref(&output),
        0,
    );
    p.beef = beef(&coinbase, &[subject], 800_000, &root);
    p.roots = HashMap::from([(800_000, {
        let mut shown = root;
        shown.reverse();
        to_hex(&shown)
    })]);
    refusal(&p, tip, "PrematureCoinbase", false).await;
    refusal(&p, None, "CoinbaseMaturity", true).await;
    // Each proven output is in MoneyRange; spending both makes the input total exceed it.
    let rich = TxOutput {
        satoshis: 2_100_000_000_000_000,
        script: vec![0x51],
    };
    let parent = serialize(
        2,
        &[ordinary],
        &[vec![]],
        &[
            rich.clone(),
            TxOutput {
                satoshis: 0,
                script: vec![0x51],
            },
        ],
        0,
    );
    let root = sha256d(&parent);
    let second = serialize(
        2,
        &[TxInput {
            txid: [0xbb; 32],
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![]],
        &[rich],
        0,
    );
    let second_root = sha256d(&second);
    let subject = serialize(
        2,
        &[
            TxInput {
                txid: root,
                output_index: 0,
                script: vec![],
                sequence: u32::MAX,
            },
            TxInput {
                txid: second_root,
                output_index: 0,
                script: vec![],
                sequence: u32::MAX,
            },
        ],
        &[vec![], vec![]],
        &[output],
        0,
    );
    // Two one-leaf BUMPs, two proven parents, one subject.
    let mut w = Writer::new();
    w.write_u32_le(0xefbe_0002).write_var_int(2);
    for r in [root, second_root] {
        w.write_var_int(800_000)
            .write_bytes(&[1, 1, 0, 2])
            .write_bytes(&r);
    }
    w.write_var_int(3)
        .write_bytes(&[1, 0])
        .write_bytes(&parent)
        .write_bytes(&[1, 1])
        .write_bytes(&second)
        .write_u8(0)
        .write_bytes(&subject);
    p.beef = w.into_bytes();
    refusal(&p, tip, "InputValueOutOfRange", false).await;
}

#[tokio::test]
async fn twelve_ancestors_tip_call_counts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counting<'a> {
        inner: TipService<'a>,
        calls: AtomicUsize,
    }
    impl bsv_middleware_core::HeaderService for Counting<'_> {
        async fn merkle_root(
            &self,
            height: u32,
        ) -> Result<Option<MerkleRoot>, bsv_middleware_core::ServiceError> {
            bsv_middleware_core::HeaderService::merkle_root(&self.inner, height).await
        }
        async fn mining_tip(
            &self,
        ) -> Result<Option<bsv_middleware_core::ChainTip>, bsv_middleware_core::ServiceError>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.inner.tip)
        }
    }
    for locktime in [0, 800_000] {
        let p = honest_with_lock(1, 12, locktime);
        let service = Counting {
            inner: TipService {
                payment: &p,
                tip: Some(bsv_middleware_core::ChainTip {
                    height: 800_100,
                    median_time_past: 1_700_000_000,
                    genesis_height: 620_538,
                    csv_height: 419_328,
                    next_block_time: None,
                }),
            },
            calls: AtomicUsize::new(0),
        };
        assert!(verify_brc29_payment_verified(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
            Some(&service),
            None
        )
        .await
        .unwrap()
        .is_ok());
        let calls = service.calls.load(Ordering::SeqCst);
        println!("12 unproven ancestors, locktime={locktime}: tip fetches={calls}");
        assert_eq!(calls, usize::from(locktime != 0));
    }
}

/// A payment whose one unproven input spends a lock that builds an element
/// of `element` bytes (`OP_0 <element> OP_NUM2BIN`) and duplicates it
/// (`OP_DUP OP_2DROP OP_1`): `2 * element` bytes on one stack at its peak,
/// then success. The shape of bsv-rs's `transaction_verify_memory_decline_m1118b`,
/// its element built by the lock so the BEEF stays small.
fn duplicating(element: u32) -> Payment {
    const REQUIRED: u64 = 1000;
    let (server_key, sender, prefix, suffix, derived) = derivation();
    let mut lock = Script::new();
    lock.write_opcode(0x00)
        .write_number(i64::from(element))
        .write_opcode(0x80)
        .write_opcode(0x76)
        .write_opcode(0x6d)
        .write_opcode(0x51);
    let locking = lock.to_binary();
    let parent = serialize(
        2,
        &[TxInput {
            txid: [0xaa; 32],
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![]],
        &[TxOutput {
            satoshis: REQUIRED + 100,
            script: locking,
        }],
        0,
    );
    let root = sha256d(&parent);
    let raw = serialize(
        2,
        &[TxInput {
            txid: root,
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![]],
        &[TxOutput {
            satoshis: REQUIRED,
            script: derived,
        }],
        0,
    );
    let mut shown = root;
    shown.reverse();
    Payment {
        server_key,
        sender,
        prefix,
        suffix,
        beef: beef(&parent, &[raw], 800_000, &root),
        output_index: 0,
        required: REQUIRED,
        roots: HashMap::from([(800_000, to_hex(&shown))]),
    }
}

/// Peak `2 * 500_001 = 1_000_002` bytes: past the default by two.
const OVER_THE_DEFAULT: u32 = 500_001;

async fn run_with_memory(
    p: &Payment,
    memory_limit: Option<usize>,
) -> Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault> {
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
    bsv_middleware_core::verify_brc29_payment_stream_with_memory_limit(
        &p.server_key,
        &p.sender,
        &p.prefix,
        &p.suffix,
        &mut bsv_middleware_core::SliceSource::new(&p.beef),
        p.output_index,
        p.required,
        Some(&service),
        None,
        memory_limit,
    )
    .await
}

fn assert_memory_decline(word: &PaymentVerdict) {
    assert!(
        matches!(
            word,
            PaymentVerdict::Unverifiable {
                reason: bsv_middleware_core::UnverifiableReason::MemoryNotJudged {
                    input: Some(0),
                    budget: 1_000_000,
                    attempted: 1_000_002,
                    ..
                }
            }
        ),
        "{word:?}"
    );
    assert!(word.is_memory_decline(), "{word:?}");
    assert!(!word.is_server_side_unverifiable(), "{word:?}");
    let reason = word.to_string();
    assert!(
        reason.contains(
            "Not judged: this host declined memory for the script of input 0 of transaction "
        ) && reason.contains("This host's memory bound is 1000000 bytes per stack"),
        "{reason}"
    );
}

/// The decline's one description, word for word, with this door's values.
fn not_judged_description(txid: &str, input: u32, budget: u64) -> String {
    format!(
        "Not judged: this host declined memory for the script of input {input} of transaction {txid}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is {budget} bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins."
    )
}

/// The typed reason of a memory decline: the transaction whose script was
/// running and its input, from the payer's bytes; the resource; the budget
/// in force; and the way out in its text.
fn assert_not_judged(
    word: &PaymentVerdict,
    txid: &str,
    resource: &str,
    budget: u64,
    attempted: u64,
) {
    let PaymentVerdict::Unverifiable {
        reason:
            bsv_middleware_core::UnverifiableReason::MemoryNotJudged {
                txid: t,
                input,
                resource: r,
                budget: b,
                attempted: a,
                ..
            },
    } = word
    else {
        panic!("{resource}: {word:?}");
    };
    assert_eq!(
        (t.as_str(), *input, r.as_str(), *b, *a),
        (txid, Some(1), resource, budget, attempted),
        "{resource}"
    );
    assert!(word.is_memory_decline() && word.is_refused(), "{resource}");
    assert!(!word.is_server_side_unverifiable(), "{resource}");
    let PaymentVerdict::Unverifiable { reason } = word else {
        unreachable!()
    };
    assert_eq!(
        reason.to_string(),
        not_judged_description(txid, 1, budget),
        "{resource}"
    );
}

#[test]
fn the_default_stack_memory_limit_is_one_million_bytes() {
    assert_eq!(bsv_middleware_core::DEFAULT_STACK_MEMORY_LIMIT, 1_000_000);
}

#[tokio::test]
async fn a_spend_past_the_default_memory_budget_is_declined_by_every_door() {
    let p = duplicating(OVER_THE_DEFAULT);
    // The existing slice doors, unchanged signatures, the work limit unset or set.
    for work_limit in [None, Some(u64::MAX)] {
        assert_memory_decline(&run(&p, work_limit).await.unwrap().unwrap_err());
    }
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
    assert_memory_decline(
        &bsv_middleware_core::verify_brc29_payment(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
            Some(&service),
            None,
        )
        .await
        .unwrap(),
    );
    // The new door given `None` holds every script to the default, not to
    // bsv-rs's 32,000,000.
    assert_memory_decline(&run_with_memory(&p, None).await.unwrap().unwrap_err());
    assert_memory_decline(
        &run_with_memory(&p, Some(bsv_middleware_core::DEFAULT_STACK_MEMORY_LIMIT))
            .await
            .unwrap()
            .unwrap_err(),
    );
}

#[tokio::test]
async fn a_spend_at_the_default_memory_budget_verifies() {
    // Peak 1,000,000 bytes: at the budget, not past it.
    let p = duplicating(500_000);
    assert!(verifies(&p, None).await);
}

#[tokio::test]
async fn a_budget_the_host_names_larger_admits_the_same_spend() {
    let p = duplicating(OVER_THE_DEFAULT);
    for limit in [1_000_002, 8_000_000, 32_000_000] {
        let verified = run_with_memory(&p, Some(limit)).await.unwrap().unwrap();
        assert_eq!(verified.satoshis, p.required);
    }
    let word = run_with_memory(&p, Some(1_000_001))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(
            word,
            PaymentVerdict::Unverifiable {
                reason: bsv_middleware_core::UnverifiableReason::MemoryNotJudged {
                    budget: 1_000_001,
                    ..
                }
            }
        ),
        "{word}"
    );
}

#[tokio::test]
async fn vectors_keep_their_words_under_the_named_memory_budget() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        if s(case, "stage") == "config" {
            continue;
        }
        let p = vector_payment(case);
        for limit in [None, Some(8_000_000), Some(32_000_000)] {
            let word = match run_with_memory(&p, limit).await.unwrap() {
                Ok(_) => "Verified",
                Err(ref word) => word.word(),
            };
            assert_eq!(word, s(&case["expected"], "word"), "{}", s(case, "name"));
        }
    }
}

/// The locks of the three memory resources, each past the default budget by
/// a byte or two, and of a script that judges false. `Stack`: one element of
/// 500,001 bytes and its copy (1,000,002 on the main stack). `AltStack`: two
/// such elements moved to the alt stack (1,000,002 there, the main stack
/// never above 500,001). `ElementSize`: one element of 1,000,001 bytes,
/// declined before it is built. `false`: `OP_0`, a script that runs and
/// judges false.
fn memory_lock(resource: &str) -> (Vec<u8>, u64) {
    let mut lock = Script::new();
    let attempted = match resource {
        "Stack" => {
            lock.write_opcode(0x00)
                .write_number(500_001)
                .write_opcode(0x80)
                .write_opcode(0x76)
                .write_opcode(0x6d);
            1_000_002
        }
        "AltStack" => {
            for _ in 0..2 {
                lock.write_opcode(0x00)
                    .write_number(500_001)
                    .write_opcode(0x80)
                    .write_opcode(0x6b);
            }
            1_000_002
        }
        "ElementSize" => {
            lock.write_opcode(0x00)
                .write_number(1_000_001)
                .write_opcode(0x80)
                .write_opcode(0x75);
            1_000_001
        }
        "false" => {
            lock.write_opcode(0x00);
            return (lock.to_binary(), 0);
        }
        other => panic!("{other}"),
    };
    lock.write_opcode(0x51);
    (lock.to_binary(), attempted)
}

/// A payment whose unproven transaction `T` spends two outputs of a proven
/// parent: input 0 an `OP_1` lock, input 1 `lock`. With `ancestor`, `T` is
/// an unproven ancestor and the subject spends its output 0; without, `T` is
/// the subject. Returns the payment and `T`'s txid in display hex, hashed
/// here from the payer's bytes.
fn declining(lock: Vec<u8>, ancestor: bool) -> (Payment, String) {
    const REQUIRED: u64 = 1000;
    let (server_key, sender, prefix, suffix, derived) = derivation();
    let parent = serialize(
        2,
        &[TxInput {
            txid: [0xaa; 32],
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        }],
        &[vec![]],
        &[
            TxOutput {
                satoshis: REQUIRED + 100,
                script: vec![0x51],
            },
            TxOutput {
                satoshis: REQUIRED + 100,
                script: lock,
            },
        ],
        0,
    );
    let root = sha256d(&parent);
    let spend = |vout| TxInput {
        txid: root,
        output_index: vout,
        script: vec![],
        sequence: u32::MAX,
    };
    let t_out = if ancestor {
        TxOutput {
            satoshis: REQUIRED + 50,
            script: vec![0x51],
        }
    } else {
        TxOutput {
            satoshis: REQUIRED,
            script: derived.clone(),
        }
    };
    let t = serialize(2, &[spend(0), spend(1)], &[vec![], vec![]], &[t_out], 0);
    let t_id = sha256d(&t);
    let mut unproven = vec![t];
    if ancestor {
        unproven.push(serialize(
            2,
            &[TxInput {
                txid: t_id,
                output_index: 0,
                script: vec![],
                sequence: u32::MAX,
            }],
            &[vec![]],
            &[TxOutput {
                satoshis: REQUIRED,
                script: derived,
            }],
            0,
        ));
    }
    let (mut shown, mut t_shown) = (root, t_id);
    shown.reverse();
    t_shown.reverse();
    (
        Payment {
            server_key,
            sender,
            prefix,
            suffix,
            beef: beef(&parent, &unproven, 800_000, &root),
            output_index: 0,
            required: REQUIRED,
            roots: HashMap::from([(800_000, to_hex(&shown))]),
        },
        to_hex(&t_shown),
    )
}

/// The three memory resources, each as the subject and as an ancestor.
fn memory_declines() -> Vec<(String, Payment, String, u64)> {
    let mut cases = Vec::new();
    for resource in ["Stack", "AltStack", "ElementSize"] {
        for ancestor in [false, true] {
            let (lock, attempted) = memory_lock(resource);
            let (p, txid) = declining(lock, ancestor);
            cases.push((resource.to_string(), p, txid, attempted));
        }
    }
    cases
}

#[tokio::test]
async fn each_memory_resource_is_not_judged_and_names_its_transaction_at_every_door() {
    for (resource, p, txid, attempted) in memory_declines() {
        let service = LookupFn(|height| {
            let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
            async move { Ok(answer) }
        });
        let words = [
            run(&p, None).await.unwrap().unwrap_err(),
            run(&p, Some(u64::MAX)).await.unwrap().unwrap_err(),
            run_with_memory(&p, None).await.unwrap().unwrap_err(),
            bsv_middleware_core::verify_brc29_payment(
                &p.server_key,
                &p.sender,
                &p.prefix,
                &p.suffix,
                &p.beef,
                p.output_index,
                p.required,
                Some(&service),
                None,
            )
            .await
            .unwrap(),
        ];
        for word in &words {
            assert_not_judged(word, &txid, &resource, 1_000_000, attempted);
        }
        // The budget in force is the one the host names.
        let word = run_with_memory(&p, Some(999_999))
            .await
            .unwrap()
            .unwrap_err();
        assert_not_judged(&word, &txid, &resource, 999_999, attempted);
        // A budget that admits it runs the same spend to its proof.
        assert!(
            run_with_memory(&p, Some(1_000_002)).await.unwrap().is_ok(),
            "{resource}"
        );
    }
}

#[tokio::test]
async fn a_script_that_judges_false_stays_spend_refused() {
    for ancestor in [false, true] {
        let (lock, _) = memory_lock("false");
        let (p, txid) = declining(lock, ancestor);
        let word = run(&p, None).await.unwrap().unwrap_err();
        assert!(!word.is_memory_decline(), "{word:?}");
        assert!(
            matches!(
                &word,
                PaymentVerdict::Unverifiable {
                    reason: bsv_middleware_core::UnverifiableReason::SpendRefused {
                        txid: t,
                        input: Some(1),
                        ..
                    }
                } if *t == txid
            ),
            "{word:?}"
        );
    }
}

// ─── The payment's bytes: at most DEFAULT_PAYMENT_BYTES_LIMIT ───────────

const LIMIT: usize = bsv_middleware_core::DEFAULT_PAYMENT_BYTES_LIMIT;

/// A payment of exactly `len` bytes: a proven parent whose output 0 is
/// `lock` and whose output 1 carries filler (a proven transaction's scripts
/// are never run), spent by the subject paying output 0 to the derived
/// script for the quote.
fn padded_with(lock: Vec<u8>, len: usize) -> Payment {
    const REQUIRED: u64 = 1000;
    let (server_key, sender, prefix, suffix, derived) = derivation();
    let build = |filler: usize| {
        let parent = serialize(
            2,
            &[TxInput {
                txid: [0xaa; 32],
                output_index: 0,
                script: vec![],
                sequence: u32::MAX,
            }],
            &[vec![]],
            &[
                TxOutput {
                    satoshis: REQUIRED + 100,
                    script: lock.clone(),
                },
                TxOutput {
                    satoshis: 0,
                    script: vec![0x6a; filler],
                },
            ],
            0,
        );
        let root = sha256d(&parent);
        let raw = serialize(
            2,
            &[TxInput {
                txid: root,
                output_index: 0,
                script: vec![],
                sequence: u32::MAX,
            }],
            &[vec![]],
            &[TxOutput {
                satoshis: REQUIRED,
                script: derived.clone(),
            }],
            0,
        );
        (beef(&parent, &[raw], 800_000, &root), root)
    };
    let (first, _) = build(len / 2);
    let filler = len / 2 + len - first.len();
    let (bytes, root) = build(filler);
    assert_eq!(
        bytes.len(),
        len,
        "the filler's length prefix kept its width"
    );
    let mut shown = root;
    shown.reverse();
    Payment {
        server_key,
        sender,
        prefix,
        suffix,
        beef: bytes,
        output_index: 0,
        required: REQUIRED,
        roots: HashMap::from([(800_000, to_hex(&shown))]),
    }
}

fn padded(len: usize) -> Payment {
    padded_with(vec![0x51], len)
}

/// A source over `bytes` handing out `first` bytes, then chunks of `then`,
/// that fails the test if it is pulled once it has handed out more than
/// `LIMIT` bytes: a door reads it no further than the limit plus one byte.
struct Strict<'a> {
    bytes: &'a [u8],
    first: usize,
    then: usize,
    given: usize,
}
impl<'a> Strict<'a> {
    fn new(bytes: &'a [u8], first: usize, then: usize) -> Self {
        Self {
            bytes,
            first,
            then,
            given: 0,
        }
    }
}
impl bsv_middleware_core::AsyncByteSource for Strict<'_> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        assert!(
            self.given <= LIMIT,
            "pulled again after {} bytes: past the limit plus one",
            self.given
        );
        if self.given == self.bytes.len() {
            return Ok(None);
        }
        let want = if self.given == 0 {
            self.first
        } else {
            self.then
        };
        let n = want.min(self.bytes.len() - self.given);
        let chunk = self.bytes[self.given..self.given + n].to_vec();
        self.given += n;
        Ok(Some(chunk))
    }
}

/// Every verifying door of the core, the source doors over `source`
/// (made fresh for each), each answer in the words.
async fn core_doors<S: bsv_middleware_core::AsyncByteSource>(
    p: &Payment,
    source: impl Fn() -> S,
) -> Vec<(&'static str, PaymentVerdict)> {
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
    let word = |answer: Result<Result<VerifiedPayment, PaymentVerdict>, PaymentFault>| match answer
        .unwrap()
    {
        Ok(v) => PaymentVerdict::Verified {
            satoshis: v.satoshis,
        },
        Err(word) => word,
    };
    let (k, s, pre, suf, b, i, r) = (
        p.server_key.as_str(),
        p.sender.as_str(),
        p.prefix.as_str(),
        p.suffix.as_str(),
        p.beef.as_slice(),
        p.output_index,
        p.required,
    );
    vec![
        (
            "verify_brc29_payment",
            bsv_middleware_core::verify_brc29_payment(
                k,
                s,
                pre,
                suf,
                b,
                i,
                r,
                Some(&service),
                None,
            )
            .await
            .unwrap(),
        ),
        (
            "verify_brc29_payment_verified",
            word(
                verify_brc29_payment_verified(k, s, pre, suf, b, i, r, Some(&service), None).await,
            ),
        ),
        (
            "verify_brc29_payment_verified(work)",
            word(
                verify_brc29_payment_verified(
                    k,
                    s,
                    pre,
                    suf,
                    b,
                    i,
                    r,
                    Some(&service),
                    Some(u64::MAX),
                )
                .await,
            ),
        ),
        (
            "verify_brc29_payment_stream",
            word(
                bsv_middleware_core::verify_brc29_payment_stream(
                    k,
                    s,
                    pre,
                    suf,
                    &mut source(),
                    i,
                    r,
                    Some(&service),
                    None,
                )
                .await,
            ),
        ),
        (
            "verify_brc29_payment_stream_with_memory_limit(None)",
            word(
                bsv_middleware_core::verify_brc29_payment_stream_with_memory_limit(
                    k,
                    s,
                    pre,
                    suf,
                    &mut source(),
                    i,
                    r,
                    Some(&service),
                    None,
                    None,
                )
                .await,
            ),
        ),
        (
            "verify_brc29_payment_stream_with_limits(None)",
            word(
                bsv_middleware_core::verify_brc29_payment_stream_with_limits(
                    k,
                    s,
                    pre,
                    suf,
                    &mut source(),
                    i,
                    r,
                    Some(&service),
                    None,
                    None,
                    None,
                )
                .await,
            ),
        ),
        (
            "verify_brc29_payment_structural_only",
            bsv_middleware_core::verify_brc29_payment_structural_only(k, s, pre, suf, b, i, r)
                .unwrap(),
        ),
        (
            "verify_payment_output",
            bsv_middleware_core::verify_payment_output(k, s, pre, suf, b, i, r).unwrap(),
        ),
    ]
}

/// The doors that take a slice: the payment's length is known there.
fn takes_a_slice(door: &str) -> bool {
    !door.starts_with("verify_brc29_payment_stream")
}

/// The decline's one sentence, word for word.
fn size_description(size: Option<u64>, budget: u64) -> String {
    let head = match size {
        Some(size) => format!(
            "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment"
        ),
        None => format!(
            "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment"
        ),
    };
    format!("{head}: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.")
}

fn assert_size_decline(door: &str, word: &PaymentVerdict, size: Option<u64>) {
    assert_eq!(
        word,
        &PaymentVerdict::Unverifiable {
            reason: bsv_middleware_core::UnverifiableReason::SizeNotJudged {
                size,
                budget: LIMIT as u64,
            }
        },
        "{door}"
    );
    assert!(word.is_size_decline() && word.is_refused(), "{door}");
    assert!(
        !word.is_memory_decline() && !word.is_server_side_unverifiable(),
        "{door}"
    );
    let PaymentVerdict::Unverifiable { reason } = word else {
        unreachable!()
    };
    assert!(
        reason.is_size_decline() && !reason.is_server_side(),
        "{door}"
    );
    assert_eq!(
        reason.to_string(),
        size_description(size, LIMIT as u64),
        "{door}"
    );
}

#[test]
fn the_default_payment_bytes_limit_is_600_kib() {
    assert_eq!(LIMIT, 614_400);
}

#[tokio::test]
async fn a_payment_of_exactly_the_limit_verifies_at_every_door() {
    let p = padded(LIMIT);
    let doors = core_doors(&p, || bsv_middleware_core::SliceSource::new(&p.beef)).await;
    assert_eq!(doors.len(), 8);
    for (door, word) in doors {
        let expected = match door {
            "verify_brc29_payment_structural_only" => PaymentVerdict::Unverifiable {
                reason: bsv_middleware_core::UnverifiableReason::RootsUnchecked {
                    satoshis: 1000,
                    roots: 1,
                },
            },
            _ => PaymentVerdict::Verified { satoshis: 1000 },
        };
        assert_eq!(word, expected, "{door}");
    }
}

#[tokio::test]
async fn one_byte_over_the_limit_is_not_judged_at_every_door() {
    let p = padded(LIMIT + 1);
    let doors = core_doors(&p, || bsv_middleware_core::SliceSource::new(&p.beef)).await;
    for (door, word) in doors {
        let size = takes_a_slice(door).then_some(LIMIT as u64 + 1);
        assert_size_decline(door, &word, size);
    }
}

/// Bytes a reader would refuse at offset 0 (`BadVersion`), and a spend a
/// reader would decline memory for, each one byte over the limit: every
/// door answers the size decline, so no reader read them and no script ran.
#[tokio::test]
async fn over_the_limit_no_reader_is_built_and_no_script_runs() {
    let mut garbage = padded(LIMIT + 1);
    garbage.beef = vec![0xff; LIMIT + 1];
    let mut lock = Script::new();
    lock.write_opcode(0x00)
        .write_number(i64::from(OVER_THE_DEFAULT))
        .write_opcode(0x80)
        .write_opcode(0x76)
        .write_opcode(0x6d)
        .write_opcode(0x51);
    let declining = padded_with(lock.to_binary(), LIMIT + 1);
    for p in [&garbage, &declining] {
        for (door, word) in core_doors(p, || bsv_middleware_core::SliceSource::new(&p.beef)).await {
            let size = takes_a_slice(door).then_some(LIMIT as u64 + 1);
            assert_size_decline(door, &word, size);
        }
    }
    // Within the limit, the same bytes reach the reader and the script.
    garbage.beef.truncate(LIMIT);
    let word = run(&garbage, None).await.unwrap().unwrap_err();
    assert!(
        matches!(
            &word,
            PaymentVerdict::Unverifiable {
                reason: bsv_middleware_core::UnverifiableReason::InvalidBeef { offset: 0, .. }
            }
        ),
        "{word:?}"
    );
}

/// A source door pulls no further than the limit plus one byte: the strict
/// source fails the test if it is pulled once it has handed out more.
#[tokio::test]
async fn a_source_door_reads_no_further_than_the_limit_plus_one() {
    let bytes = vec![0xff; 3 * LIMIT];
    // The limit's bytes, then one byte at a time: exactly the limit plus one.
    let doors = core_doors(&padded(LIMIT), || Strict::new(&bytes, LIMIT, 1)).await;
    for (door, word) in doors.iter().filter(|(d, _)| !takes_a_slice(d)) {
        assert_size_decline(door, word, None);
    }
    // Chunks of 64 KiB, and of an odd size: refused at the chunk that passes
    // the limit, never pulled again.
    for chunk in [64 * 1024, 1_000_003] {
        let doors = core_doors(&padded(LIMIT), || Strict::new(&bytes, chunk, chunk)).await;
        for (door, word) in doors.iter().filter(|(d, _)| !takes_a_slice(d)) {
            assert_size_decline(door, word, None);
        }
    }
    // The payment of exactly the limit through the strict source: verified,
    // the source pulled to its end and no further.
    let p = padded(LIMIT);
    let doors = core_doors(&p, || Strict::new(&p.beef, 64 * 1024, 64 * 1024)).await;
    for (door, word) in doors.iter().filter(|(d, _)| !takes_a_slice(d)) {
        assert_eq!(word, &PaymentVerdict::Verified { satoshis: 1000 }, "{door}");
    }
}

#[tokio::test]
async fn a_figure_the_host_names_larger_admits_the_same_payment() {
    let p = padded(LIMIT + 1);
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
    let at = |figure: Option<usize>| {
        let service = &service;
        let p = &p;
        async move {
            bsv_middleware_core::verify_brc29_payment_stream_with_limits(
                &p.server_key,
                &p.sender,
                &p.prefix,
                &p.suffix,
                &mut bsv_middleware_core::SliceSource::new(&p.beef),
                p.output_index,
                p.required,
                Some(service),
                None,
                None,
                figure,
            )
            .await
            .unwrap()
        }
    };
    for figure in [LIMIT + 1, 2 * LIMIT] {
        assert_eq!(at(Some(figure)).await.unwrap().satoshis, 1000, "{figure}");
    }
    let word = at(Some(LIMIT)).await.unwrap_err();
    assert_size_decline("named at the default", &word, None);
    let word = at(Some(LIMIT - 1)).await.unwrap_err();
    assert_eq!(
        word,
        PaymentVerdict::Unverifiable {
            reason: bsv_middleware_core::UnverifiableReason::SizeNotJudged {
                size: None,
                budget: LIMIT as u64 - 1,
            }
        }
    );
}

/// Every other answer is as it was at the limit: a memory decline, a false
/// script, a header the service cannot answer, no header service.
#[tokio::test]
async fn every_other_answer_is_unchanged_within_the_limit() {
    let mut lock = Script::new();
    lock.write_opcode(0x00)
        .write_number(i64::from(OVER_THE_DEFAULT))
        .write_opcode(0x80)
        .write_opcode(0x76)
        .write_opcode(0x6d)
        .write_opcode(0x51);
    let declining = padded_with(lock.to_binary(), LIMIT);
    assert!(run(&declining, None)
        .await
        .unwrap()
        .unwrap_err()
        .is_memory_decline());
    let false_script = padded_with(vec![0x00], LIMIT);
    let word = run(&false_script, None).await.unwrap().unwrap_err();
    assert!(
        matches!(
            &word,
            PaymentVerdict::Unverifiable {
                reason: bsv_middleware_core::UnverifiableReason::SpendRefused { .. }
            }
        ),
        "{word:?}"
    );
    let p = padded(LIMIT);
    let outage = LookupFn(|_: u32| async {
        Err::<Option<MerkleRoot>, _>(bsv_middleware_core::ServiceError::new("down"))
    });
    let word = verify_brc29_payment_verified(
        &p.server_key,
        &p.sender,
        &p.prefix,
        &p.suffix,
        &p.beef,
        p.output_index,
        p.required,
        Some(&outage),
        None,
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        word.is_server_side_unverifiable() && !word.is_size_decline(),
        "{word:?}"
    );
    // No header service is still answered before the bytes, over the limit too.
    let over = padded(LIMIT + 1);
    let word = verify_brc29_payment_verified(
        &over.server_key,
        &over.sender,
        &over.prefix,
        &over.suffix,
        &over.beef,
        over.output_index,
        over.required,
        None::<&bsv_middleware_core::NoService>,
        None,
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(word, PaymentVerdict::NoHeaderService);
}

#[tokio::test]
async fn vectors_keep_their_words_under_the_payment_bytes_limit() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        if s(case, "stage") == "config" {
            continue;
        }
        let p = vector_payment(case);
        let service = LookupFn(|height| {
            let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
            async move { Ok(answer) }
        });
        for figure in [None, Some(LIMIT), Some(4 * LIMIT)] {
            let word = match bsv_middleware_core::verify_brc29_payment_stream_with_limits(
                &p.server_key,
                &p.sender,
                &p.prefix,
                &p.suffix,
                &mut bsv_middleware_core::SliceSource::new(&p.beef),
                p.output_index,
                p.required,
                Some(&service),
                None,
                None,
                figure,
            )
            .await
            .unwrap()
            {
                Ok(_) => "Verified",
                Err(ref word) => word.word(),
            };
            assert_eq!(word, s(&case["expected"], "word"), "{}", s(case, "name"));
        }
    }
}
