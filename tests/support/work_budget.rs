// Adapted from the L2-budget scratch harness: the work budget on the core's
// payment path. Phantom outpoints, throwaway keys, nothing broadcast.
use std::collections::HashMap;
use std::sync::Arc;

use bsv_middleware_core::brc29::expected_locking_script;
use bsv_middleware_core::{LookupFn, MerkleRoot, PaymentFault, PaymentVerdict, VerifiedPayment};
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
    bsv_middleware_core::verify_brc29_payment_verified(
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
    .inspect(|answer| {
        if let Err(word) = answer {
            let error = bsv_middleware_cloudflare::accept_verdict(word.clone()).unwrap_err();
            assert_eq!(error.is_server_side(), word.is_server_side_unverifiable());
            assert_eq!(error.is_memory_decline(), word.is_memory_decline());
            assert_eq!(error.is_size_decline(), word.is_size_decline());
            assert_eq!(
                error.response_class().0,
                if word.is_server_side_unverifiable() {
                    503
                } else if word.is_memory_decline()
                    || matches!(word, PaymentVerdict::Unverifiable { reason } if reason.is_work_decline())
                {
                    422
                } else if word.is_size_decline() {
                    413
                } else {
                    400
                }
            );
        }
    })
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
                sequence: u32::MAX,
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
        let cache = Arc::new(TxSighashCache::new(2, inputs.clone(), outputs.clone(), 0));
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
        let raw = serialize(2, &inputs, &unlocks, &outputs, 0);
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
    // The work bound is the host's: not judged, never the payer's refusal.
    assert!(
        matches!(&refused, PaymentVerdict::Unverifiable { reason } if reason.is_work_decline()),
        "{refused:?}"
    );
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
/// is a megabyte): the default does not read it (413 at the adapter), and a
/// door that names a figure above it reads it to the work decline.
#[tokio::test]
async fn hostile_body_declines_at_one_million() {
    let (p, _) = hostile(10_000);
    assert!(p.beef.len() > bsv_middleware_cloudflare::DEFAULT_PAYMENT_BYTES_LIMIT);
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
            reason.contains("work resource bound") && reason.contains("work_done: 4"),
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
    let error = bsv_middleware_cloudflare::accept_verdict(word).unwrap_err();
    assert_eq!(error.response_class().0, if server { 503 } else { 400 });
}

#[tokio::test]
async fn mining_refusals_reach_the_correct_class() {
    use bsv_middleware_core::ChainTip;
    let tip = Some(ChainTip::new(800_050, 1_700_000_000)
        .with_genesis_height(620_538)
        .with_csv_height(419_328));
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

const HEADERS: Option<&str> = Some("https://headers.example.com");

/// Every adapter door, the existing ones with their signatures unchanged:
/// the answer of each for `p` (the URL doors are never asked for a root
/// here: a decline, an underpayment and a wrong script are answered first).
async fn adapter_doors(
    p: &Payment,
) -> Vec<(
    &'static str,
    Result<u64, bsv_middleware_cloudflare::PaymentVerifyError>,
)> {
    use bsv_middleware_cloudflare as a;
    let lookup = |height: u32| {
        let answer = p
            .roots
            .get(&height)
            .cloned()
            .ok_or_else(|| "none".to_string());
        async move { answer }
    };
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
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
            a::verify_brc29_payment(k, s, pre, suf, b, i, r, HEADERS).await,
        ),
        (
            "verify_brc29_payment_verified",
            a::verify_brc29_payment_verified(k, s, pre, suf, b, i, r, HEADERS)
                .await
                .map(|v| v.satoshis),
        ),
        (
            "verify_brc29_payment_with_header_lookup",
            a::verify_brc29_payment_with_header_lookup(k, s, pre, suf, b, i, r, lookup).await,
        ),
        (
            "verify_brc29_payment_verdict",
            a::verify_brc29_payment_verdict(k, s, pre, suf, b, i, r, Some(&service))
                .await
                .and_then(a::accept_verdict),
        ),
        (
            "verify_brc29_payment_budgeted",
            a::verify_brc29_payment_budgeted(k, s, pre, suf, b, i, r, HEADERS, None)
                .await
                .map(|v| v.satoshis),
        ),
        (
            "verify_brc29_payment_budgeted(work)",
            a::verify_brc29_payment_budgeted(k, s, pre, suf, b, i, r, HEADERS, Some(u64::MAX))
                .await
                .map(|v| v.satoshis),
        ),
        (
            "verify_brc29_payment_source",
            a::verify_brc29_payment_source(
                k,
                s,
                pre,
                suf,
                &mut bsv_middleware_core::SliceSource::new(b),
                i,
                r,
                HEADERS,
                None,
            )
            .await
            .map(|v| v.satoshis),
        ),
        (
            "verify_brc29_payment_budgeted_with_memory_limit(None)",
            a::verify_brc29_payment_budgeted_with_memory_limit(
                k, s, pre, suf, b, i, r, HEADERS, None, None,
            )
            .await
            .map(|v| v.satoshis),
        ),
        (
            "verify_brc29_payment_source_with_memory_limit(None)",
            a::verify_brc29_payment_source_with_memory_limit(
                k,
                s,
                pre,
                suf,
                &mut bsv_middleware_core::SliceSource::new(b),
                i,
                r,
                HEADERS,
                None,
                None,
            )
            .await
            .map(|v| v.satoshis),
        ),
    ]
}

#[tokio::test]
async fn a_spend_past_the_default_memory_budget_is_not_judged_422_at_every_adapter_door() {
    assert_eq!(
        bsv_middleware_cloudflare::DEFAULT_STACK_MEMORY_LIMIT,
        1_000_000
    );
    let p = duplicating(OVER_THE_DEFAULT);
    for (door, answer) in adapter_doors(&p).await {
        let error = answer.expect_err(door);
        assert!(
            matches!(
                error,
                bsv_middleware_cloudflare::PaymentVerifyError::Unverifiable {
                    reason: bsv_middleware_core::UnverifiableReason::MemoryNotJudged {
                        input: Some(0),
                        budget: 1_000_000,
                        attempted: 1_000_002,
                        ..
                    }
                }
            ),
            "{door}: {error:?}"
        );
        assert!(!error.is_server_side(), "{door}");
        assert_eq!(
            error.response_class(),
            (422, "ERR_PAYMENT_MEMORY"),
            "{door}"
        );
    }
}

/// The 422 answer of one door for one memory decline: the typed reason with
/// the transaction and input, and the body's six fields.
fn assert_not_judged_422(
    door: &str,
    error: &bsv_middleware_cloudflare::PaymentVerifyError,
    txid: &str,
    resource: &str,
    attempted: u64,
) {
    let bsv_middleware_cloudflare::PaymentVerifyError::Unverifiable {
        reason:
            bsv_middleware_core::UnverifiableReason::MemoryNotJudged {
                txid: t,
                input,
                resource: r,
                budget,
                attempted: a,
                ..
            },
    } = error
    else {
        panic!("{door} {resource}: {error:?}");
    };
    assert_eq!(
        (t.as_str(), *input, r.as_str(), *budget, *a),
        (txid, Some(1), resource, 1_000_000, attempted),
        "{door} {resource}"
    );
    assert!(
        error.is_memory_decline() && !error.is_server_side(),
        "{door}"
    );
    assert_eq!(
        error.response_class(),
        (422, "ERR_PAYMENT_MEMORY"),
        "{door}"
    );
    let body = error.memory_decline_body().expect(door);
    assert_eq!(body["code"], "ERR_PAYMENT_MEMORY", "{door}");
    assert_eq!(body["resource"], resource, "{door}");
    assert_eq!(body["budget"], 1_000_000, "{door}");
    assert_eq!(body["txid"], txid, "{door}");
    assert_eq!(body["input"], 1, "{door}");
    assert_eq!(body.as_object().unwrap().len(), 6, "{door}: {body}");
    let description = body["description"].as_str().unwrap();
    assert_eq!(
        description,
        not_judged_description(txid, 1, 1_000_000),
        "{door}"
    );
    let lower = description.to_lowercase();
    for word in ["invalid", "bad", "malformed", "rejected"] {
        assert!(!lower.contains(word), "{door} {word}: {description}");
    }
}

#[tokio::test]
async fn each_memory_resource_is_not_judged_422_with_its_body_at_every_adapter_door() {
    let mut shown = false;
    for (resource, p, txid, attempted) in memory_declines() {
        let doors = adapter_doors(&p).await;
        assert_eq!(doors.len(), 9);
        for (door, answer) in doors {
            let error = answer.expect_err(door);
            assert_not_judged_422(door, &error, &txid, &resource, attempted);
            if !shown {
                println!(
                    "ERR_PAYMENT_MEMORY body: {}",
                    error.memory_decline_body().unwrap()
                );
                shown = true;
            }
        }
    }
}

/// The decline's one description, word for word, with this door's values.
fn not_judged_description(txid: &str, input: u32, budget: u64) -> String {
    format!(
        "Not judged: this host declined memory for the script of input {input} of transaction {txid}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is {budget} bytes per stack: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {txid} has its proof, or pay with other coins."
    )
}

/// One description whether the transaction named is the payment itself (its
/// own input 1 ran the script) or an unproven ancestor of it: the 422 body at
/// every adapter door carries the same sentence, naming that transaction.
#[tokio::test]
async fn the_description_is_one_sentence_for_the_payment_itself_and_for_an_ancestor() {
    for ancestor in [false, true] {
        let (lock, attempted) = memory_lock("Stack");
        let (p, txid) = declining(lock, ancestor);
        let case = if ancestor {
            "an unproven ancestor"
        } else {
            "the payment itself"
        };
        let doors = adapter_doors(&p).await;
        assert_eq!(doors.len(), 9);
        let mut shown = Value::Null;
        for (door, answer) in doors {
            let error = answer.expect_err(door);
            assert_not_judged_422(door, &error, &txid, "Stack", attempted);
            shown = error.memory_decline_body().unwrap()["description"].clone();
            assert_eq!(
                shown,
                not_judged_description(&txid, 1, 1_000_000),
                "{case} {door}"
            );
        }
        println!("description, {case}: {}", shown.as_str().unwrap());
    }
}

#[tokio::test]
async fn a_script_that_judges_false_is_still_the_payers_400_at_every_adapter_door() {
    for ancestor in [false, true] {
        let (lock, _) = memory_lock("false");
        let (p, txid) = declining(lock, ancestor);
        for (door, answer) in adapter_doors(&p).await {
            let error = answer.expect_err(door);
            assert!(
                matches!(
                    &error,
                    bsv_middleware_cloudflare::PaymentVerifyError::Unverifiable {
                        reason: bsv_middleware_core::UnverifiableReason::SpendRefused {
                            txid: t,
                            input: Some(1),
                            ..
                        }
                    } if *t == txid
                ),
                "{door}: {error:?}"
            );
            assert!(!error.is_memory_decline(), "{door}");
            assert_eq!(error.memory_decline_body(), None, "{door}");
            assert_eq!(
                error.response_class(),
                (400, "ERR_PAYMENT_INVALID"),
                "{door}"
            );
        }
    }
}

#[tokio::test]
async fn a_budget_the_host_names_larger_runs_the_same_spend_to_its_output() {
    use bsv_middleware_cloudflare::PaymentVerifyError;
    // One satoshi short of the quote: a spend the budget admits runs its
    // scripts to the end and is answered on its output before any root is
    // asked; a spend the budget declines is answered at the decline.
    let mut p = duplicating(OVER_THE_DEFAULT);
    p.required += 1;
    for limit in [1_000_002, 8_000_000] {
        let error = bsv_middleware_cloudflare::verify_brc29_payment_budgeted_with_memory_limit(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
            HEADERS,
            None,
            Some(limit),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, PaymentVerifyError::Underpaid { .. }),
            "{limit}: {error:?}"
        );
        let error = bsv_middleware_cloudflare::verify_brc29_payment_source_with_memory_limit(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &mut bsv_middleware_core::SliceSource::new(&p.beef),
            p.output_index,
            p.required,
            HEADERS,
            None,
            Some(limit),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, PaymentVerifyError::Underpaid { .. }),
            "{limit}: {error:?}"
        );
    }
    for (door, answer) in adapter_doors(&p).await {
        let error = answer.expect_err(door);
        assert!(error.is_memory_decline(), "{door}: {error:?}");
    }
    // At the quote, through the lookup the adapter's slice doors share with the
    // core: Verified under a larger budget.
    p.required -= 1;
    let service = LookupFn(|height| {
        let answer = p.roots.get(&height).cloned().map(MerkleRoot::new);
        async move { Ok(answer) }
    });
    let verified = bsv_middleware_core::verify_brc29_payment_stream_with_memory_limit(
        &p.server_key,
        &p.sender,
        &p.prefix,
        &p.suffix,
        &mut bsv_middleware_core::SliceSource::new(&p.beef),
        p.output_index,
        p.required,
        Some(&service),
        None,
        Some(8_000_000),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(verified.satoshis, p.required);
}

#[tokio::test]
async fn a_spend_at_the_default_memory_budget_verifies_through_the_lookup_door() {
    // Peak 1,000,000 bytes: at the budget, not past it.
    let p = duplicating(500_000);
    let lookup = |height: u32| {
        let answer = p
            .roots
            .get(&height)
            .cloned()
            .ok_or_else(|| "none".to_string());
        async move { answer }
    };
    assert_eq!(
        bsv_middleware_cloudflare::verify_brc29_payment_with_header_lookup(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
            lookup,
        )
        .await
        .unwrap(),
        p.required
    );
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

// ─── The payment's bytes: at most DEFAULT_PAYMENT_BYTES_LIMIT ───────────

const LIMIT: usize = bsv_middleware_cloudflare::DEFAULT_PAYMENT_BYTES_LIMIT;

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

/// The adapter's doors beyond the nine: the two that name the figure (at
/// `None`), the output check and the named opt-out.
async fn more_doors(
    p: &Payment,
) -> Vec<(
    &'static str,
    Result<u64, bsv_middleware_cloudflare::PaymentVerifyError>,
)> {
    use bsv_middleware_cloudflare as a;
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
            "verify_brc29_payment_budgeted_with_limits(None)",
            a::verify_brc29_payment_budgeted_with_limits(
                k, s, pre, suf, b, i, r, HEADERS, None, None, None,
            )
            .await
            .map(|v| v.satoshis),
        ),
        (
            "verify_brc29_payment_source_with_limits(None)",
            a::verify_brc29_payment_source_with_limits(
                k,
                s,
                pre,
                suf,
                &mut bsv_middleware_core::SliceSource::new(b),
                i,
                r,
                HEADERS,
                None,
                None,
                None,
            )
            .await
            .map(|v| v.satoshis),
        ),
        (
            "verify_brc29_payment_output",
            a::verify_brc29_payment_output(k, s, pre, suf, b, i, r),
        ),
        (
            "verify_brc29_payment_structural_only",
            a::verify_brc29_payment_structural_only(k, s, pre, suf, b, i, r),
        ),
    ]
}

/// The doors that take a source: the payment's length is not known there.
fn takes_a_source(door: &str) -> bool {
    door.starts_with("verify_brc29_payment_source")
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

/// The 413 answer of one door: the typed reason, the class, and the body's
/// fields with the pinned sentence.
fn assert_not_judged_413(
    door: &str,
    error: &bsv_middleware_cloudflare::PaymentVerifyError,
    size: Option<u64>,
) {
    assert!(
        matches!(
            error,
            bsv_middleware_cloudflare::PaymentVerifyError::Unverifiable {
                reason: bsv_middleware_core::UnverifiableReason::SizeNotJudged { size: named, budget }
            } if *named == size && *budget == LIMIT as u64
        ),
        "{door}: {error:?}"
    );
    assert!(
        error.is_size_decline() && !error.is_memory_decline(),
        "{door}"
    );
    assert!(!error.is_server_side(), "{door}");
    assert_eq!(error.response_class(), (413, "ERR_PAYMENT_SIZE"), "{door}");
    assert_eq!(error.memory_decline_body(), None, "{door}");
    let body = error.size_decline_body().expect(door);
    assert_eq!(body["code"], "ERR_PAYMENT_SIZE", "{door}");
    assert_eq!(body["budget"], LIMIT as u64, "{door}");
    assert_eq!(
        body["description"],
        size_description(size, LIMIT as u64),
        "{door}"
    );
    match size {
        Some(size) => {
            assert_eq!(body["size"], size, "{door}");
            assert_eq!(body.as_object().unwrap().len(), 4, "{door}: {body}");
        }
        None => {
            assert!(body.get("size").is_none(), "{door}: {body}");
            assert_eq!(body.as_object().unwrap().len(), 3, "{door}: {body}");
        }
    }
    let lower = body["description"].as_str().unwrap().to_lowercase();
    for word in ["invalid", "bad", "malformed", "rejected"] {
        assert!(!lower.contains(word), "{door} {word}");
    }
}

#[test]
fn the_default_payment_bytes_limit_is_600_kib_and_the_cores() {
    assert_eq!(LIMIT, 614_400);
    assert_eq!(LIMIT, bsv_middleware_core::DEFAULT_PAYMENT_BYTES_LIMIT);
    assert_eq!(
        bsv_middleware_cloudflare::ERR_PAYMENT_SIZE,
        "ERR_PAYMENT_SIZE"
    );
}

/// Exactly the limit: every door reads the payment to its output (one
/// satoshi short of the quote, so the URL doors are answered before any root
/// is asked), and the lookup doors verify it at the quote.
#[tokio::test]
async fn a_payment_of_exactly_the_limit_is_read_to_its_output_at_every_adapter_door() {
    use bsv_middleware_cloudflare::PaymentVerifyError;
    let mut p = padded(LIMIT);
    p.required += 1;
    let mut doors = adapter_doors(&p).await;
    assert_eq!(doors.len(), 9);
    doors.extend(more_doors(&p).await);
    for (door, answer) in doors {
        let error = answer.expect_err(door);
        if door == "verify_brc29_payment_structural_only" || door == "verify_brc29_payment_output" {
            assert!(
                matches!(error, PaymentVerifyError::Underpaid { .. }),
                "{door}: {error:?}"
            );
            continue;
        }
        assert!(
            matches!(
                error,
                PaymentVerifyError::Underpaid {
                    satoshis: 1000,
                    required: 1001
                }
            ),
            "{door}: {error:?}"
        );
    }
    p.required -= 1;
    let lookup = |height: u32| {
        let answer = p
            .roots
            .get(&height)
            .cloned()
            .ok_or_else(|| "none".to_string());
        async move { answer }
    };
    assert_eq!(
        bsv_middleware_cloudflare::verify_brc29_payment_with_header_lookup(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
            lookup,
        )
        .await
        .unwrap(),
        1000
    );
    assert!(matches!(run(&p, None).await, Ok(Ok(_))));
    assert_eq!(
        bsv_middleware_cloudflare::verify_brc29_payment_structural_only(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
        )
        .unwrap(),
        1000
    );
}

#[tokio::test]
async fn one_byte_over_the_limit_is_not_judged_413_at_every_adapter_door() {
    let p = padded(LIMIT + 1);
    let doors = adapter_doors(&p).await;
    assert_eq!(doors.len(), 9);
    let mut shown = false;
    for (door, answer) in doors.into_iter().chain(more_doors(&p).await) {
        let error = answer.expect_err(door);
        let size = (!takes_a_source(door)).then_some(LIMIT as u64 + 1);
        assert_not_judged_413(door, &error, size);
        if !shown {
            println!(
                "ERR_PAYMENT_SIZE body: {}",
                error.size_decline_body().unwrap()
            );
            shown = true;
        }
    }
}

/// Bytes a reader would refuse at offset 0, and a spend a reader would
/// decline memory for, one byte over: every door answers 413, so no reader
/// read them and no script ran.
#[tokio::test]
async fn over_the_limit_no_reader_is_built_at_any_adapter_door() {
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
        for (door, answer) in adapter_doors(p)
            .await
            .into_iter()
            .chain(more_doors(p).await)
        {
            let error = answer.expect_err(door);
            let size = (!takes_a_source(door)).then_some(LIMIT as u64 + 1);
            assert_not_judged_413(door, &error, size);
        }
    }
}

/// The adapter's source doors pull no further than the limit plus one byte:
/// the strict source fails the test if it is pulled once it has handed out
/// more.
#[tokio::test]
async fn the_adapter_source_doors_read_no_further_than_the_limit_plus_one() {
    use bsv_middleware_cloudflare as a;
    let p = padded(LIMIT);
    let bytes = vec![0xff; 3 * LIMIT];
    for (first, then) in [(LIMIT, 1), (64 * 1024, 64 * 1024), (1_000_003, 1_000_003)] {
        let answers = vec![
            (
                "verify_brc29_payment_source",
                a::verify_brc29_payment_source(
                    &p.server_key,
                    &p.sender,
                    &p.prefix,
                    &p.suffix,
                    &mut Strict::new(&bytes, first, then),
                    p.output_index,
                    p.required,
                    HEADERS,
                    None,
                )
                .await,
            ),
            (
                "verify_brc29_payment_source_with_memory_limit(None)",
                a::verify_brc29_payment_source_with_memory_limit(
                    &p.server_key,
                    &p.sender,
                    &p.prefix,
                    &p.suffix,
                    &mut Strict::new(&bytes, first, then),
                    p.output_index,
                    p.required,
                    HEADERS,
                    None,
                    None,
                )
                .await,
            ),
            (
                "verify_brc29_payment_source_with_limits(None)",
                a::verify_brc29_payment_source_with_limits(
                    &p.server_key,
                    &p.sender,
                    &p.prefix,
                    &p.suffix,
                    &mut Strict::new(&bytes, first, then),
                    p.output_index,
                    p.required,
                    HEADERS,
                    None,
                    None,
                    None,
                )
                .await,
            ),
        ];
        for (door, answer) in answers {
            assert_not_judged_413(door, &answer.expect_err(door), None);
        }
    }
}

#[tokio::test]
async fn a_figure_the_host_names_larger_admits_the_same_payment_at_the_adapter() {
    use bsv_middleware_cloudflare::PaymentVerifyError;
    // One satoshi short of the quote: read to its output, before any root.
    let mut p = padded(LIMIT + 1);
    p.required += 1;
    for figure in [LIMIT + 1, 2 * LIMIT] {
        let error = bsv_middleware_cloudflare::verify_brc29_payment_budgeted_with_limits(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
            HEADERS,
            None,
            None,
            Some(figure),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, PaymentVerifyError::Underpaid { .. }),
            "{figure}: {error:?}"
        );
        let error = bsv_middleware_cloudflare::verify_brc29_payment_source_with_limits(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &mut bsv_middleware_core::SliceSource::new(&p.beef),
            p.output_index,
            p.required,
            HEADERS,
            None,
            None,
            Some(figure),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, PaymentVerifyError::Underpaid { .. }),
            "{figure}: {error:?}"
        );
    }
    // At the default, named or not, the same payment is not judged.
    for figure in [None, Some(LIMIT)] {
        let error = bsv_middleware_cloudflare::verify_brc29_payment_budgeted_with_limits(
            &p.server_key,
            &p.sender,
            &p.prefix,
            &p.suffix,
            &p.beef,
            p.output_index,
            p.required,
            HEADERS,
            None,
            None,
            figure,
        )
        .await
        .unwrap_err();
        assert_not_judged_413("budgeted_with_limits", &error, Some(LIMIT as u64 + 1));
    }
    // At the quote, through the lookup the adapter's slice doors share with
    // the core: Verified under the larger figure.
    p.required -= 1;
    assert_eq!(
        run_reading(&p, None, Some(LIMIT + 1))
            .await
            .unwrap()
            .unwrap()
            .satoshis,
        1000
    );
}

/// Every other answer is as it was: a memory decline 422, a false script
/// 400, a misconfigured header service 500 before the bytes, the
/// server-side 503.
#[tokio::test]
async fn every_other_answer_is_unchanged_at_the_adapter() {
    use bsv_middleware_cloudflare::PaymentVerifyError;
    let mut lock = Script::new();
    lock.write_opcode(0x00)
        .write_number(i64::from(OVER_THE_DEFAULT))
        .write_opcode(0x80)
        .write_opcode(0x76)
        .write_opcode(0x6d)
        .write_opcode(0x51);
    let declining = padded_with(lock.to_binary(), LIMIT);
    for (door, answer) in adapter_doors(&declining).await {
        let error = answer.expect_err(door);
        assert_eq!(
            error.response_class(),
            (422, "ERR_PAYMENT_MEMORY"),
            "{door}"
        );
        assert_eq!(error.size_decline_body(), None, "{door}");
    }
    let false_script = padded_with(vec![0x00], LIMIT);
    for (door, answer) in adapter_doors(&false_script).await {
        let error = answer.expect_err(door);
        assert_eq!(
            error.response_class(),
            (400, "ERR_PAYMENT_INVALID"),
            "{door}"
        );
        assert!(!error.is_size_decline(), "{door}");
    }
    // No usable header service is the host's 500 before the bytes, over the
    // limit too.
    let over = padded(LIMIT + 1);
    let error = bsv_middleware_cloudflare::verify_brc29_payment_budgeted_with_limits(
        &over.server_key,
        &over.sender,
        &over.prefix,
        &over.suffix,
        &over.beef,
        over.output_index,
        over.required,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, PaymentVerifyError::NoHeaderService),
        "{error:?}"
    );
    // A header the service cannot answer: the server-side 503.
    let p = padded(LIMIT);
    let error = bsv_middleware_cloudflare::verify_brc29_payment_with_header_lookup(
        &p.server_key,
        &p.sender,
        &p.prefix,
        &p.suffix,
        &p.beef,
        p.output_index,
        p.required,
        |_: u32| async { Err::<String, String>("down".to_string()) },
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.response_class(),
        (503, "ERR_HEADER_SERVICE_UNAVAILABLE")
    );
}

#[tokio::test]
async fn vectors_keep_their_words_under_the_payment_bytes_limit_at_the_adapter() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        if s(case, "stage") == "config" {
            continue;
        }
        let p = vector_payment(case);
        for figure in [None, Some(LIMIT), Some(4 * LIMIT)] {
            let word = match run_reading(&p, None, figure).await.unwrap() {
                Ok(_) => "Verified",
                Err(ref word) => word.word(),
            };
            assert_eq!(word, s(&case["expected"], "word"), "{}", s(case, "name"));
        }
    }
}
