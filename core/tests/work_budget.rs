/// The work-budget fixtures (the vectors as payments, honest chains of
/// several widths and hops, a locktime) read the same subject and verdict as
/// the reference read (`payment_subject_read.rs`); the hostile body is
/// longer than the default figure and both reads decline its size.
#[test]
fn work_budget_fixtures_read_the_same_subject() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    let mut payments: Vec<(String, Payment)> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| (s(case, "name").to_string(), vector_payment(case)))
        .collect();
    for (k, hops) in [(1, 1), (2, 3), (5, 2), (1, 8)] {
        payments.push((format!("honest {k}x{hops}"), honest(k, hops)));
    }
    payments.push((
        "honest with a locktime".into(),
        honest_with_lock(2, 2, 800_000),
    ));
    // The hostile body (its subject alone is a megabyte) is longer than the
    // default figure: both reads answer it with the size decline.
    let (long, _) = hostile(16);
    assert!(long.beef.len() > bsv_middleware_core::DEFAULT_PAYMENT_BYTES_LIMIT);
    assert!(bsv_middleware_core::payment_subject_txid(&long.beef)
        .unwrap_err()
        .is_size_decline());
    assert!(bsv_middleware_core::verify_payment_output(
        &long.server_key,
        &long.sender,
        &long.prefix,
        &long.suffix,
        &long.beef,
        long.output_index,
        long.required,
    )
    .unwrap()
    .is_size_decline());
    let mut tally = subject_read::Tally::default();
    for (name, p) in &payments {
        for output_index in [p.output_index, 1, 2] {
            let terms = subject_read::Terms {
                server_key: &p.server_key,
                sender: &p.sender,
                prefix: &p.prefix,
                suffix: &p.suffix,
                output_index,
                required: p.required,
            };
            tally.add(subject_read::compare(name, &terms, &p.beef));
        }
    }
    println!("work-budget fixtures: {tally:?}");
    assert_eq!(tally.bodies, 3 * payments.len());
    assert_eq!(tally.link_bound_only, 0);
    assert!(tally.verified >= 6 + 8, "{tally:?}");
}

#[path = "support/subject_read.rs"]
mod subject_read;

include!("support/work_budget.rs");
