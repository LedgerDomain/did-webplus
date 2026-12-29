use did_webplus_core::{
    RootLevelUpdateRules, Threshold, UpdateKey, UpdatesDisallowed, ValidProofData, VerifyRulesT,
    WeightedUpdateRules,
};

// Public update keys from the first five documents in doc-store/tests/fixtures/perf-100.
// The fifth key never appears in the policy.
const KEYS: [&str; 5] = [
    "u7QGSkpeOk54UCpz5rIRYmNf7LDgDhcCMGe7PT07VwsLXvA",
    "u7QE97z9UUFM6oeAxLMdg06oRykWTvrEviv9nuzOGhbU-3Q",
    "u7QGGuepnFoXkG8zIlyGpVHvdYlm-7DdyOdnpUQYVqnk0Pg",
    "u7QHdUPfW9McNZIdEDcnZotAKQBKGJQ7Y6N_KH4F-jQuKmw",
    "u7QHAYp-552L4B798rG29Wv4mw7gGdb_Z-Jrw6PutUP9E3Q",
];

fn key(index: usize) -> UpdateKey {
    UpdateKey {
        // not a property: the public fixture keys are constants outside the input.
        pub_key: KEYS[index].try_into().expect("valid fixture key"),
    }
}

/// Compare flat threshold policies with a sum over distinct, already verified signers.
/// Every input selects a valid policy, including short inputs and all-zero weights.
pub fn check_update_rules(data: &[u8]) {
    let mut bytes = [0; 7];
    let len = data.len().min(bytes.len());
    bytes[..len].copy_from_slice(&data[..len]);
    let signers = bytes[0];
    let threshold_index = u16::from_be_bytes([bytes[1], bytes[2]]);
    // Supply a weight of one for each missing or zero weight. Always use at least two keys.
    let weights = &mut bytes[3..len.max(5)];
    for weight in weights.iter_mut() {
        *weight = (*weight).max(1);
    }

    // Compute the answer from the input, without asking the policy for its keys or weights.
    let total: u64 = weights.iter().map(|&w| u64::from(w)).sum();
    let required = 1 + u64::from(threshold_index) % total;
    let approved: u64 = weights
        .iter()
        .enumerate()
        .filter(|(i, _)| signers & (1 << i) != 0)
        .map(|(_, &w)| u64::from(w))
        .sum();

    let rules = weights
        .iter()
        .enumerate()
        .map(|(i, &weight)| WeightedUpdateRules::new(u32::from(weight), key(i).into()))
        .collect();
    // The largest possible threshold is 4 * 255.
    let policy = RootLevelUpdateRules::from(Threshold::new(required as u32, rules));
    let mut proofs: Vec<_> = (0..weights.len())
        .filter(|i| signers & (1 << i) != 0)
        .map(|i| ValidProofData::from_pub_key(key(i).pub_key))
        .collect();
    // Neither a duplicate proof nor a proof from an unrelated key may add weight.
    if signers & 0x10 != 0 && !proofs.is_empty() {
        proofs.push(proofs[0].clone());
    }
    if signers & 0x20 != 0 {
        proofs.push(ValidProofData::from_pub_key(key(4).pub_key));
    }

    // Compare both decisions. An evaluator that rejects every update must fail this check.
    // mutant: did-webplus/core/src/update_rules.rs:286 `>=` -> `>`
    // input: at-threshold
    assert_eq!(policy.verify_rules(&proofs).is_ok(), approved >= required);
    let disabled = RootLevelUpdateRules::from(UpdatesDisallowed {});
    // mutant: did-webplus/core/src/update_rules.rs:439 `updates_disallowed.verify_rules(valid_proof_data_v)` -> `Ok(())`
    // input: all-signers
    assert!(disabled.verify_rules(&proofs).is_err());
}

#[cfg(test)]
mod tests {
    use super::check_update_rules;

    #[test]
    fn all_small_threshold_policies_and_signer_sets() {
        // Enumerate every assignment of weights 1 and 2 for two to four distinct keys.
        for count in 2..=4 {
            for assignment in 0u8..1 << count {
                let weights: Vec<_> = (0..count).map(|i| 1 + ((assignment >> i) & 1)).collect();
                for threshold in 1..=weights.iter().sum::<u8>() {
                    for mask in 0..1 << count {
                        for extras in [0, 0x10, 0x20, 0x30] {
                            let mut input = vec![mask | extras, 0, threshold - 1];
                            input.extend_from_slice(&weights);
                            check_update_rules(&input);
                        }
                    }
                }
            }
        }
    }
}
