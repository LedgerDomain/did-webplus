use did_webplus_fuzz::{check_update_rules, check_uri};
use std::{fs, path::Path};

fn replay(target: &str, required: &[(&str, &[u8])], check: fn(&[u8])) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(target);
    // A missing or changed input can remove a case even when all other inputs pass.
    for &(name, expected) in required {
        let path = dir.join(name);
        let data = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(data, expected, "changed seed {target}/{name}");
    }

    // Replay additional inputs too, even if they are not in the required set.
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    for path in paths {
        eprintln!("Checking {}", path.display());
        check(&fs::read(path).unwrap());
    }
}

#[test]
fn update_rule_seeds() {
    let required: &[(&str, &[u8])] = &[
        ("no-signers", &[0]),
        ("below-threshold", &[2, 0, 1, 2, 1]),
        ("at-threshold", &[1, 0, 1, 2, 1]),
        // The first and third keys supply four units of weight. Three are required.
        ("above-threshold", &[5, 0, 2, 2, 1, 2]),
        // Each extra proof must leave the weight at one, below the threshold of two.
        ("duplicate-only", &[0x12, 0, 1, 2, 1]),
        ("unrelated-only", &[0x22, 0, 1, 2, 1]),
        ("duplicate-and-unrelated", &[0x32, 0, 1, 2, 1]),
        ("all-signers", &[15, 3, 251, 255, 255, 255, 255]),
        ("missing-signer", &[7, 3, 251, 255, 255, 255, 255]),
    ];
    replay("update_rules", required, check_update_rules);
}

#[test]
fn did_uri_seeds() {
    let prefix = concat!(
        "did:webplus:example.com%3A8443:user:key:",
        "uHiBKHZUE3HHlYcyVIF-vPm0Xg71vqJla2L1OGXHMSK4NEA",
        "?selfHash=uHiChTLrLvHHZDiWWLUJHHyW2Bk10vCp3Mh7sMEVVfHImDw&versionId="
    );
    let literal = format!("{prefix}3#key-1");
    let second = format!("{prefix}42#key-2");
    let wrong_method = literal.replace("did:webplus:", "did:web:");
    let required: &[(&str, &[u8])] = &[
        ("https", &[0]),
        ("hash-only", &[4]),
        ("version-zero", &[12]),
        (
            "max-port-and-version",
            &[8, 255, 255, 255, 255, 255, 255, 0],
        ),
        (
            "local-port-path-query-fragment",
            &[31, 31, 144, 0, 0, 0, 3, 1, 2],
        ),
        ("literal", literal.as_bytes()),
        ("second-key", second.as_bytes()),
        ("wrong-method", wrong_method.as_bytes()),
        ("missing-root", b"did:webplus:example.com"),
    ];
    replay("did_uri", required, check_uri);
}
