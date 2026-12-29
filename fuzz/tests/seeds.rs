use did_webplus_fuzz::{check_update_rules, check_uri};
use std::{fs, path::Path};

fn replay(target: &str, check: fn(&[u8])) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(target);
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(!paths.is_empty(), "missing seeds for {target}");
    paths.sort();
    for path in paths {
        eprintln!("Checking {}", path.display());
        check(&fs::read(path).unwrap());
    }
}

#[test]
fn update_rule_seeds() {
    replay("update_rules", check_update_rules);
}

#[test]
fn did_uri_seeds() {
    replay("did_uri", check_uri);
}
