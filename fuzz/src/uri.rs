use did_webplus_core::{DIDStr, DIDURIComponents};

// These hashes also appear in the core DID parsing tests.
const ROOTS: [&str; 2] = [
    "uHiBKHZUE3HHlYcyVIF-vPm0Xg71vqJla2L1OGXHMSK4NEA",
    "uEiDGhNThUEd9HQ2h-nyPWbsm0esForTI8sp5IMKM2D63Yg",
];
const UPDATE: &str = "uHiChTLrLvHHZDiWWLUJHHyW2Bk10vCp3Mh7sMEVVfHImDw";

/// Check a literal DID URL or construct a valid case from compact input.
pub fn check_uri(data: &[u8]) {
    if !data.starts_with(b"did:") {
        return check_generated_uri(data);
    }
    if data.len() <= 2048
        && let Ok(uri) = std::str::from_utf8(data)
    {
        check_literal(uri);
    }
}

struct Expected<'a> {
    host: &'a str,
    port: Option<u16>,
    path: Option<&'a str>,
    root: &'a str,
    hash: Option<&'a str>,
    version: Option<u32>,
    fragment: Option<&'a str>,
}

// Recognize a family of canonical URLs without calling the parser under test.
// Vary the version and key independently of the fixed host, path and hashes.
fn literal_fields(uri: &str) -> Option<Expected<'_>> {
    let root = ROOTS[0];
    let prefix =
        format!("did:webplus:example.com%3A8443:user:key:{root}?selfHash={UPDATE}&versionId=");
    let (number, fragment) = uri.strip_prefix(&prefix)?.split_once('#')?;
    let version = number.parse::<u32>().ok()?;
    if version == 0
        || version.to_string() != number
        || fragment.is_empty()
        || !fragment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(Expected {
        host: "example.com",
        port: Some(8443),
        path: Some("user:key"),
        root,
        hash: Some(UPDATE),
        version: Some(version),
        fragment: Some(fragment),
    })
}

fn check_literal(uri: &str) {
    // The method name and the separator before the root hash are mandatory.
    if !uri
        .strip_prefix("did:webplus:")
        .is_some_and(|id| id.contains(':'))
    {
        assert!(DIDURIComponents::try_from(uri).is_err());
        return;
    }
    let first = if let Some(expected) = literal_fields(uri) {
        check_canonical_uri(uri, expected)
    } else if let Ok(parsed) = DIDURIComponents::try_from(uri) {
        parsed
    } else {
        return;
    };
    // For every accepted literal, formatting must preserve all parsed components.
    let formatted = first.to_string();
    let second = DIDURIComponents::try_from(formatted.as_str()).expect("formatted DID must parse");
    assert_eq!(second.hostname, first.hostname);
    assert_eq!(second.port_o, first.port_o);
    assert_eq!(second.path_o, first.path_o);
    assert_eq!(second.root_self_hash, first.root_self_hash);
    assert_eq!(second.query_self_hash_o, first.query_self_hash_o);
    assert_eq!(second.query_version_id_o, first.query_version_id_o);
    assert_eq!(second.fragment_o, first.fragment_o);
    assert_eq!(second.relative_resource_o, first.relative_resource_o);
}

// Generated cases must succeed. Their expected fields are known before parsing.
fn check_generated_uri(data: &[u8]) {
    let mut header = [0; 7];
    let n = data.len().min(header.len());
    header[..n].copy_from_slice(&data[..n]);
    let [flags, p0, p1, v0, v1, v2, v3] = header;

    // The five low bits select the host, root, query hash, version and fragment.
    let (scheme, host) = if flags & 1 == 0 {
        ("https", "example.com")
    } else {
        ("http", "localhost")
    };
    let root = ROOTS[usize::from((flags >> 1) & 1)];
    let port = u16::from_be_bytes([p0, p1]);
    let port = (port != 0).then_some(port);
    let version = (flags & 8 != 0).then_some(u32::from_be_bytes([v0, v1, v2, v3]));
    let hash = (flags & 4 != 0).then_some(if version == Some(0) { root } else { UPDATE });
    let fragment = (flags & 16 != 0).then_some("key-1");

    // Build both paths from the original segments so the parser cannot supply its own answer.
    let segments: Vec<_> = data.iter().skip(7).take(4).map(u8::to_string).collect();
    let path = (!segments.is_empty()).then(|| segments.join(":"));
    let mut did = format!("did:webplus:{host}");
    let mut url = format!("{scheme}://{host}");
    if let Some(port) = port {
        did.push_str(&format!("%3A{port}"));
        url.push_str(&format!(":{port}"));
    }
    if let Some(path) = &path {
        did.push_str(&format!(":{path}"));
        url.push_str(&format!("/{}", segments.join("/")));
    }
    did.push_str(&format!(":{root}"));
    url.push_str(&format!("/{root}/did-documents.jsonl"));
    let base = DIDStr::new_ref(&did).expect("the generated DID must be valid");
    assert_eq!(base.resolution_url_for_did_documents_jsonl(None), url);

    let mut uri = did;
    if let Some(hash) = hash {
        uri.push_str(&format!("?selfHash={hash}"));
    }
    if let Some(version) = version {
        uri.push(if hash.is_some() { '&' } else { '?' });
        uri.push_str(&format!("versionId={version}"));
    }
    if let Some(fragment) = fragment {
        uri.push('#');
        uri.push_str(fragment);
    }

    check_canonical_uri(
        &uri,
        Expected {
            host,
            port,
            path: path.as_deref(),
            root,
            hash,
            version,
            fragment,
        },
    );
}

fn check_canonical_uri<'a>(uri: &'a str, expected: Expected<'_>) -> DIDURIComponents<'a> {
    let resource = expected.fragment.map(|key| format!("#{key}"));
    let parsed = DIDURIComponents::try_from(uri).expect("the DID URL must parse");
    assert_eq!(parsed.hostname, expected.host);
    assert_eq!(parsed.port_o, expected.port);
    assert_eq!(parsed.path_o, expected.path);
    assert_eq!(parsed.root_self_hash.as_str(), expected.root);
    assert_eq!(parsed.query_self_hash_o.map(|h| h.as_str()), expected.hash);
    assert_eq!(parsed.query_version_id_o, expected.version);
    assert_eq!(parsed.fragment_o, expected.fragment);
    assert_eq!(parsed.relative_resource_o, resource.as_deref());
    assert_eq!(parsed.to_string(), uri);
    parsed
}

#[cfg(test)]
mod tests {
    use super::check_uri;

    #[test]
    fn all_uri_flags_with_and_without_a_port_and_path() {
        for flags in 0..32 {
            check_uri(&[flags]);
            check_uri(&[flags, 0, 1]);
            check_uri(&[flags, 0, 0, 0, 0, 0, 0, 1]);
            check_uri(&[flags, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 1, 10, 255]);
        }
    }

    #[test]
    fn literal_versions_and_keys_have_independent_expectations() {
        let text = include_str!("../seeds/did_uri/literal");
        assert!(super::literal_fields(text).is_some());
        let (prefix, _) = text.split_once("versionId=").unwrap();
        for (version, key) in [(1, "0"), (3, "key-1"), (u32::MAX, "key-2")] {
            let uri = format!("{prefix}versionId={version}#{key}");
            let expected = super::literal_fields(&uri).unwrap();
            assert_eq!(expected.version, Some(version));
            assert_eq!(expected.fragment, Some(key));
            check_uri(uri.as_bytes());
        }
        check_uri(b"did:webplus:example.com");
        check_uri(text.replace("did:webplus:", "did:web:").as_bytes());
    }
}
