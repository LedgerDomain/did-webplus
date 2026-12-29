# Core property checks

Run the checks from the repository root with stable Rust.

```sh
cargo test --locked -p did-webplus-fuzz
```

The tests and both cargo-fuzz targets use the same functions. Each function
takes a byte slice. Its result depends only on that input. The checks use
public test data and need no clock, database, network access or private keys.

## Trust boundaries

Treat DID URLs from callers and document histories from registries as untrusted.
A Full resolver must validate each document before it uses its update rules.
For an update, the [core validator](../did-webplus/core/src/did_document.rs)
checks the proofs and applies the **previous** document's policy.

These checks cover URL handling and a subset of policy evaluation.
They assume that the caller has verified the signers and selected the correct
predecessor. They do not verify signatures, validate an entire history or
detect forks. Passing the tests gives evidence for the cases run. A proof
would have to establish the stated properties for every input in its domain.

## Update authorization

[`update_rules`](src/update_rules.rs) checks the [weighted threshold rule](https://ledgerdomain.github.io/did-webplus-spec/#update-rules)
for two to four distinct keys. The test sums the weights of approved keys
once per key in a 64-bit integer. The public evaluator must accept exactly
when this sum reaches the threshold. A duplicate proof or a proof for an
unrelated key must add no weight. A policy that disallows updates must
reject the same proofs.

| Bytes, starting at zero | Meaning |
| --- | --- |
| 0 | Bits 0 to 3 select signers. Bit 4 repeats the first selected signer, if any. Bit 5 adds an unrelated signer. |
| 1 to 2 | Read a big-endian integer. The threshold is one plus its remainder after division by the total weight. |
| 3 to 6 | Use one weight per byte. Supply at least two weights. Replace a missing or zero weight with one. |

Missing header bytes are zero. Only the first four weight bytes are used. Each threshold is
between one and the total weight. The unit test enumerates all signer sets
and feasible thresholds for weights one and two, with all four combinations
of extra proof flags. This gives 7,488 cases. The [saved inputs](seeds/update_rules)
also exercise weights of 255 and a threshold of 1,020.

## DID URLs

[`did_uri`](src/uri.rs) has two input forms.

- **Literal.** Inputs starting with `did:` go to the parser if they are valid
  UTF-8 and at most 2,048 bytes long. The parser must reject a different
  method or a URL with no colon after `did:webplus:`. The method requires
  a separator before the [root hash](https://ledgerdomain.github.io/did-webplus-spec/#method-specific-identifier).
  It must accept the [sample URL](seeds/did_uri/literal) with any positive
  32-bit version in decimal without leading zeros and any nonempty fragment
  of ASCII letters, digits and hyphens. The test derives all expected fields
  from that pattern. Other literals may be rejected. For every accepted URL,
  formatting and parsing again must preserve all components.
- **Generated.** All other inputs select a valid identifier. The test constructs
  the expected fields and [microledger address](https://ledgerdomain.github.io/did-webplus-spec/#did-to-url-mapping)
  from the input before parsing. The parser must accept the identifier, return
  each expected field and reproduce the canonical text. The URL builder must
  return the expected address without a scheme override.

| Bytes, starting at zero | Meaning for generated inputs |
| --- | --- |
| 0 | Bits 0 to 4 select localhost, the second root hash, a query hash, a version and a key fragment, respectively. |
| 1 to 2 | Big-endian port. Zero omits the port. |
| 3 to 6 | Big-endian version number. |
| 7 to 10 | Each byte adds a decimal path segment. |

Fill missing header bytes with zero. Use up to four path segments. The unit
test covers all 32 flag combinations with and without a port and a path.
These examples do not specify the complete hostname or path grammar.

## Required inputs

The [replay tests](tests/seeds.rs) check the name and bytes of each required
input. They also run any additional files in the two seed directories.

| Property | Saved inputs |
| --- | --- |
| Reject insufficient weight and accept equal or greater weight | `no-signers`, `below-threshold`, `at-threshold`, `above-threshold` (three keys) |
| Ignore extra proofs, separately and together | `duplicate-only`, `unrelated-only`, `duplicate-and-unrelated` |
| Require all four keys at the maximum threshold | `all-signers`, `missing-signer` |
| Reject updates when the policy disables them | All policy inputs |
| Map a generated DID to its address and preserve each field | `https`, `hash-only`, `version-zero`, `max-port-and-version`, `local-port-path-query-fragment` |
| Accept known literal URLs and preserve the document and key | `literal`, `second-key` |
| Reject the wrong method and a missing root separator | `wrong-method`, `missing-root` |

## Replay instrumented builds

The optional `fuzzing` feature enables libFuzzer. On Linux with a C++ compiler,
use the following commands to run the saved inputs once. A dependency of
cargo-fuzz requires Rust 1.91 or later. The nightly compiler builds the
two targets with the workspace lock file.

```sh
rustup toolchain install nightly-2025-07-16 --profile minimal
rustup toolchain install 1.91.1 --profile minimal
cargo +1.91.1 install cargo-fuzz --version 0.13.2 --locked
cargo +nightly-2025-07-16 fuzz run --dev --features fuzzing update_rules fuzz/seeds/update_rules/*
cargo +nightly-2025-07-16 fuzz run --dev --features fuzzing did_uri fuzz/seeds/did_uri/*
```

Replace the final wildcard with a file name to replay one input. Keep the
saved inputs separate from the generated corpus in `fuzz/corpus/`.

CI runs both instrumented targets on the saved inputs and checks that
`Cargo.lock` stays unchanged. It also runs the mutation tests and builds
the property library for `riscv64gc-unknown-linux-gnu`.
This checks that the Rust code compiles for that target. It does not link
or execute a RISC-V test binary.

## Check that each property can detect an error

Run the mutation tests with Git, Python 3 and stable Rust.

```sh
python3 fuzz/check_mutations.py
```

The script copies the tracked files from the working tree to a temporary
directory. It runs all the saved inputs before and after the changes.
Each `mutant:` comment identifies a file, a line and a replacement. The
`input:` comment names the saved input that must detect the change.
For example, replacing `>=` with `>` in the evaluator must cause the
threshold check to fail on `at-threshold`.

The script changes one line at a time and restores it after each test.
It requires a panic at the recorded check. A build error or a panic at
another line fails the test. Keep the records directly above each check
and update their line numbers when the code moves. The fixture key check
only validates constant test data.
