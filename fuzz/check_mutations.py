"""Check that a saved input detects each one-line change in a temporary copy."""

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "fuzz/src/uri.rs": ("did_uri", "check_uri"),
    "fuzz/src/update_rules.rs": ("update_rules", "check_update_rules"),
}
MUTANT = re.compile(r"// mutant: ((?:[\w-]+/)+[\w-]+\.rs):(\d+) `([^`]+)` -> `([^`]*)`")
INPUT = re.compile(r"// input: ([\w-]+)")
CARGO = ["cargo", "test", "--locked", "-p", "did-webplus-fuzz", "--test"]


def records(source):
    # Each assertion or parsing expectation has its records directly above it.
    lines = source.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0].splitlines()
    for i, line in enumerate(lines):
        if line.strip().startswith("//"):
            continue
        if not re.search(r"\b(?:assert(?:_eq|_ne)?|panic)!|\.(?:expect|unwrap)\(", line):
            continue
        if lines[i - 1].strip().startswith("// not a property: "):
            continue
        change = MUTANT.fullmatch(lines[i - 2].strip())
        seed = INPUT.fullmatch(lines[i - 1].strip())
        if not change or not seed:
            raise SystemExit(f"{source}:{i + 1} needs a mutant and an input")
        yield i + 1, change.groups(), seed[1]


def check_change(work, source, line, change, seed):
    target, function = TARGETS[source]
    name, number, old, new = change
    path = work / name
    original = path.read_bytes()
    lines = original.decode().splitlines(keepends=True)
    i = int(number) - 1
    if not 0 <= i < len(lines) or lines[i].count(old) != 1:
        raise SystemExit(f"Check the mutation at {name}:{number} for {source}:{line}")
    lines[i] = lines[i].replace(old, new)

    # Run only the named seed. A different failing input cannot satisfy the test.
    (work / "fuzz/tests/one_seed.rs").write_text(
        f'#[test] fn replay() {{ did_webplus_fuzz::{function}('
        f'include_bytes!("../seeds/{target}/{seed}")); }}\n'
    )
    try:
        path.write_bytes("".join(lines).encode())
        result = subprocess.run(
            [*CARGO, "one_seed"],
            cwd=work,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=120,
        )
    finally:
        path.write_bytes(original)

    location = f"{source}:{line}"
    output = result.stdout.replace("\\", "/")
    if result.returncode != 101 or f"panicked at {location}:" not in output:
        raise SystemExit(f"{output}\nExpected a panic at {location} for {seed}")
    print(f"PASS {target}/{seed} detected the change at {name}:{number} in {source}:{line}")


def main():
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).split(b"\0")
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for item in filter(None, files):
            path = Path(item.decode())
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / path, work / path)

        subprocess.run([*CARGO, "seeds"], cwd=work, check=True)
        count = 0
        for source in TARGETS:
            cases = list(records(work / source))
            if not cases:
                raise SystemExit(f"No property checks found in {source}")
            for line, change, seed in cases:
                check_change(work, source, line, change, seed)
                count += 1
        subprocess.run([*CARGO, "seeds"], cwd=work, check=True)
        print(f"All {count} mutations failed at the expected check. All original seeds passed.")


if __name__ == "__main__":
    main()
