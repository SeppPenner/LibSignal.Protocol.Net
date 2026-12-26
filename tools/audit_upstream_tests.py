#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate the test function ledger and verify the Android file inventory."""

import argparse
from collections import Counter
from pathlib import Path
import re


CRATES = ("net", "attest", "keytrans", "message-backup")
STATES = ("ported", "covered", "not applicable", "open")
ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "PortingTests.md"
PORTING = ROOT / "Porting.md"
START = "<!-- upstream-test-totals -->"
END = "<!-- /upstream-test-totals -->"
RUST_ATTRIBUTE = re.compile(r"#\[\s*([\w:]+)")
RUST_FN = re.compile(r"\bfn\s+(\w+)\s*(?=\(|<)")
TEST_ATTRIBUTES = {
    "test", "test_case", "test_case::test_case", "test_matrix",
    "tokio::test", "test_log::test", "dir_test",
}
JVM_TEST = re.compile(r"(?m)^[ \t]*@(?:org\.junit\.)?Test\b")
KOTLIN_FN = re.compile(r"\bfun\s+(`[^`\r\n]+`|\w+)\s*\(")
JAVA_FN = re.compile(r"\bvoid\s+(\w+)\s*\(")
ROW = re.compile(r"^\| `([^`]+)` \| (ported|covered|not applicable|open) \| (.*) \|$")
FILE_ROW = re.compile(r"^\| `([^`]+)` \| (ported|intentionally replaced|not applicable) \| (.+) \|$")
ANDROID_PACKAGE = "java/org/whispersystems/signalservice/"

# Keep newlines and offsets so attributes, declarations and diagnostics refer to the
# original file. Backtick identifiers are Kotlin names, not quoted string contents.
LEXEME = re.compile(
    r"//[^\n]*|/\*|(?:b|c)?r(?P<hash>\#*)\"|"
    r'\"\"\"[\s\S]*?\"\"\"|"(?:\\[\s\S]|[^"\\])*"|'
    r"'(?:\\(?:u\{[\da-fA-F]+\}|u[\da-fA-F]{4}|x[\da-fA-F]{2}|.)|[^'\\\r\n])'"
)


def mask_literals(source):
    result = []
    offset = 0
    while match := LEXEME.search(source, offset):
        begin, end = match.span()
        if match[0] == "/*":
            depth = 1
            for block in re.finditer(r"/\*|\*/", source[end:]):
                depth += 1 if block[0] == "/*" else -1
                if depth == 0:
                    end += block.end()
                    break
            else:
                raise ValueError("Unterminated block comment")
        elif match["hash"] is not None:
            delimiter = '"' + match["hash"]
            closing = source.find(delimiter, end)
            if closing < 0:
                raise ValueError("Unterminated Rust raw string")
            end = closing + len(delimiter)
        result.append(source[offset:begin])
        result.append(re.sub(r"[^\n]", " ", source[begin:end]))
        offset = end
    result.append(source[offset:])
    return "".join(result)


def close_group(source, start, opening, closing):
    depth = 1
    for token in re.finditer(re.escape(opening) + "|" + re.escape(closing), source[start:]):
        depth += 1 if token[0] == opening else -1
        if depth == 0:
            return start + token.end()
    raise ValueError(f"Unclosed {opening} at offset {start}")


def rust_functions(source):
    masked = mask_literals(source)
    functions = {}
    offset = 0
    while match := RUST_ATTRIBUTE.search(masked, offset):
        markers = []
        while match:
            offset = close_group(masked, match.end(), "[", "]")
            if match[1] in TEST_ATTRIBUTES:
                markers.append(match[1])
            match = re.compile(r"\s*#\[\s*([\w:]+)").match(masked, offset)
        if markers:
            prefix = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?", masked[offset:])
            declaration = RUST_FN.match(masked, offset + prefix.end())
            if declaration is None:
                raise ValueError(f"Test attribute without a function at offset {offset}")
            functions[declaration.start()] = declaration[1]

    for macro in re.finditer(r"\bproptest!\s*\{", masked):
        end = close_group(masked, macro.end(), "{", "}")
        pos = macro.end()
        while match := RUST_FN.search(masked, pos, end):
            functions[match.start()] = match[1]
            body = masked.find("{", match.end(), end)
            pos = close_group(masked, body + 1, "{", "}")
    return [(name, source.count("\n", 0, pos) + 1) for pos, name in sorted(functions.items())]


def android_functions(source, kotlin):
    masked = mask_literals(source)
    pattern = KOTLIN_FN if kotlin else JAVA_FN
    tests = []
    for annotation in JVM_TEST.finditer(masked):
        start = annotation.end()
        arguments = re.compile(r"[^\S\n]*\(").match(masked, start)
        if arguments:
            start = close_group(masked, arguments.end(), "(", ")")
        declaration = pattern.search(masked, start)
        boundary = JVM_TEST.search(masked, start)
        if declaration is None or boundary and boundary.start() < declaration.start():
            raise ValueError(f"JUnit annotation without a method at offset {start}")
        name = declaration[1].strip("`")
        tests.append((name, source.count("\n", 0, declaration.start()) + 1))
    return tests


def inventory(root, patterns, parse):
    modules = {}
    for path in sorted({p for pattern in patterns for p in root.rglob(pattern)}):
        try:
            tests = parse(path, path.read_text(encoding="utf-8-sig"))
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from error
        if not tests:
            continue
        counts = Counter(name for name, _ in tests)
        modules[path.relative_to(root).as_posix()] = [
            f"{name}:{line}" if counts[name] > 1 else name for name, line in tests
        ]
    return modules


def verify_android_files(root, porting):
    start = porting.index("## Stage 9d coverage")
    stop = porting.index("## Upstream function reconciliation", start)
    lines = porting[start:stop].splitlines()
    files = {"main": {}, "test": {}}
    tree = None
    for line in lines:
        if heading := re.fullmatch(r"### `src/(main|test)`", line):
            tree = heading[1]
        elif tree and line.startswith("| `"):
            row = FILE_ROW.fullmatch(line)
            if row is None:
                raise ValueError(f"Invalid Android src/{tree} inventory row: {line}")
            path = row[1]
            if not path.startswith(("java/", "protowire/", "resources/")):
                path = ANDROID_PACKAGE + path
            if path in files[tree]:
                raise ValueError(f"Duplicate Android src/{tree} entry: {path}")
            files[tree][path] = row[2]
    for tree, documented in files.items():
        sources = root / tree
        actual = {p.relative_to(sources).as_posix() for p in sources.rglob("*") if p.is_file()}
        missing = sorted(actual - documented.keys())
        extra = sorted(documented.keys() - actual)
        if missing or extra:
            raise ValueError(f"Android src/{tree} inventory mismatch. Missing: {missing}. Extra: {extra}")
        counts = Counter(documented.values())
        print(f"Android src/{tree}: {len(actual)} files, {counts['ported']} ported, "
              f"{counts['intentionally replaced']} intentionally replaced, {counts['not applicable']} excluded")


def verify_android_network_files(root, porting):
    start = porting.index("## Android network production inventory")
    stop = porting.index("\n## ", start + 1)
    documented = re.findall(r"^\| `lib/network/([^`]+)` \|", porting[start:stop], re.MULTILINE)
    if len(set(documented)) != len(documented):
        raise ValueError("Duplicate Android lib/network inventory entry")
    candidates = list(root.glob("*.gradle.kts")) + list((root / "src/main").rglob("*"))
    actual = {p.relative_to(root).as_posix() for p in candidates if p.is_file()}
    if not actual or set(documented) != actual:
        missing = sorted(actual - set(documented))
        extra = sorted(set(documented) - actual)
        raise ValueError(f"Android lib/network inventory mismatch. Missing: {missing}. Extra: {extra}")
    print(f"Android lib/network: {len(actual)} production files")


def verify_managed_evidence(ledger):
    qualified = re.compile(r"`([A-Z]\w*Tests)\.([A-Z]\w*)`")
    declared = re.compile(r"(?m)^\s*public\s+(?:async\s+)?(?:void|Task|ValueTask)\s+(\w+)\s*\(")
    evidence = {f"{owner}.{method}" for owner, method in qualified.findall(ledger)}
    available = set()
    for project in (ROOT / "src").glob("*Tests"):
        for path in project.rglob("*.cs"):
            if {"bin", "obj"} & set(path.relative_to(project).parts):
                continue
            source = path.read_text(encoding="utf-8-sig")
            owners = re.findall(r"\bclass\s+([A-Z]\w*Tests)\b", source)
            methods = declared.findall(source)
            available.update(f"{owner}.{method}" for owner in owners for method in methods)
    if missing := sorted(evidence - available):
        raise ValueError(f"Unknown managed test evidence: {missing}")
    print(f"Managed test evidence: {len(evidence)} qualified test methods")


def existing_rows():
    rows = {}
    module = None
    for line in LEDGER.read_text(encoding="utf-8").splitlines() if LEDGER.exists() else []:
        if line.startswith("### `") and line.endswith("`"):
            module = line[5:-1]
        elif row := ROW.match(line):
            key = module, row[1]
            if key in rows:
                raise ValueError(f"Duplicate ledger entry: {key}")
            rows[key] = row[2], row[3]
    return rows


def render(groups, previous):
    lines = [
        "# Upstream test function ledger",
        "",
        "The pinned sources are libsignal v0.110.0 and Signal-Android v8.40.2.",
        "Each row counts one declared test function. Multiple case attributes or",
        "property inputs on a function count once. A row is open until every",
        "applicable case under the function has been reconciled.",
        "",
        "Regenerate with `python tools/audit_upstream_tests.py <reference directory>`.",
        "The script retains the existing review entries by source path and function.",
        "",
    ]
    totals = []
    for group, modules in groups.items():
        counts = Counter()
        lines += [f"## {group}", ""]
        for module, methods in modules.items():
            path = f"{group}/{module}"
            lines += [
                f"### `{path}`", "",
                "| Upstream test function | Disposition | C# evidence or reason |",
                "|---|---|---|",
            ]
            for name in methods:
                status, evidence = previous.pop((path, name), ("open", "Body comparison pending."))
                if status != "open" and not evidence.strip():
                    raise ValueError(f"Missing evidence for {path}::{name}")
                counts[status] += 1
                lines.append(f"| `{name}` | {status} | {evidence} |")
            lines.append("")
        totals.append((group, sum(counts.values()), *(counts[state] for state in STATES)))
    if previous:
        raise ValueError(f"Ledger entries missing from reference checkout: {sorted(previous)}")
    return "\n".join(lines), totals


def update_porting(totals):
    original = PORTING.read_text(encoding="utf-8")
    rows = [
        START,
        "| Upstream tree | Functions | Ported | Covered by named test | Not applicable | Open |",
        "|---|---:|---:|---:|---:|---:|",
        *("| `{}` | {} | {} | {} | {} | {} |".format(*row) for row in totals),
        END,
    ]
    table = "\n".join(rows)
    if START not in original:
        return original + "\n## Upstream function reconciliation\n\n" + (
            "The [function ledger](PortingTests.md) is generated from the pinned source trees.\n"
            "Totals count test declarations. Parameter rows and property samples are\n"
            "reconciled under their declaring function.\n\n"
        ) + table + "\n"
    start = original.index(START)
    end = original.index(END, start) + len(END)
    return original[:start] + table + original[end:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="directory containing libsignal and signal-android")
    parser.add_argument("--check", action="store_true", help="check the ledger and totals without writing")
    args = parser.parse_args()
    groups = {}
    for name in CRATES:
        root = args.reference / "libsignal" / "rust" / name
        groups[f"rust/{name}"] = inventory(root, ("*.rs",), lambda _, source: rust_functions(source))
    root = args.reference / "signal-android" / "lib" / "libsignal-service" / "src"
    groups["Android src/test"] = inventory(
        root / "test", ("*.java", "*.kt"), lambda path, source: android_functions(source, path.suffix == ".kt")
    )
    if any(not modules for modules in groups.values()):
        raise ValueError("One or more reference source trees contain no test declarations")
    ledger, totals = render(groups, existing_rows())
    porting = update_porting(totals)
    verify_android_files(root, porting)
    verify_android_network_files(root.parent.parent / "network", porting)
    verify_managed_evidence(ledger)
    if args.check:
        if ledger != LEDGER.read_text(encoding="utf-8") or porting != PORTING.read_text(encoding="utf-8"):
            raise SystemExit("The upstream test ledger or totals are out of date")
    else:
        LEDGER.write_text(ledger, encoding="utf-8")
        PORTING.write_text(porting, encoding="utf-8")
    for group, total, ported, covered, excluded, pending in totals:
        print(f"{group}: {total} functions, {ported} ported, {covered} covered, {excluded} excluded, {pending} open")


if __name__ == "__main__":
    main()
