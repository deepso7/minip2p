#!/usr/bin/env python3
"""Mechanically enforce minip2p's repository invariants.

Each check turns an architectural or release rule into a CI failure:

- the four-layer dependency DAG, with every workspace crate classified;
- sans-I/O purity of layer 1 and 2 sources outside `std`/test gates;
- no `async` or `.await` in Rust;
- the exact `unsafe_code` budget (one socket-buffer site and napi-rs only);
- `no_std` crates listed in check-targets.sh and affected.py;
- minip2p-rs features covered by the feature matrix and the `no_std` checks;
- `EndpointEvent`, `P2pEvent`, and TypeScript `P2pEvent_Tags` in step;
- fuzz coverage of every public layer 1 wire decoder from `fuzz_target!`;
- relative markdown links in root docs and READMEs resolve on disk.

Run from anywhere; exits non-zero and lists every violation found.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

LAYERS: dict[str, int | None] = {
    "minip2p-identity": 1,
    "minip2p-core": 1,
    "minip2p-smoltcp": 1,
    "minip2p-transport": 1,
    "minip2p-tls": 1,
    "minip2p-multistream-select": 1,
    "minip2p-secure-mux": 1,
    "minip2p-circuit": 1,
    "minip2p-ping": 1,
    "minip2p-identify": 1,
    "minip2p-relay": 1,
    "minip2p-mdns": 1,
    "minip2p-discovery": 1,
    "minip2p-swarm": 2,
    "minip2p-nat": 2,
    "minip2p-relay-server": 2,
    "minip2p-pubsub": 2,
    "minip2p-quic": 3,
    "minip2p-tcp": 3,
    "minip2p-webtransport": 3,
    "minip2p-rs": 4,
    "minip2p-ffi-core": 4,
    "minip2p-ffi": 4,
    "minip2p-nodejs": 4,
    "minip2p-web": 4,
    "minip2p-test-support": None,
    "minip2p-example-common": None,
    "minip2p-chat": None,
    "minip2p-mdns-demo": None,
    "minip2p-peer": None,
    "minip2p-relay-server-example": None,
}

ALLOWED_LAYERS: dict[int, frozenset[int]] = {
    1: frozenset({1}),
    2: frozenset({1, 2}),
    3: frozenset({1, 3}),
    4: frozenset({1, 2, 3, 4}),
}

LAYER_OVERRIDES: dict[str, frozenset[int]] = {
    "minip2p-swarm": frozenset({1}),
}

SANS_IO_FORBIDDEN = re.compile(
    r"\bstd::(?:net|thread|fs)\b"
    r"|\bstd::time::(?:Instant|SystemTime)\b"
    r"|\bstd::time::\{[^}]*\b(?:Instant|SystemTime)\b"
    r"|\bgetrandom(?:::|\s*;|\s+as\b)"
)
SANS_IO_GROUPED_STD = re.compile(r"\bstd::\{")
SANS_IO_GROUPED_ITEM = re.compile(
    r"\b(?:net|thread|fs)\b"
    r"|\btime::(?:Instant|SystemTime)\b"
    r"|\btime::\{[^}]*\b(?:Instant|SystemTime)\b"
)

RUST_ROOTS = ("crates/", "transports/", "examples/", "fuzz/")

ASYNC_PATTERN = re.compile(r"(?<!r#)\basync\s+(?:fn|move|\{|\|)|\.await\b")

UNSAFE_FILE = "transports/quic/src/socket.rs"
UNSAFE_LINT_EXCEPTIONS = frozenset({"minip2p-quic", "minip2p-nodejs"})
UNSAFE_ATTR = re.compile(r"\b(?:allow|expect)\(\s*unsafe_code\b")
UNSAFE_KEYWORD = re.compile(r"\bunsafe\b")

NO_STD_ATTR = re.compile(r'#!\[(?:cfg_attr\(\s*not\(\s*feature\s*=\s*"std"\s*\)\s*,\s*no_std\s*\)|no_std)\]')

ENDPOINT_PACKAGE = "minip2p-rs"
UNMATRIXED_FEATURES = frozenset({"default", "std", "_peer-book", "quic"})
NON_PORTABLE_FEATURES = frozenset({"default", "std", "quic", "bench", "_peer-book"})

ENDPOINT_EVENT_FILE = "crates/minip2p/src/portable/event_stream.rs"
FFI_EVENTS_FILE = "crates/ffi-core/src/events.rs"
TS_TYPES_FILE = "bindings/ts/core/src/types.ts"

FUZZ_WIRE_TARGET = "fuzz/fuzz_targets/wire_inputs.rs"
WIRE_DECODER = re.compile(r"\bpub\s+(?:const\s+)?fn\s+((?:decode|parse|from_bytes)\w*)")
FUZZED_VIA_PARENT: dict[str, str] = {
    "minip2p_core::decode_frame": "minip2p_relay::decode_frame and dcutr::decode_frame",
    "minip2p_identity::decode_base16": "Multiaddr text parsing (/certhash)",
    "minip2p_identity::decode_base32": "Multiaddr text parsing (/p2p, /certhash)",
    "minip2p_identity::decode_base58btc": "Multiaddr text parsing (/p2p, /certhash)",
    "PeerId::from_bytes": "Multiaddr text parsing (/p2p)",
    "Peer::decode": "HopMessage::decode and StopMessage::decode",
    "Reservation::decode": "HopMessage::decode",
    "Limit::decode": "HopMessage::decode and StopMessage::decode",
}

MD_LINK = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
MD_LINK_ROOTS = (
    "AGENTS.md",
    "CHANGELOG.md",
    "README.md",
    "crates",
    "transports",
    "examples",
    "infra",
    "bindings/ts",
    "tests",
    "scripts",
)

GATE_TEST = frozenset({"test"})
GATE_STD = frozenset({"test", 'feature = "std"'})


@dataclass(frozen=True)
class Package:
    """A workspace member: name, repo-relative directory, internal normal deps."""

    name: str
    dir: str
    deps: tuple[str, ...]


def load_packages(root: Path = ROOT) -> list[Package]:
    """Return workspace members from `cargo metadata --no-deps`."""
    raw = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    data = json.loads(raw)
    names = {pkg["name"] for pkg in data["packages"]}
    packages = []
    for pkg in data["packages"]:
        directory = Path(pkg["manifest_path"]).parent.resolve().relative_to(root.resolve()).as_posix()
        deps = tuple(
            sorted({dep["name"] for dep in pkg["dependencies"] if dep["kind"] is None and dep["name"] in names})
        )
        packages.append(Package(pkg["name"], directory, deps))
    return packages


RAW_STRING = re.compile(r'b?r(#*)"')
CHAR_LITERAL = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")


def strip_rust(src: str, keep_strings: bool = False) -> str:
    """Blank Rust comments (and string/char literals unless `keep_strings`).

    The result has the same length and line structure as `src`, so offsets
    and line numbers carry over.
    """
    out = list(src)
    n = len(src)

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            end = src.find("\n", i)
            end = n if end == -1 else end
            blank(i, end)
            i = end
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c in "br" and (raw := RAW_STRING.match(src, i)):
            close = '"' + raw.group(1)
            end = src.find(close, raw.end())
            end = n if end == -1 else end + len(close)
            if not keep_strings:
                blank(i, end)
            i = end
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            if not keep_strings:
                blank(i, j + 1)
            i = j + 1
        elif c == "'":
            char = CHAR_LITERAL.match(src, i)
            if char:
                if not keep_strings:
                    blank(i, char.end())
                i = char.end()
            else:
                i += 1
        elif c.isalnum() or c == "_":
            j = i
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            i = j
        else:
            i += 1
    return "".join(out)


def matching_delim(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Index of the delimiter matching `text[open_idx]`, or `-1` if unbalanced."""
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top_level(text: str) -> list[str]:
    """Split comma-separated cfg arguments at parenthesis depth 0."""
    parts: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(text):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "," and depth == 0:
            part = text[start:i].strip()
            if part:
                parts.append(part)
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def is_gate(condition: str, atoms: frozenset[str]) -> bool:
    """Whether `cfg(condition)` only compiles when one of `atoms` holds."""
    cond = re.sub(r"\s+", " ", condition.strip()).replace("( ", "(").replace(" )", ")")
    if cond in atoms:
        return True
    if cond.startswith("all(") and matching_delim(cond, 3, "(", ")") == len(cond) - 1:
        return any(is_gate(part, atoms) for part in split_top_level(cond[4:-1]))
    if cond.startswith("any(") and matching_delim(cond, 3, "(", ")") == len(cond) - 1:
        parts = split_top_level(cond[4:-1])
        return bool(parts) and all(is_gate(part, atoms) for part in parts)
    return False


CFG_ATTR = re.compile(r"#\[\s*cfg\s*\((.*?)\)\s*\]", re.DOTALL)
INNER_CFG = re.compile(r"#!\[\s*cfg\s*\((.*?)\)\s*\]", re.DOTALL)


def item_end(bare: str, start: int) -> int:
    """Offset just past the item that begins at or after `start` in `bare`."""
    depth = 0
    i = start
    n = len(bare)
    while i < n:
        c = bare[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "}":
            return i
        elif depth == 0 and c == ";":
            return i + 1
        elif depth == 0 and c == "{":
            braces = 0
            while i < n:
                if bare[i] == "{":
                    braces += 1
                elif bare[i] == "}":
                    braces -= 1
                    if braces == 0:
                        return i + 1
                i += 1
            return n
        i += 1
    return n


def remove_gated_items(src: str, atoms: frozenset[str]) -> str:
    """Return `src` stripped of comments and literals, with items behind a
    gating `#[cfg(...)]` blanked."""
    code = strip_rust(src, keep_strings=True)
    bare = strip_rust(src)
    out = list(bare)
    covered = 0
    for match in CFG_ATTR.finditer(code):
        if match.start() < covered or not is_gate(match.group(1), atoms):
            continue
        covered = item_end(bare, match.end())
        for k in range(match.start(), covered):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


MOD_DECL = re.compile(r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")
PATH_ATTR = re.compile(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]')


def gated_paths(src_dir: Path, atoms: frozenset[str]) -> set[Path]:
    """Module files and directories under `src_dir` compiled only behind a gate."""
    gated: set[Path] = set()
    for file in sorted(src_dir.rglob("*.rs")):
        code = strip_rust(file.read_text(encoding="utf-8"), keep_strings=True)
        if any(is_gate(m.group(1), atoms) for m in INNER_CFG.finditer(code)):
            gated.add(file)
        owns_dir = file.name in {"lib.rs", "main.rs", "mod.rs"}
        module_dir = file.parent if owns_dir else file.parent / file.stem
        for decl in MOD_DECL.finditer(code):
            attrs, name = decl.groups()
            if not any(is_gate(m.group(1), atoms) for m in CFG_ATTR.finditer(attrs)):
                continue
            if path := PATH_ATTR.search(attrs):
                gated.add((file.parent / path.group(1)).resolve())
            else:
                gated.update({(module_dir / f"{name}.rs").resolve(), (module_dir / name).resolve()})
    return gated


def ungated_sources(src_dir: Path, atoms: frozenset[str]) -> list[Path]:
    """Rust files under `src_dir` not behind a gated module declaration."""
    gated = gated_paths(src_dir, atoms)

    def excluded(file: Path) -> bool:
        resolved = file.resolve()
        if resolved in gated:
            return True
        return any(parent in gated for parent in resolved.parents)

    return [file for file in sorted(src_dir.rglob("*.rs")) if not excluded(file)]


def line_of(text: str, offset: int) -> int:
    """1-based line number of `offset` in `text`."""
    return text.count("\n", 0, offset) + 1


def check_layers(packages: list[Package]) -> list[str]:
    """Every member is classified, and normal deps respect the layer DAG."""
    errors = []
    names = {pkg.name for pkg in packages}
    for name in sorted(set(LAYERS) - names):
        errors.append(f"layers: {name} is classified but is not a workspace member")
    for pkg in packages:
        if pkg.name not in LAYERS:
            errors.append(f"layers: {pkg.name} is unclassified; add it to LAYERS in scripts/check-invariants.py")
            continue
        layer = LAYERS[pkg.name]
        if layer is None:
            continue
        allowed = LAYER_OVERRIDES.get(pkg.name, ALLOWED_LAYERS[layer])
        for dep in pkg.deps:
            dep_layer = LAYERS.get(dep)
            if dep_layer is None or dep_layer not in allowed:
                where = "auxiliary/unclassified" if dep_layer is None else f"layer {dep_layer}"
                errors.append(f"layers: {pkg.name} (layer {layer}) depends on {dep} ({where})")
    return errors


SANS_IO_TIME_MOD = re.compile(r"\bstd::time(?:\s+as\s+(\w+))?\s*;")
SANS_IO_GROUPED_TIME_MOD = re.compile(r"(?:^|,)\s*time(?:\s+as\s+(\w+))?\s*(?=,|$)")


def find_sans_io_violations(bare: str) -> list[tuple[int, str]]:
    """Return `(offset, snippet)` for forbidden I/O, time, or entropy uses in `bare`."""
    hits: list[tuple[int, str]] = [(m.start(), m.group(0)) for m in SANS_IO_FORBIDDEN.finditer(bare)]
    time_aliases: set[str] = {m.group(1) or "time" for m in SANS_IO_TIME_MOD.finditer(bare)}
    for group in SANS_IO_GROUPED_STD.finditer(bare):
        close = matching_delim(bare, group.end() - 1, "{", "}")
        if close == -1:
            continue
        inner = bare[group.end() : close]
        for match in SANS_IO_GROUPED_ITEM.finditer(inner):
            hits.append((group.end() + match.start(), f"std::{{{match.group(0)}}}"))
        for match in SANS_IO_GROUPED_TIME_MOD.finditer(inner):
            time_aliases.add(match.group(1) or "time")
    for alias in sorted(time_aliases):
        for match in re.finditer(rf"(?<!::)\b{re.escape(alias)}::(?:Instant|SystemTime)\b", bare):
            hits.append((match.start(), match.group(0)))
    hits.sort(key=lambda item: item[0])
    return hits


def check_sans_io(root: Path, packages: list[Package]) -> list[str]:
    """Layer 1 and 2 sources outside `std`/test gates do no I/O, time, or entropy."""
    errors = []
    for pkg in packages:
        if LAYERS.get(pkg.name) not in (1, 2):
            continue
        src_dir = root / pkg.dir / "src"
        for file in ungated_sources(src_dir, GATE_STD):
            bare = remove_gated_items(file.read_text(encoding="utf-8"), GATE_STD)
            for offset, snippet in find_sans_io_violations(bare):
                rel = file.relative_to(root).as_posix()
                errors.append(
                    f"sans-io: {rel}:{line_of(bare, offset)}: `{snippet}` outside a std/test gate"
                )
    return errors


def tracked_rust_files(root: Path) -> list[str]:
    """Git-tracked `*.rs` files under RUST_ROOTS, repo-relative."""
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", *(f"{prefix}*.rs" for prefix in RUST_ROOTS)],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return sorted(path for path in out.split("\0") if path)


def check_async(root: Path, files: list[str]) -> list[str]:
    """No `async` blocks/fns or `.await` in Rust code."""
    errors = []
    for rel in files:
        bare = strip_rust((root / rel).read_text(encoding="utf-8"))
        for match in ASYNC_PATTERN.finditer(bare):
            errors.append(f"async: {rel}:{line_of(bare, match.start())}: `{match.group(0).strip()}` is forbidden")
    return errors


def check_unsafe(root: Path, packages: list[Package], files: list[str]) -> list[str]:
    """`unsafe_code` is forbidden workspace-wide except the two documented spots."""
    errors = []
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    if workspace.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code") != "forbid":
        errors.append('unsafe: Cargo.toml must set unsafe_code = "forbid" in [workspace.lints.rust]')
    for pkg in packages:
        manifest = tomllib.loads((root / pkg.dir / "Cargo.toml").read_text(encoding="utf-8"))
        lints = manifest.get("lints", {})
        if pkg.name in UNSAFE_LINT_EXCEPTIONS:
            if lints.get("rust", {}).get("unsafe_code") != "deny":
                errors.append(f'unsafe: {pkg.name} must set unsafe_code = "deny" in [lints.rust]')
        elif lints.get("workspace") is not True:
            errors.append(f"unsafe: {pkg.name} must set lints.workspace = true")
    for rel in files:
        bare = strip_rust((root / rel).read_text(encoding="utf-8"))
        attrs = len(UNSAFE_ATTR.findall(bare))
        keywords = len(UNSAFE_KEYWORD.findall(bare))
        expected = 1 if rel == UNSAFE_FILE else 0
        if attrs != expected:
            errors.append(f"unsafe: {rel} has {attrs} allow/expect(unsafe_code) attributes, expected {expected}")
        if keywords != expected:
            errors.append(f"unsafe: {rel} has {keywords} `unsafe` uses, expected {expected}")
    if UNSAFE_FILE not in files:
        errors.append(f"unsafe: {UNSAFE_FILE} is missing; update UNSAFE_FILE with the ADR 0019 exception")
    return errors


def shell_function(text: str, name: str) -> str:
    """Body of the shell function `name() { ... }` in `text`."""
    match = re.search(rf"^{re.escape(name)}\(\) \{{\n(.*?)^\}}", text, re.DOTALL | re.MULTILINE)
    if not match:
        raise RuntimeError(f"could not find {name}() in shell script")
    return match.group(1)


def python_constant(text: str, name: str) -> object:
    """Literal value assigned to the module-level `name` in Python `text`."""
    for node in ast.parse(text).body:
        target = node.target if isinstance(node, ast.AnnAssign) else None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
        if isinstance(target, ast.Name) and target.id == name and node.value is not None:
            return ast.literal_eval(node.value)
    raise RuntimeError(f"could not find {name} in Python source")


def check_nostd(root: Path, packages: list[Package]) -> list[str]:
    """Every `no_std` library is checked by check-targets.sh and affected.py."""
    targets = shell_function((root / "scripts/check-targets.sh").read_text(encoding="utf-8"), "nostd")
    target_packages = set(re.findall(r"-p\s+(\S+)", targets))
    roots = python_constant((root / "scripts/affected.py").read_text(encoding="utf-8"), "NOSTD_ROOTS")
    root_packages = {entry[0] for entry in roots}
    errors = []
    for pkg in packages:
        lib = root / pkg.dir / "src/lib.rs"
        if not lib.exists() or not NO_STD_ATTR.search(strip_rust(lib.read_text(encoding="utf-8"), keep_strings=True)):
            continue
        if pkg.name not in target_packages:
            errors.append(f"nostd: {pkg.name} is no_std but missing from nostd() in scripts/check-targets.sh")
        if pkg.name not in root_packages:
            errors.append(f"nostd: {pkg.name} is no_std but missing from NOSTD_ROOTS in scripts/affected.py")
    return errors


def matrix_features(text: str, package: str) -> set[str]:
    """Features any row of run-feature-matrix.sh enables for `package`."""
    match = re.search(r"matrix=\$\(cat <<'EOF'\n(.*?)\nEOF\n\)", text, re.DOTALL)
    if not match:
        raise RuntimeError("could not find the matrix table in scripts/run-feature-matrix.sh")
    features: set[str] = set()
    for line in match.group(1).splitlines():
        fields = line.strip().split("|")
        if len(fields) == 5 and fields[1] == package:
            features.update(f for f in fields[3].split(",") if f)
    return features


def nostd_endpoint_features(nostd_body: str, feature_table: dict[str, list[str]]) -> set[str]:
    """Features of `minip2p-rs` enabled (directly or transitively) in `nostd()`."""
    uncommented = "\n".join(re.sub(r"#.*$", "", line) for line in nostd_body.splitlines())
    direct: set[str] = set()
    for loop in re.finditer(r"\bfor\s+(\w+)\s+in\s+(.*?);\s*do\b(.*?)\bdone\b", uncommented, re.DOTALL):
        var, combos, body = loop.groups()
        uses_var = re.search(rf"--features\s+\"?\$\{{?{re.escape(var)}\}}?\"?", body)
        targets_endpoint = re.search(rf"\bcargo\s+check\b.*-p\s+{re.escape(ENDPOINT_PACKAGE)}\b", body, re.DOTALL)
        if uses_var and targets_endpoint:
            for combo in combos.split():
                direct.update(f for f in combo.split(",") if f)
    for line in uncommented.splitlines():
        if re.search(rf"\bcargo\s+check\b.*-p\s+{re.escape(ENDPOINT_PACKAGE)}\b", line):
            for match in re.finditer(r"--features\s+([^\s\"']+)", line):
                direct.update(f for f in match.group(1).split(",") if f and not f.startswith("$"))
    covered = set(direct)
    queue = list(direct)
    while queue:
        feat = queue.pop()
        for implied in feature_table.get(feat, ()):
            if implied in feature_table and implied not in covered:
                covered.add(implied)
                queue.append(implied)
    return covered


def check_features(root: Path) -> list[str]:
    """minip2p-rs features are exercised by the feature matrix and `no_std` checks."""
    manifest = tomllib.loads((root / "crates/minip2p/Cargo.toml").read_text(encoding="utf-8"))
    feature_table: dict[str, list[str]] = manifest.get("features", {})
    features = set(feature_table)
    matrix = matrix_features((root / "scripts/run-feature-matrix.sh").read_text(encoding="utf-8"), ENDPOINT_PACKAGE)
    nostd = shell_function((root / "scripts/check-targets.sh").read_text(encoding="utf-8"), "nostd")
    nostd_covered = nostd_endpoint_features(nostd, feature_table)
    errors = []
    for feature in sorted(UNMATRIXED_FEATURES - features):
        errors.append(f"features: exempt feature `{feature}` no longer exists in crates/minip2p/Cargo.toml")
    for feature in sorted(NON_PORTABLE_FEATURES - features):
        errors.append(f"features: non-portable feature `{feature}` no longer exists in crates/minip2p/Cargo.toml")
    for feature in sorted(features - UNMATRIXED_FEATURES - matrix):
        errors.append(f"features: `{feature}` has no row in scripts/run-feature-matrix.sh")
    for feature in sorted(features - NON_PORTABLE_FEATURES - nostd_covered):
        errors.append(f"features: portable `{feature}` is missing from nostd() in scripts/check-targets.sh")
    return errors


def enum_variants(bare: str, name: str) -> list[str]:
    """Variant names of `enum name` in comment- and literal-stripped Rust."""
    match = re.search(rf"\benum\s+{re.escape(name)}\b[^{{;]*\{{", bare)
    if not match:
        raise RuntimeError(f"could not find enum {name}")
    variants = []
    depth = 0
    expect = True
    i = match.end()
    while i < len(bare):
        c = bare[i]
        if c in "{([":
            depth += 1
        elif c in "})]":
            if depth == 0:
                return variants
            depth -= 1
        elif depth == 0 and c == ",":
            expect = True
        elif depth == 0 and expect and (c.isalpha() or c == "_"):
            ident = re.match(r"\w+", bare[i:])
            assert ident
            variants.append(ident.group(0))
            expect = False
            i += len(ident.group(0))
            continue
        i += 1
    raise RuntimeError(f"unterminated enum {name}")


def ts_object_entries(text: str, name: str) -> dict[str, str | None]:
    """Key -> string-literal value (or `None` if non-literal) of `export const name = { ... }`."""
    match = re.search(rf"export const {re.escape(name)} = \{{(.*?)\}}", text, re.DOTALL)
    if not match:
        raise RuntimeError(f"could not find {name}")
    entries: dict[str, str | None] = {}
    for line in match.group(1).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        key_match = re.match(r"^(\w+)\s*:\s*(.*)$", stripped)
        if not key_match:
            continue
        key, rest = key_match.groups()
        val_match = re.match(r'^(?:"([^"]*)"|\'([^\']*)\')\s*,?\s*(?://.*)?$', rest)
        entries[key] = (val_match.group(1) if val_match.group(1) is not None else val_match.group(2)) if val_match else None
    return entries


def fn_body(bare: str, name: str) -> str | None:
    """Body `{ ... }` of `fn name(...)` in comment- and literal-stripped Rust, or `None`."""
    match = re.search(rf"\bfn\s+{re.escape(name)}\b", bare)
    if not match:
        return None
    brace = bare.find("{", match.end())
    if brace == -1:
        return None
    close = matching_delim(bare, brace, "{", "}")
    if close == -1:
        raise RuntimeError(f"unterminated fn {name}")
    return bare[brace + 1 : close]


def match_arms(body: str) -> list[tuple[str, str]]:
    """Top-level `(pattern, expr)` arms of every `match ... { ... }` inside `body`."""
    arms: list[tuple[str, str]] = []
    for match in re.finditer(r"\bmatch\b[^{;]*\{", body):
        open_brace = match.end() - 1
        close_brace = matching_delim(body, open_brace, "{", "}")
        if close_brace == -1:
            raise RuntimeError("unterminated match expression")
        block = body[open_brace + 1 : close_brace]
        i = 0
        n = len(block)
        while i < n:
            while i < n and block[i].isspace():
                i += 1
            if i >= n:
                break
            depth = 0
            pat_start = i
            arrow = -1
            while i < n:
                c = block[i]
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    depth -= 1
                elif depth == 0 and block.startswith("=>", i):
                    arrow = i
                    break
                i += 1
            if arrow == -1:
                break
            pat = block[pat_start:arrow].strip()
            i = arrow + 2
            while i < n and block[i].isspace():
                i += 1
            expr_start = i
            if i < n and block[i] == "{":
                end = matching_delim(block, i, "{", "}")
                if end == -1:
                    raise RuntimeError("unterminated match arm block")
                expr = block[expr_start : end + 1].strip()
                i = end + 1
                while i < n and block[i].isspace():
                    i += 1
                if i < n and block[i] == ",":
                    i += 1
            else:
                depth = 0
                while i < n:
                    c = block[i]
                    if c in "([{":
                        depth += 1
                    elif c in ")]}":
                        depth -= 1
                    elif depth == 0 and c == ",":
                        break
                    i += 1
                expr = block[expr_start:i].strip()
                if i < n and block[i] == ",":
                    i += 1
            arms.append((pat, expr))
    return arms


def is_none_arm(expr: str) -> bool:
    """Whether a match-arm expression unconditionally returns `None`."""
    compact = re.sub(r"\s+", " ", expr.strip())
    while True:
        if compact.startswith("{") and compact.endswith("}"):
            compact = compact[1:-1].strip()
        elif compact.endswith(";"):
            compact = compact[:-1].strip()
        else:
            break
    if compact in {"None", "return None"}:
        return True
    if re.search(r"\b(?:Some|P2pEvent::|convert_\w+)\b", compact):
        return False
    tail = compact.rsplit(";", 1)[-1].strip()
    return tail in {"None", "return None"}


def converted_endpoint_variants(live: str) -> set[str]:
    """`EndpointEvent` variants converted to a `P2pEvent` in `convert_endpoint_event`/`convert_swarm`."""
    bodies = [body for name in ("convert_endpoint_event", "convert_swarm") if (body := fn_body(live, name)) is not None]
    if not bodies:
        raise RuntimeError(f"could not find convert_endpoint_event in {FFI_EVENTS_FILE}")
    converted: set[str] = set()
    for body in bodies:
        for pat, expr in match_arms(body):
            if is_none_arm(expr):
                continue
            converted.update(re.findall(r"\bEndpointEvent::(\w+)", pat))
    return converted


def check_events(root: Path) -> list[str]:
    """Endpoint events are converted or dropped on purpose, and tags agree."""
    endpoint = enum_variants(strip_rust((root / ENDPOINT_EVENT_FILE).read_text(encoding="utf-8")), "EndpointEvent")
    events_src = (root / FFI_EVENTS_FILE).read_text(encoding="utf-8")
    live = remove_gated_items(events_src, GATE_TEST)
    matched = converted_endpoint_variants(live)
    dropped_decl = re.search(
        r"DROPPED_ENDPOINT_EVENTS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\]", strip_rust(events_src, keep_strings=True), re.DOTALL
    )
    errors = []
    dropped: set[str] = set()
    if dropped_decl:
        dropped = set(re.findall(r'"(\w+)"', dropped_decl.group(1)))
    else:
        errors.append(f"events: {FFI_EVENTS_FILE} must declare DROPPED_ENDPOINT_EVENTS")
    for variant in endpoint:
        if variant not in matched and variant not in dropped:
            errors.append(
                f"events: EndpointEvent::{variant} is neither converted in {FFI_EVENTS_FILE} "
                "nor listed in DROPPED_ENDPOINT_EVENTS"
            )
    for variant in sorted(dropped - set(endpoint)):
        errors.append(f"events: DROPPED_ENDPOINT_EVENTS lists {variant}, which is not an EndpointEvent variant")
    for variant in sorted(dropped & matched):
        errors.append(f"events: EndpointEvent::{variant} is both converted and listed in DROPPED_ENDPOINT_EVENTS")
    p2p = set(enum_variants(strip_rust(events_src), "P2pEvent"))
    tags = ts_object_entries((root / TS_TYPES_FILE).read_text(encoding="utf-8"), "P2pEvent_Tags")
    for variant in sorted(p2p - tags.keys()):
        errors.append(f"events: P2pEvent::{variant} is missing from P2pEvent_Tags in {TS_TYPES_FILE}")
    for tag in sorted(tags.keys() - p2p):
        errors.append(f"events: P2pEvent_Tags.{tag} in {TS_TYPES_FILE} is not a P2pEvent variant")
    for tag, value in sorted(tags.items()):
        if tag in p2p and value != tag:
            errors.append(f"events: P2pEvent_Tags.{tag} in {TS_TYPES_FILE} has value {value!r}, expected {tag!r}")
    return errors


IMPL_HEADER = re.compile(r"\bimpl\b(?:\s*<[^{]*?>)?\s+(?:[^{]*?\bfor\s+)?(?:&(?:'\w+\s+)?)?(?:\w+::)*([A-Za-z_]\w*)[^{]*$")


def wire_decoders(bare: str, crate: str) -> list[str]:
    """Public decoder keys in `bare`: `Type::fn` in impls, else `crate::fn`."""
    starts = {m.start(): m.group(1) for m in WIRE_DECODER.finditer(bare)}
    keys = []
    stack: list[str | None] = []
    header_start = 0
    for i, c in enumerate(bare):
        if i in starts:
            owner = next((label for label in reversed(stack) if label), None)
            keys.append(f"{owner or crate}::{starts[i]}")
        if c == "{":
            header = IMPL_HEADER.search(bare[header_start:i])
            stack.append(header.group(1) if header else None)
            header_start = i + 1
        elif c == "}":
            if stack:
                stack.pop()
            header_start = i + 1
        elif c == ";":
            header_start = i + 1
    return keys


USE_STMT = re.compile(r"\buse\s+[^;]+;")


def reachable_fuzz_code(fuzz_bare: str) -> str:
    """Code executed from `fuzz_target!` and transitively reachable local helpers, minus `use` statements."""
    entry = re.search(r"\bfuzz_target!\s*\(", fuzz_bare)
    if not entry:
        raise RuntimeError(f"could not find fuzz_target! in {FUZZ_WIRE_TARGET}")
    close = matching_delim(fuzz_bare, entry.end() - 1, "(", ")")
    if close == -1:
        raise RuntimeError(f"unterminated fuzz_target! in {FUZZ_WIRE_TARGET}")
    entry_body = USE_STMT.sub("", fuzz_bare[entry.end() : close])

    helpers: dict[str, str] = {}
    depth = 0
    i = 0
    n = len(fuzz_bare)
    while i < n:
        c = fuzz_bare[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
        elif depth == 0:
            fn_match = re.match(r"fn\s+(\w+)\b", fuzz_bare[i:])
            if fn_match and (i == 0 or not (fuzz_bare[i - 1].isalnum() or fuzz_bare[i - 1] == "_")):
                brace = fuzz_bare.find("{", i + fn_match.end())
                if brace != -1:
                    end = matching_delim(fuzz_bare, brace, "{", "}")
                    if end != -1:
                        helpers[fn_match.group(1)] = USE_STMT.sub("", fuzz_bare[brace + 1 : end])
                        i = end + 1
                        continue
        i += 1

    seen: set[str] = set()
    bodies = [entry_body]
    queue = [entry_body]
    while queue:
        current = queue.pop()
        for name, body in helpers.items():
            if name not in seen and re.search(rf"\b{re.escape(name)}\b", current):
                seen.add(name)
                bodies.append(body)
                queue.append(body)
    return "\n".join(bodies)


def is_fuzzed(key: str, fuzz_code: str) -> bool:
    """Whether reachable fuzz code calls or references decoder `key` directly."""
    owner, name = key.rsplit("::", 1)
    if owner.startswith("minip2p_"):
        return re.search(rf"\b{owner}(?:::\w+)*::{name}\b", fuzz_code) is not None
    return re.search(rf"\b{owner}::{name}\b", fuzz_code) is not None


def check_fuzz(root: Path, packages: list[Package]) -> list[str]:
    """Every public layer 1 wire decoder is fuzzed directly or via its parent."""
    decoders: set[str] = set()
    for pkg in packages:
        if LAYERS.get(pkg.name) != 1:
            continue
        crate = pkg.name.replace("-", "_")
        for file in ungated_sources(root / pkg.dir / "src", GATE_TEST):
            decoders.update(wire_decoders(remove_gated_items(file.read_text(encoding="utf-8"), GATE_TEST), crate))
    fuzz_code = reachable_fuzz_code(remove_gated_items((root / FUZZ_WIRE_TARGET).read_text(encoding="utf-8"), GATE_TEST))
    errors = []
    for key in sorted(decoders):
        if key not in FUZZED_VIA_PARENT and not is_fuzzed(key, fuzz_code):
            errors.append(f"fuzz: wire decoder {key} is not exercised by {FUZZ_WIRE_TARGET}")
    for key in sorted(FUZZED_VIA_PARENT):
        if key not in decoders:
            errors.append(f"fuzz: FUZZED_VIA_PARENT lists {key}, which is not a public layer 1 decoder")
        elif is_fuzzed(key, fuzz_code):
            errors.append(f"fuzz: {key} is fuzzed directly; drop it from FUZZED_VIA_PARENT")
    return errors


def strip_markdown_code(text: str) -> str:
    """Remove fenced and inline code spans so example syntax is not parsed as links."""
    out = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out.append("")
            continue
        if in_fence:
            out.append("")
            continue
        out.append(re.sub(r"`[^`]*`", "", line))
    return "\n".join(out)


def check_markdown_links(root: Path) -> list[str]:
    """Relative markdown links in root instructions and READMEs resolve on disk."""
    candidates: list[Path] = []
    for entry in MD_LINK_ROOTS:
        path = root / entry
        if path.is_file():
            candidates.append(path)
        elif path.is_dir():
            for md in sorted(path.rglob("README.md")):
                if any(part in {"target", "node_modules", "dist", "build", "lib"} for part in md.parts):
                    continue
                candidates.append(md)
    errors = []
    for md in candidates:
        rel = md.relative_to(root).as_posix()
        cleaned = strip_markdown_code(md.read_text(encoding="utf-8"))
        for line_no, line in enumerate(cleaned.splitlines(), start=1):
            for match in MD_LINK.finditer(line):
                target = match.group(1)
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                file_part = target.split("#", 1)[0].split("?", 1)[0]
                if not file_part:
                    continue
                resolved = (md.parent / file_part).resolve()
                if not resolved.exists():
                    errors.append(f"markdown-links: {rel}:{line_no} broken link `{target}`")
    return errors


def run_checks(root: Path = ROOT) -> list[str]:
    """Every invariant violation in the repository at `root`."""
    packages = load_packages(root)
    files = tracked_rust_files(root)
    return [
        *check_layers(packages),
        *check_sans_io(root, packages),
        *check_async(root, files),
        *check_unsafe(root, packages, files),
        *check_nostd(root, packages),
        *check_features(root),
        *check_events(root),
        *check_fuzz(root, packages),
        *check_markdown_links(root),
    ]


def main() -> int:
    errors = run_checks()
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        print(f"{len(errors)} invariant violation(s)", file=sys.stderr)
        return 1
    print("repository invariants hold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
