#!/usr/bin/env python3
"""Mechanically enforce minip2p's repository invariants.

Each check turns a prose rule from AGENTS.md or docs/agents/change-recipes.md
into a CI failure:

- the four-layer dependency DAG, with every workspace crate classified;
- sans-I/O purity of layer 1 and 2 sources outside `std`/test gates;
- no `async` or `.await` in Rust;
- the exact `unsafe_code` budget (ADR 0019 and napi-rs only);
- `no_std` crates listed in check-targets.sh and affected.py;
- minip2p-rs features covered by the feature matrix and the `no_std` loop;
- `EndpointEvent`, `P2pEvent`, and TypeScript `P2pEvent_Tags` in step;
- fuzz coverage of every public layer 1 wire decoder;
- no broken skill symlinks and well-formed, unique ADR file names.

Run from anywhere; exits non-zero and lists every violation found.
"""

from __future__ import annotations

import ast
import json
import os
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
    r"|\bgetrandom::"
)

RUST_ROOTS = ("crates/", "transports/", "examples/", "fuzz/")

ASYNC_PATTERN = re.compile(r"\basync\s+(?:fn|move|\{)|\.await\b")

UNSAFE_FILE = "transports/quic/src/socket.rs"
UNSAFE_LINT_EXCEPTIONS = frozenset({"minip2p-quic", "minip2p-nodejs"})
UNSAFE_ATTR = re.compile(r"\b(?:allow|expect)\(\s*unsafe_code\b")
UNSAFE_KEYWORD = re.compile(r"\bunsafe\b")

NO_STD_ATTR = re.compile(r'#!\[(?:cfg_attr\(\s*not\(\s*feature\s*=\s*"std"\s*\)\s*,\s*no_std\s*\)|no_std)\]')

ENDPOINT_PACKAGE = "minip2p-rs"
UNMATRIXED_FEATURES = frozenset({"default", "std", "_peer-book", "quic"})
PORTABLE_FEATURES = ("autonat", "discovery", "mdns", "pubsub", "relay", "relay-server", "smoltcp")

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

SKILL_DIRS = (".claude/skills", "docs/.claude/skills")
ADR_DIR = "docs/adr"
ADR_NAME = re.compile(r"^(\d{4})-[a-z0-9-]+\.md$")
MD_LINK = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
MD_LINK_ROOTS = ("AGENTS.md", "README.md", "crates", "transports", "examples", "infra", "bindings/ts", "tests", "scripts")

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


def is_gate(condition: str, atoms: frozenset[str]) -> bool:
    """Whether `cfg(condition)` only compiles when one of `atoms` holds."""
    cond = re.sub(r"\s+", " ", condition.strip()).replace("( ", "(").replace(" )", ")")
    if cond in atoms:
        return True
    if cond.startswith("all(") and "not(" not in cond:
        return any(arg.strip() in atoms for arg in cond[4:-1].split(","))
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


def check_sans_io(root: Path, packages: list[Package]) -> list[str]:
    """Layer 1 and 2 sources outside `std`/test gates do no I/O, time, or entropy."""
    errors = []
    for pkg in packages:
        if LAYERS.get(pkg.name) not in (1, 2):
            continue
        src_dir = root / pkg.dir / "src"
        for file in ungated_sources(src_dir, GATE_STD):
            bare = remove_gated_items(file.read_text(encoding="utf-8"), GATE_STD)
            for match in SANS_IO_FORBIDDEN.finditer(bare):
                rel = file.relative_to(root).as_posix()
                errors.append(
                    f"sans-io: {rel}:{line_of(bare, match.start())}: `{match.group(0)}` outside a std/test gate"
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


def check_features(root: Path) -> list[str]:
    """minip2p-rs features are exercised by the feature matrix and `no_std` loop."""
    manifest = tomllib.loads((root / "crates/minip2p/Cargo.toml").read_text(encoding="utf-8"))
    features = set(manifest.get("features", {}))
    matrix = matrix_features((root / "scripts/run-feature-matrix.sh").read_text(encoding="utf-8"), ENDPOINT_PACKAGE)
    nostd = shell_function((root / "scripts/check-targets.sh").read_text(encoding="utf-8"), "nostd")
    loop = re.search(r"for features in (.*?); do", nostd)
    loop_features = {f for combo in (loop.group(1).split() if loop else ()) for f in combo.split(",")}
    errors = []
    for feature in sorted(UNMATRIXED_FEATURES - features):
        errors.append(f"features: exempt feature `{feature}` no longer exists in crates/minip2p/Cargo.toml")
    for feature in sorted(features - UNMATRIXED_FEATURES - matrix):
        errors.append(f"features: `{feature}` has no row in scripts/run-feature-matrix.sh")
    for feature in PORTABLE_FEATURES:
        if feature not in features:
            errors.append(f"features: portable feature `{feature}` no longer exists in crates/minip2p/Cargo.toml")
        elif feature not in loop_features:
            errors.append(f"features: portable `{feature}` is missing from nostd()'s feature loop in check-targets.sh")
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


def ts_object_keys(text: str, name: str) -> set[str]:
    """Keys of `export const name = { ... }` in TypeScript `text`."""
    match = re.search(rf"export const {re.escape(name)} = \{{(.*?)\}}", text, re.DOTALL)
    if not match:
        raise RuntimeError(f"could not find {name}")
    return set(re.findall(r"^\s*(\w+)\s*:", match.group(1), re.MULTILINE))


def check_events(root: Path) -> list[str]:
    """Endpoint events are converted or dropped on purpose, and tags agree."""
    endpoint = enum_variants(strip_rust((root / ENDPOINT_EVENT_FILE).read_text(encoding="utf-8")), "EndpointEvent")
    events_src = (root / FFI_EVENTS_FILE).read_text(encoding="utf-8")
    live = remove_gated_items(events_src, GATE_TEST)
    matched = set(re.findall(r"\bEndpointEvent::(\w+)", live))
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
    tags = ts_object_keys((root / TS_TYPES_FILE).read_text(encoding="utf-8"), "P2pEvent_Tags")
    for variant in sorted(p2p - tags):
        errors.append(f"events: P2pEvent::{variant} is missing from P2pEvent_Tags in {TS_TYPES_FILE}")
    for tag in sorted(tags - p2p):
        errors.append(f"events: P2pEvent_Tags.{tag} in {TS_TYPES_FILE} is not a P2pEvent variant")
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


def is_fuzzed(key: str, fuzz_bare: str) -> bool:
    """Whether the fuzz target calls decoder `key` directly."""
    owner, name = key.rsplit("::", 1)
    if owner.startswith("minip2p_"):
        return re.search(rf"\b{owner}(?:::\w+)*::{name}\b", fuzz_bare) is not None
    return re.search(rf"\b{owner}::{name}\b", fuzz_bare) is not None


def check_fuzz(root: Path, packages: list[Package]) -> list[str]:
    """Every public layer 1 wire decoder is fuzzed directly or via its parent."""
    decoders: set[str] = set()
    for pkg in packages:
        if LAYERS.get(pkg.name) != 1:
            continue
        crate = pkg.name.replace("-", "_")
        for file in ungated_sources(root / pkg.dir / "src", GATE_TEST):
            decoders.update(wire_decoders(remove_gated_items(file.read_text(encoding="utf-8"), GATE_TEST), crate))
    fuzz_bare = strip_rust((root / FUZZ_WIRE_TARGET).read_text(encoding="utf-8"))
    errors = []
    for key in sorted(decoders):
        if key not in FUZZED_VIA_PARENT and not is_fuzzed(key, fuzz_bare):
            errors.append(f"fuzz: wire decoder {key} is not exercised by {FUZZ_WIRE_TARGET}")
    for key in sorted(FUZZED_VIA_PARENT):
        if key not in decoders:
            errors.append(f"fuzz: FUZZED_VIA_PARENT lists {key}, which is not a public layer 1 decoder")
        elif is_fuzzed(key, fuzz_bare):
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


def check_hygiene(root: Path) -> list[str]:
    """Skill symlinks resolve, and ADR file names are well formed and unique."""
    errors = []
    for skills in SKILL_DIRS:
        base = root / skills
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            for entry in (*dirnames, *filenames):
                path = Path(dirpath) / entry
                if path.is_symlink() and not path.exists():
                    errors.append(f"hygiene: broken symlink {path.relative_to(root).as_posix()}")
    adr_dir = root / ADR_DIR
    if adr_dir.is_dir():
        seen: dict[str, str] = {}
        for adr in sorted(adr_dir.glob("*.md")):
            if adr.name == "README.md":
                continue
            match = ADR_NAME.match(adr.name)
            if not match:
                errors.append(f"hygiene: {ADR_DIR}/{adr.name} must match NNNN-kebab-title.md")
                continue
            number = match.group(1)
            if number in seen:
                errors.append(f"hygiene: ADR {number} is used by both {seen[number]} and {adr.name}")
            seen[number] = adr.name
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
        *check_hygiene(root),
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
