"""Tests for scripts/check-invariants.py."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

_SPEC = importlib.util.spec_from_file_location("check_invariants", Path(__file__).with_name("check-invariants.py"))
assert _SPEC is not None and _SPEC.loader is not None
inv = importlib.util.module_from_spec(_SPEC)
sys.modules["check_invariants"] = inv
_SPEC.loader.exec_module(inv)

Package = inv.Package


class FixtureTest(unittest.TestCase):
    """Gives each test a scratch repository root."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
        return path


class StripRustTest(unittest.TestCase):
    def test_blanks_comments_strings_and_chars_preserving_layout(self) -> None:
        src = textwrap.dedent(
            """
            /// doc .await
            let a = "x.await \\" async fn"; // async fn
            /* outer /* inner */ unsafe */ let b = r#"unsafe "quoted""#;
            let c = b'"'; let d = '\\''; let e = br"async {";
            """
        )
        bare = inv.strip_rust(src)
        self.assertEqual(len(bare), len(src))
        self.assertEqual(bare.count("\n"), src.count("\n"))
        for word in ("await", "async", "unsafe", "quoted", "doc"):
            self.assertNotIn(word, bare)
        self.assertIn("let a =", bare)
        self.assertIn("let e =", bare)

    def test_keeps_lifetimes_and_optionally_strings(self) -> None:
        src = "fn f<'a>(x: &'a str) -> char { let s = \"std\"; 'x' }"
        self.assertIn("&'a str", inv.strip_rust(src))
        self.assertNotIn("std", inv.strip_rust(src))
        self.assertIn('"std"', inv.strip_rust(src, keep_strings=True))

    def test_is_gate(self) -> None:
        self.assertTrue(inv.is_gate("test", inv.GATE_TEST))
        self.assertTrue(inv.is_gate('feature = "std"', inv.GATE_STD))
        self.assertTrue(inv.is_gate('all(feature = "std", unix)', inv.GATE_STD))
        self.assertTrue(inv.is_gate('any(test, feature = "std")', inv.GATE_STD))
        self.assertTrue(inv.is_gate('all(any(test, feature = "std"), not(windows))', inv.GATE_STD))
        self.assertFalse(inv.is_gate('any(test, feature = "std")', inv.GATE_TEST))
        self.assertFalse(inv.is_gate('feature = "std"', inv.GATE_TEST))
        self.assertFalse(inv.is_gate('not(feature = "std")', inv.GATE_STD))
        self.assertFalse(inv.is_gate('any(feature = "std", feature = "x")', inv.GATE_STD))

    def test_remove_gated_items_blanks_only_gated_items(self) -> None:
        src = textwrap.dedent(
            """
            #[cfg(feature = "std")]
            fn now() -> std::time::Instant { std::time::Instant::now() }
            #[cfg(not(feature = "std"))]
            fn kept() { keep_me(); }
            #[cfg(test)]
            mod tests { #[cfg(feature = "std")] fn inner() {} fn t() { std::thread::sleep(); } }
            fn after() {}
            """
        )
        bare = inv.remove_gated_items(src, inv.GATE_STD)
        self.assertNotIn("Instant", bare)
        self.assertNotIn("thread", bare)
        self.assertIn("keep_me", bare)
        self.assertIn("fn after", bare)

    def test_gated_item_inside_block_stops_at_the_block(self) -> None:
        src = "fn f() { #[cfg(test)] let x = 1 }\nfn g() { std::fs::read(); }"
        self.assertIn("std::fs", inv.remove_gated_items(src, inv.GATE_TEST))


class LayersTest(unittest.TestCase):
    def packages(self, **deps: tuple[str, ...]) -> list[Package]:
        return [Package(name, "", deps.get(name, ())) for name in inv.LAYERS]

    def test_current_classification_passes(self) -> None:
        pkgs = self.packages()
        pkgs = [
            Package(p.name, "", ("minip2p-core",)) if inv.LAYERS[p.name] in (1, 2, 3) and p.name != "minip2p-core" else p
            for p in pkgs
        ]
        self.assertEqual(inv.check_layers(pkgs), [])

    def test_rejects_upward_and_sideways_edges(self) -> None:
        cases = {
            "minip2p-core": ("minip2p-swarm",),
            "minip2p-swarm": ("minip2p-nat",),
            "minip2p-tcp": ("minip2p-swarm",),
            "minip2p-quic": ("minip2p-rs",),
            "minip2p-rs": ("minip2p-test-support",),
        }
        for name, deps in cases.items():
            with self.subTest(name=name):
                errors = inv.check_layers(self.packages(**{name: deps}))
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(f"{name} (layer", errors[0])

    def test_allows_permitted_edges(self) -> None:
        pkgs = self.packages()
        pkgs.append(Package("minip2p-nat", "", ("minip2p-swarm", "minip2p-relay")))
        pkgs.append(Package("minip2p-quic", "", ("minip2p-webtransport", "minip2p-tls")))
        pkgs.append(Package("minip2p-chat", "", ("minip2p-test-support",)))
        self.assertEqual(inv.check_layers(pkgs), [])

    def test_unclassified_and_stale_crates_fail(self) -> None:
        pkgs = [p for p in self.packages() if p.name != "minip2p-ping"]
        pkgs.append(Package("minip2p-new", "", ()))
        errors = inv.check_layers(pkgs)
        self.assertTrue(any("minip2p-new is unclassified" in e for e in errors))
        self.assertTrue(any("minip2p-ping is classified" in e for e in errors))


class SansIoTest(FixtureTest):
    def setUp(self) -> None:
        super().setUp()
        self.pkgs = [Package("minip2p-core", "core", ()), Package("minip2p-tcp", "tcp", ())]
        self.write(
            "core/src/lib.rs",
            """
            #[cfg(feature = "std")]
            mod driver;
            #[cfg(test)]
            #[path = "lib_tests.rs"]
            mod tests;
            mod proto;
            /// Uses `std::net` in a doc comment only.
            pub fn f() -> &'static str { "std::fs" }
            """,
        )
        self.write("core/src/driver.rs", "use std::time::Instant;\nmod sub;\n")
        self.write("core/src/driver/sub.rs", "use std::net::UdpSocket;\n")
        self.write("core/src/lib_tests.rs", "use std::thread;\n")
        self.write("core/src/proto.rs", "#[cfg(feature = \"std\")]\nfn now() { std::time::SystemTime::now(); }\n")
        self.write("tcp/src/lib.rs", "use std::net::TcpStream;\n")

    def test_gated_sources_pass_and_other_layers_are_skipped(self) -> None:
        self.assertEqual(inv.check_sans_io(self.root, self.pkgs), [])

    def test_ungated_io_fails(self) -> None:
        self.write(
            "core/src/proto.rs",
            "use std::time::{Duration, Instant};\n"
            "use std::{fs, io, mem, time};\n"
            "#[cfg(any(test, feature = \"std\"))]\n"
            "fn ok() { std::thread::yield_now(); }\n"
            "fn t() { let _ = time::Instant::now(); }\n"
            "fn r() { getrandom::fill(); }\n",
        )
        errors = inv.check_sans_io(self.root, self.pkgs)
        self.assertEqual(len(errors), 4, errors)
        self.assertTrue(errors[0].startswith("sans-io: core/src/proto.rs:1:"))
        self.assertIn("std::{fs}", errors[1])
        self.assertIn("time::Instant", errors[2])
        self.assertIn("getrandom::", errors[3])


class AsyncAndUnsafeTest(FixtureTest):
    def setUp(self) -> None:
        super().setUp()
        self.write(
            "Cargo.toml",
            """
            [workspace.lints.rust]
            unsafe_code = "forbid"
            """,
        )
        self.write("crates/a/Cargo.toml", "[lints]\nworkspace = true\n")
        self.write("transports/quic/Cargo.toml", '[lints.rust]\nunsafe_code = "deny"\n')
        self.write("crates/nodejs/Cargo.toml", '[lints.rust]\nunsafe_code = "deny"\n')
        self.write(
            inv.UNSAFE_FILE,
            """
            #[expect(
                unsafe_code,
                reason = "one exception"
            )]
            fn f() { unsafe { g() } }
            """,
        )
        self.write("crates/a/src/lib.rs", '/// `unsafe { }` and `x.await`\nfn f() { let _ = "async fn unsafe"; }\n')
        self.pkgs = [
            Package("minip2p-a", "crates/a", ()),
            Package("minip2p-quic", "transports/quic", ()),
            Package("minip2p-nodejs", "crates/nodejs", ()),
        ]
        self.files = ["crates/a/src/lib.rs", inv.UNSAFE_FILE]

    def test_clean_tree_passes(self) -> None:
        self.assertEqual(inv.check_async(self.root, self.files), [])
        self.assertEqual(inv.check_unsafe(self.root, self.pkgs, self.files), [])

    def test_async_and_await_fail(self) -> None:
        self.write(
            "crates/a/src/lib.rs",
            "async fn f() { g().await; let h = async move {}; let c = async || {}; let d = async |x| {}; }\n"
            "fn async_ok(r#async: u32) -> u32 { r#async | 1 }\n",
        )
        errors = inv.check_async(self.root, self.files)
        self.assertEqual(len(errors), 5, errors)

    def test_unsafe_outside_budget_fails(self) -> None:
        self.write("crates/a/src/lib.rs", "#[allow(unsafe_code)]\nunsafe fn f() {}\n")
        errors = inv.check_unsafe(self.root, self.pkgs, self.files)
        self.assertEqual(len(errors), 2, errors)

    def test_manifest_lints_fail(self) -> None:
        self.write("Cargo.toml", '[workspace.lints.rust]\nunsafe_code = "deny"\n')
        self.write("crates/a/Cargo.toml", "[package]\nname = 'a'\n")
        self.write("transports/quic/Cargo.toml", "[lints]\nworkspace = true\n")
        errors = inv.check_unsafe(self.root, self.pkgs, self.files)
        self.assertEqual(len(errors), 3, errors)

    def test_second_unsafe_in_exception_file_fails(self) -> None:
        path = self.root / inv.UNSAFE_FILE
        path.write_text(path.read_text() + "fn h() { unsafe { i() } }\n")
        errors = inv.check_unsafe(self.root, self.pkgs, self.files)
        self.assertEqual(errors, [f"unsafe: {inv.UNSAFE_FILE} has 2 `unsafe` uses, expected 1"])


class SyncTest(FixtureTest):
    def setUp(self) -> None:
        super().setUp()
        self.write(
            "scripts/check-targets.sh",
            """
            nostd() {
              run cargo check -p minip2p-core \\
                -p minip2p-rs
              for features in smoltcp,pubsub autonat relay relay-server mdns,discovery; do
                run cargo check --features "$features" -p minip2p-rs
              done
            }
            """,
        )
        self.write(
            "scripts/affected.py",
            'NOSTD_ROOTS: tuple = (("minip2p-core", False, ()), ("minip2p-rs", False, ("relay",)))\n',
        )
        self.write(
            "scripts/run-feature-matrix.sh",
            """
            matrix=$(cat <<'EOF'
            relay|minip2p-rs|default|relay,tcp|ci
            everything|minip2p-rs|default|autonat,pubsub,discovery,mdns,relay-server,smoltcp,bench|ci
            other|minip2p-tcp|default|extra|ci
            EOF
            )
            """,
        )
        features = {
            "default": ["std", "quic"],
            "std": [],
            "quic": ["std"],
            "bench": ["std"],
            "_peer-book": [],
            "tcp": [],
            "smoltcp": ["tcp", "mdns"],
            "autonat": [],
            "relay": ["autonat"],
            "relay-server": [],
            "pubsub": [],
            "discovery": [],
            "mdns": [],
        }
        self.write(
            "crates/minip2p/Cargo.toml",
            "[features]\n" + "".join(f'"{f}" = {deps!r}\n'.replace("'", '"') for f, deps in features.items()),
        )
        self.write("crates/core/src/lib.rs", '#![cfg_attr(not(feature = "std"), no_std)]\n')
        self.write("crates/minip2p/src/lib.rs", "#![no_std]\n")
        self.write("crates/ffi/src/lib.rs", "pub fn f() {}\n")
        self.pkgs = [
            Package("minip2p-core", "crates/core", ()),
            Package("minip2p-rs", "crates/minip2p", ()),
            Package("minip2p-ffi", "crates/ffi", ()),
        ]

    def test_in_sync_passes(self) -> None:
        self.assertEqual(inv.check_nostd(self.root, self.pkgs), [])
        self.assertEqual(inv.check_features(self.root), [])

    def test_unlisted_no_std_crate_fails(self) -> None:
        self.write("crates/ffi/src/lib.rs", "// #![no_std] in a comment\n#![no_std]\n")
        errors = inv.check_nostd(self.root, self.pkgs)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(all("minip2p-ffi" in e for e in errors))

    def test_unmatrixed_and_non_portable_features_fail(self) -> None:
        manifest = self.root / "crates/minip2p/Cargo.toml"
        manifest.write_text(manifest.read_text() + '"webrtc" = []\n')
        matrix = self.root / "scripts/run-feature-matrix.sh"
        matrix.write_text(matrix.read_text().replace("relay,tcp", "relay,tcp,webrtc"))
        manifest.write_text(manifest.read_text() + '"unmatrixed" = []\n')
        self.write(
            "scripts/check-targets.sh",
            "nostd() {\n"
            "  # run cargo check --features pubsub -p minip2p-rs\n"
            "  for features in smoltcp autonat relay relay-server mdns,discovery; do\n"
            "    run cargo check --features \"$features\" -p minip2p-rs\n"
            "  done\n"
            "  for features in webrtc; do\n"
            "    run cargo check -p minip2p-rs\n"
            "  done\n"
            "}\n",
        )
        errors = inv.check_features(self.root)
        self.assertIn("features: `unmatrixed` has no row in scripts/run-feature-matrix.sh", errors)
        self.assertIn("features: portable `pubsub` is missing from nostd() in scripts/check-targets.sh", errors)
        self.assertIn("features: portable `webrtc` is missing from nostd() in scripts/check-targets.sh", errors)


class EventsTest(FixtureTest):
    def setUp(self) -> None:
        super().setUp()
        self.write(
            inv.ENDPOINT_EVENT_FILE,
            """
            pub enum EndpointEvent {
                /// Doc with `Fake` text.
                PeerReady { peer_id: PeerId, protocols: Vec<String> },
                Error(Error),
                #[cfg(feature = "relay-server")]
                RelayServer(RelayServerEvent),
                StreamWritable { stream: StreamKey },
            }
            """,
        )
        self.write(
            inv.FFI_EVENTS_FILE,
            """
            pub const DROPPED_ENDPOINT_EVENTS: &[&str] = &["RelayServer", "StreamWritable"];
            pub enum P2pEvent {
                PeerReady { peer_id: String },
                #[cfg(feature = "driver")]
                EndpointError { detail: String },
            }
            fn convert_endpoint_event(event: EndpointEvent) -> Option<P2pEvent> {
                match event {
                    EndpointEvent::PeerReady { peer_id, .. } => Some(todo!()),
                    EndpointEvent::Error(e) => Some(todo!()),
                    _ => None,
                }
            }
            """,
        )
        self.write(
            inv.TS_TYPES_FILE,
            """
            export const P2pEvent_Tags = {
              EndpointError: "EndpointError",
              PeerReady: "PeerReady",
            } as const;
            """,
        )

    def test_in_sync_passes(self) -> None:
        self.assertEqual(inv.check_events(self.root), [])

    def test_new_variant_and_stale_drop_fail(self) -> None:
        events = self.root / inv.FFI_EVENTS_FILE
        events.write_text(events.read_text().replace('"StreamWritable"', '"Gone"'))
        errors = inv.check_events(self.root)
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("StreamWritable is neither converted", errors[0])
        self.assertIn("lists Gone", errors[1])

    def test_test_only_matches_do_not_count(self) -> None:
        events = self.root / inv.FFI_EVENTS_FILE
        text = events.read_text().replace("EndpointEvent::Error(e) => Some(todo!()),", "")
        events.write_text(text + "#[cfg(test)]\nmod tests { fn t() { EndpointEvent::Error(e); } }\n")
        self.assertEqual(len(inv.check_events(self.root)), 1)

    def test_none_arm_must_be_listed_in_dropped_events(self) -> None:
        events = self.root / inv.FFI_EVENTS_FILE
        text = events.read_text().replace(
            "EndpointEvent::Error(e) => Some(todo!()),",
            "EndpointEvent::Error(error) => { drop(error); return None; }",
        )
        events.write_text(text)
        errors = inv.check_events(self.root)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("EndpointEvent::Error is neither converted", errors[0])

    def test_tag_drift_and_value_mismatch_fail(self) -> None:
        self.write(
            inv.TS_TYPES_FILE,
            'export const P2pEvent_Tags = {\n  PeerReady: "PeerReady" + "Typo",\n  Extra: "Extra",\n};\n',
        )
        errors = inv.check_events(self.root)
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(any("has value None, expected 'PeerReady'" in e for e in errors))


class FuzzTest(FixtureTest):
    def setUp(self) -> None:
        super().setUp()
        self.pkgs = [Package("minip2p-relay", "relay", ()), Package("minip2p-swarm", "swarm", ())]
        self.write(
            "relay/src/lib.rs",
            """
            pub fn decode_frame(input: &[u8]) -> Frame<'_> { todo!() }
            pub(crate) fn decode_private() {}
            impl HopMessage { pub fn decode(input: &[u8]) -> Self { Peer::decode(input) } }
            impl<'a> Wrapper<'a> for &'a Peer { }
            impl Peer {
                pub fn decode(input: &[u8]) -> Self { todo!() }
                fn parse_inner() {}
            }
            #[cfg(test)]
            mod tests { pub fn decode_fixture() {} }
            """,
        )
        self.write("swarm/src/lib.rs", "pub fn decode_unfuzzed() {}\n")
        self.write(
            inv.FUZZ_WIRE_TARGET,
            """
            fuzz_target!(|data: &[u8]| {
                f(data);
            });
            fn f(data: &[u8]) {
                if let Frame::Complete { payload } = minip2p_relay::decode_frame(data) {
                    let _ = HopMessage::decode(payload);
                }
            }
            """,
        )

    def test_wire_decoders_keys(self) -> None:
        bare = inv.remove_gated_items((self.root / "relay/src/lib.rs").read_text(), inv.GATE_TEST)
        self.assertEqual(
            inv.wire_decoders(bare, "minip2p_relay"),
            ["minip2p_relay::decode_frame", "HopMessage::decode", "Peer::decode"],
        )

    def test_covered_or_allowlisted_passes(self) -> None:
        with mock.patch.object(inv, "FUZZED_VIA_PARENT", {"Peer::decode": "HopMessage::decode"}):
            self.assertEqual(inv.check_fuzz(self.root, self.pkgs), [])

    def test_unfuzzed_and_stale_allowlist_fail(self) -> None:
        allow = {"HopMessage::decode": "direct", "Gone::decode": "parent"}
        with mock.patch.object(inv, "FUZZED_VIA_PARENT", allow):
            errors = inv.check_fuzz(self.root, self.pkgs)
        self.assertEqual(len(errors), 3, errors)
        self.assertIn("Peer::decode is not exercised", errors[0])
        self.assertIn("Gone::decode, which is not", errors[1])
        self.assertIn("HopMessage::decode is fuzzed directly", errors[2])

    def test_is_fuzzed_matches_whole_paths(self) -> None:
        self.assertTrue(inv.is_fuzzed("minip2p_core::decode_frame", "minip2p_core::frame::decode_frame(x)"))
        self.assertFalse(inv.is_fuzzed("Peer::decode", "HopPeer::decode(x)"))

    def test_disconnected_helper_and_use_import_do_not_count(self) -> None:
        self.write(
            inv.FUZZ_WIRE_TARGET,
            """
            use minip2p_relay::decode_frame;
            fuzz_target!(|data: &[u8]| {
                #[cfg(test)]
                gated(data);
                let _ = data;
            });
            fn gated(data: &[u8]) {
                let _ = HopMessage::decode(data);
            }
            """,
        )
        with mock.patch.object(inv, "FUZZED_VIA_PARENT", {"Peer::decode": "HopMessage::decode"}):
            errors = inv.check_fuzz(self.root, self.pkgs)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("HopMessage::decode is not exercised" in e for e in errors))
        self.assertTrue(any("minip2p_relay::decode_frame is not exercised" in e for e in errors))


class MarkdownLinksTest(FixtureTest):
    def test_markdown_links_pass_and_fail(self) -> None:
        self.write(
            "crates/demo/README.md",
            "See [root](../../README.md) and `inline [x](missing.md)`.\n```md\n[fenced](missing.md)\n```\n",
        )
        self.write("README.md", "External [site](https://example.com) and [anchor](#top).\n")
        self.write("CHANGELOG.md", "See [readme](README.md).\n")
        self.assertEqual(inv.check_markdown_links(self.root), [])
        self.write("CHANGELOG.md", "Broken [doc](docs/adr/0001-gone.md).\n")
        self.write("AGENTS.md", "Broken [doc](docs/missing.md#sec).\n")
        errors = inv.check_markdown_links(self.root)
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("AGENTS.md:1 broken link `docs/missing.md#sec`", errors[0])
        self.assertIn("CHANGELOG.md:1 broken link `docs/adr/0001-gone.md`", errors[1])


if __name__ == "__main__":
    unittest.main()
