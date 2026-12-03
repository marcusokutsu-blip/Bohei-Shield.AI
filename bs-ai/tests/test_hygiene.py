"""Ops chain, clerk, atomic persist, rotate."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bsai import (  # noqa: E402
    CRYPTO_AVAILABLE,
    OPS_LOG_NAME,
    BoheiShield,
    Envelope,
    EnvelopeSeal,
    HealthSnapshot,
    PersistClosed,
    atomic_write,
)
from bsai.ops import OpsLog  # noqa: E402


def accept(_body: str):
    return True, "accepted"


class HygieneTests(unittest.TestCase):
    def test_atomic_write_replaces(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "blob.bin"
            atomic_write(p, b"one")
            atomic_write(p, b"two")
            self.assertEqual(p.read_bytes(), b"two")
            self.assertFalse((Path(td) / "blob.bin.tmp").exists())

    def test_live_bind_requires_clerk(self):
        with tempfile.TemporaryDirectory() as td:
            bs = BoheiShield(persist_dir=Path(td), require_clerk=True)
            bs.register("scribe", lane=2, caps={"emit_marked": True})
            r = bs.handle(
                Envelope(type="query", actor="scribe", body="[AXIOM] law", marked=True),
                HealthSnapshot(),
            )
            self.assertEqual(r["decision"], "DENY")
            self.assertIn("claim_clerk required", r["message"])
            self.assertEqual(bs.agents["scribe"].status, "LIVE")

    def test_clerk_exception_fail_closed(self):
        def boom(_body: str):
            raise RuntimeError("down")

        with tempfile.TemporaryDirectory() as td:
            bs = BoheiShield(persist_dir=Path(td), claim_clerk=boom)
            bs.register("scribe", lane=2, caps={"emit_marked": True})
            r = bs.handle(
                Envelope(type="query", actor="scribe", body="[LEAN] x", marked=True),
                HealthSnapshot(),
            )
            self.assertEqual(r["decision"], "DENY")
            self.assertIn("clerk exception", r["message"])

    def test_ops_chain_and_drop(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bs = BoheiShield(persist_dir=root, claim_clerk=accept, require_clerk=True)
            bs.register("scribe", lane=2, talk_to=["oracle"])
            bs.handle(Envelope(type="query", actor="scribe", body="status"), HealthSnapshot())
            lines = (root / OPS_LOG_NAME).read_text().splitlines()
            self.assertTrue(OpsLog.verify_lines(lines))
            self.assertIn('"event":"decision"', "\n".join(lines))
            for banned in ("master_secret", "INSECURE", "psi", "vault_tile"):
                self.assertNotIn(banned, "\n".join(lines))
            self.assertGreaterEqual(len(lines), 3)
            self.assertFalse(OpsLog.verify_lines(lines[:1] + lines[2:]))

    @unittest.skipUnless(CRYPTO_AVAILABLE, "cryptography not installed")
    def test_rotate_rewrap(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bs = BoheiShield(persist_dir=root, claim_clerk=accept)
            bs.register("scribe", lane=2, caps={"persist_spillway": True})
            r = bs.handle(Envelope(type="persist", actor="scribe", body="keep"), HealthSnapshot())
            self.assertEqual(r["decision"], "ALLOW")
            path = root / "episodic.bsai"
            before = path.read_bytes()
            gen0 = bs.seal.generation
            out = bs.rotate_and_rewrap()
            after = path.read_bytes()
            self.assertNotEqual(before, after)
            self.assertEqual(out["generation"], gen0 + 1)
            self.assertTrue(bs.seal.unwrap(after).startswith(b"["))
            with self.assertRaises(Exception):
                EnvelopeSeal(b"\x00" * 32, salt=bs.seal.salt).unwrap(after)

    @unittest.skipUnless(CRYPTO_AVAILABLE, "cryptography not installed")
    def test_rotate_refused_when_frozen(self):
        with tempfile.TemporaryDirectory() as td:
            bs = BoheiShield(persist_dir=Path(td), claim_clerk=accept)
            bs.seals_frozen = True
            with self.assertRaises(PersistClosed):
                bs.rotate_and_rewrap()
