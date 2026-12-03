"""Capability tokens. HMAC-SHA256, shared with the Rust Shakujo crate. Not the AEAD master key."""

from __future__ import annotations

import base64
import hmac
import hashlib
from typing import Dict, Mapping

from .constants import CAP_PREFIX
from .errors import CapabilityError


def canonical_claims(agent_id: str, lane: int, caps: Mapping[str, bool], generation: int, expiry: int) -> bytes:
    cap_s = ",".join(f"{k}={'1' if caps[k] else '0'}" for k in sorted(caps))
    return f"{CAP_PREFIX}|{agent_id}|{int(lane)}|{int(generation)}|{int(expiry)}|{cap_s}".encode()


def issue_token(
    cap_key: bytes,
    agent_id: str,
    lane: int,
    caps: Mapping[str, bool],
    generation: int,
    expiry: int = 0,
) -> str:
    raw = canonical_claims(agent_id, lane, caps, generation, expiry)
    sig = hmac.new(cap_key, raw, hashlib.sha256).digest()
    body = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    mac = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    return body + "." + mac


def _b64pad(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def verify_token(cap_key: bytes, token: str, *, expected_generation: int | None = None) -> Dict[str, object]:
    try:
        body, mac = token.split(".", 1)
        raw = _b64pad(body)
        got = _b64pad(mac)
    except (ValueError, TypeError) as exc:
        raise CapabilityError("malformed capability") from exc
    expect = hmac.new(cap_key, raw, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, got):
        raise CapabilityError("capability mac rejected")
    try:
        text = raw.decode()
        prefix, agent_id, lane_s, gen_s, exp_s, cap_s = text.split("|", 5)
    except ValueError as exc:
        raise CapabilityError("capability claims rejected") from exc
    if prefix != CAP_PREFIX:
        raise CapabilityError("capability version rejected")
    caps: Dict[str, bool] = {}
    if cap_s:
        for part in cap_s.split(","):
            key, bit = part.split("=", 1)
            caps[key] = bit == "1"
    generation = int(gen_s)
    if expected_generation is not None and generation != int(expected_generation):
        raise CapabilityError("capability generation rejected")
    return {
        "agent_id": agent_id,
        "lane": int(lane_s),
        "generation": generation,
        "expiry": int(exp_s),
        "caps": caps,
        "canonical": raw,
    }
