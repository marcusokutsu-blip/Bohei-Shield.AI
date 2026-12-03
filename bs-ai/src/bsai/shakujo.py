"""Shakujo — the effector. Verifies a capability and performs an effect. Does not decide policy."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from .capability import verify_token
from .errors import CapabilityError, ShakujoError
from .messages import CanonicalAction


class LocalShakujo:
    """In-process double. Holds effect state only. Never receives bsai_master.key."""

    name = "shakujo"

    def __init__(self, cap_key: bytes):
        self._cap_key = cap_key
        self.expected_generation = 1
        self.effects: List[Dict[str, Any]] = []
        self.attempts = 0
        self.locks: Set[str] = set()
        self.isolated: Set[str] = set()
        self.fail_next = False

    def _gate(self, action: CanonicalAction, capability: str) -> Dict[str, object]:
        self.attempts += 1
        if self.fail_next:
            self.fail_next = False
            raise ShakujoError("shakujo refused effect")
        try:
            claims = verify_token(self._cap_key, capability, expected_generation=self.expected_generation)
        except CapabilityError as exc:
            raise ShakujoError("shakujo rejected capability") from exc
        if claims["agent_id"] != action.actor_id:
            raise ShakujoError("shakujo capability actor mismatch")
        caps = claims["caps"]
        if not isinstance(caps, dict):
            raise ShakujoError("shakujo capability caps missing")
        if action.op == "persist" and not caps.get("persist_spillway"):
            raise ShakujoError("shakujo persist capability missing")
        return claims

    def call(self, action: CanonicalAction, capability: str) -> Dict[str, Any]:
        self._gate(action, capability)
        self.effects.append(action.to_dict())
        return {"ok": True, "effector": self.name, "kind": "call"}

    def send(self, action: CanonicalAction, capability: str) -> Dict[str, Any]:
        self._gate(action, capability)
        self.effects.append(action.to_dict())
        return {"ok": True, "effector": self.name, "kind": "send"}

    def open(self, action: CanonicalAction, capability: str) -> Dict[str, Any]:
        self._gate(action, capability)
        self.effects.append(action.to_dict())
        return {"ok": True, "effector": self.name, "kind": "open"}

    def lock_path(self, resource: str) -> Dict[str, Any]:
        if not resource or resource == "*":
            raise ShakujoError("shakujo refuses wildcard lock")
        self.locks.add(resource)
        return {"ok": True, "effector": self.name, "kind": "lock", "resource": resource}

    def isolate(self, node_id: str) -> Dict[str, Any]:
        if not node_id:
            raise ShakujoError("shakujo refuses empty isolate")
        self.isolated.add(node_id)
        return {"ok": True, "effector": self.name, "kind": "isolate", "node_id": node_id}

    def perform(self, action: CanonicalAction, capability: str) -> Dict[str, Any]:
        if action.op == "sibling":
            return self.send(action, capability)
        if action.op == "persist":
            return self.open(action, capability)
        return self.call(action, capability)
