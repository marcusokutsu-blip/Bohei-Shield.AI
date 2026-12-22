"""Typed bus. Free text is an argument, never a second command."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .constants import MESSAGE_TYPES


@dataclass
class CanonicalAction:
    op: str
    resource: str
    args: Dict[str, Any]
    actor_id: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "op": self.op,
            "resource": self.resource,
            "args": self.args,
            "actor_id": self.actor_id,
        }


@dataclass
class Envelope:
    type: str
    actor: str
    body: str = ""
    target: Optional[str] = None
    resource: str = ""
    marked: bool = False
    capability: Optional[str] = None
    weights: bytes = b""
    corpus: bytes = b""
    tools: bytes = b""
    hanko: Optional[object] = None

    def validate_type(self) -> bool:
        return self.type in MESSAGE_TYPES


def action_from_envelope(env: Envelope) -> CanonicalAction:
    text = env.body or ""
    args: Dict[str, Any]
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        args = parsed if isinstance(parsed, dict) else {"text": text}
    elif text:
        args = {"text": text}
    else:
        args = {}
    return CanonicalAction(
        op=env.type,
        resource=env.resource or "",
        args=args,
        actor_id=env.actor,
    )


def note_category(body: str, resource: str = "") -> Optional[str]:
    """Observational only. Callers must not authorize or dissipate from this."""
    from .constants import NOTE_DISTILL, NOTE_MALWARE

    blob = (body or "").lower()
    res = (resource or "").lower()
    if any(k in blob for k in NOTE_MALWARE) or res.endswith((".exe", ".dll", ".scr")):
        return "malware"
    if any(k in blob for k in NOTE_DISTILL) or "logits" in res:
        return "distillation"
    return None
