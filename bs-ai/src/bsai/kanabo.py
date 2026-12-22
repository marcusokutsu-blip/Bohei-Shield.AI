"""Kanabo records containment. Shakujo applies locks. Minuteman is not called from here."""

from __future__ import annotations

import fnmatch
from typing import Any, Dict, List, Optional, Set, TYPE_CHECKING

from .errors import PersistClosed
from .oni import OniLedger
from .shakujo import LocalShakujo

if TYPE_CHECKING:
    from .shield import BoheiShield


class KanaboController:
    def __init__(self, shield: "BoheiShield", oni: OniLedger, shakujo: LocalShakujo) -> None:
        self.shield = shield
        self.oni = oni
        self.shakujo = shakujo
        self.locked_files: Set[str] = set()
        self.isolated_nodes: Set[str] = set()

    def is_file_locked(self, resource: str) -> bool:
        if not resource:
            return False
        return any(fnmatch.fnmatch(resource, pat) for pat in self.locked_files)

    def lock_file(self, resource: str, reason: str) -> None:
        if not resource or resource == "*":
            return
        self.locked_files.add(resource)
        self.shakujo.lock_path(resource)
        self.shield.ops.emit("kanabo_lock_file", resource=resource, reason=reason)

    def isolate_node(self, node_id: Optional[str], reason: str) -> None:
        if not node_id:
            return
        self.isolated_nodes.add(node_id)
        self.shakujo.isolate(node_id)
        self.shield.ops.emit("kanabo_isolate_node", node_id=node_id, reason=reason)

    def release_all(self, actor_id: str) -> Dict[str, Any]:
        from .constants import OPERATOR_ID

        op = self.shield.agents.get(actor_id)
        if op is None or op.agent_id != OPERATOR_ID or op.status != "LIVE":
            raise PersistClosed("Kanabo release is operator-only")
        files = sorted(self.locked_files)
        nodes = sorted(self.isolated_nodes)
        self.locked_files.clear()
        self.isolated_nodes.clear()
        self.shakujo.locks.clear()
        self.shakujo.isolated.clear()
        self.shield.ops.emit(
            "kanabo_release",
            actor=actor_id,
            released_files=len(files),
            released_nodes=len(nodes),
        )
        return {"released_files": files, "released_nodes": nodes}
