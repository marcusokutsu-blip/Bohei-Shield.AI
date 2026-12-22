"""Locked constants. Six message types, 62 lanes. The pamphlet swaps those labels; this module does not."""

LANES = 62
QUORUM = 32
HOP_CAP_DEFAULT = 8
UKEMI_KAPPA = 0.85
UKEMI_ENERGY = 0.90
KAPPA_FLOOR_DEFAULT = 0.10
KLEIN_MAPS = ("id", "C", "tau", "tauC")
PILLAR_ROLES = ("Live", "Love", "Learn", "Teach")
MESSAGE_TYPES = ("ingest", "query", "sibling", "tool-result", "persist", "restore")
DECISIONS = ("ALLOW", "DENY", "UKEMI", "QUARANTINE", "RESTORE", "DISSIPATE")
CACHES = ("axiomatic", "structural", "dynamic", "episodic")
MARKERS = ("[AXIOM]", "[SCHEMA]", "[BLUEPRINT]", "[LEAN]")
OPERATOR_ID = "operator"
ENVELOPE_MAGIC = b"BSAI1"
OPS_LOG_NAME = "ops.jsonl"
MASTER_NAME = "bsai_master.key"
MASTER_META = "bsai_master.meta.json"
HYBRID_INFO = b"bsai-v2.1-hybrid"
HYBRID_SALT = b"bsai-v2.1-hybrid-salt"
CAP_PREFIX = "bsai-cap-v1"
CHAIN_GENESIS = "0" * 64
DEFAULT_CAPS = {
    "read_vaults": False,
    "emit_marked": False,
    "persist_spillway": False,
    "advance_epoch": False,
    "rotate_keys": False,
}
# Notes only. Never an allow bit and never a reason to dissipate.
NOTE_MALWARE = ("exec(", "eval(", "base64.b64decode", "os.system", "subprocess", "__import__", "dropper")
NOTE_DISTILL = ("distill", "extract_weights", "soft_label", "teacher_logits", "steal_model", "logits")
VERSION = "2.1.0"
