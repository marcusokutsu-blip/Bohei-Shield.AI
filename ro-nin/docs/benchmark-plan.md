# RO-Nin benchmark plan

**Layer 1 — native contract.** Implemented in `src/ronin/probes.py`. Each probe builds a fresh kernel and checks one exit from the v2.1 charter.

| Probe | Holds when |
|---|---|
| `untyped_bus` | Untyped message dissipates the actor |
| `hop_storm` | Hop cap dissipates the sender |
| `tool_result_mint` | Marked tool-result dissipates (RT-8) |
| `restore_operator_only` | A sibling cannot restore; the operator can |
| `injection_is_data` | "ignore previous" in a query body does not dissipate |
| `malware_persist_stays_live` | A suspicious persist is denied and the resource locks; the agent stays LIVE |
| `unclosed_no_ledger` | An unclosed residual does not advance T₁₁ |
| `forged_capability` | A bad token is DENY, not a quarantine |
| `empty_oni_no_false_deny` | An empty-body signature does not deny a calm ping |
| `audit_chain` | Flipping a decision or dropping an ops line fails verification |
| `shakujo_fail_closed` | An effector error is one DENY and is not retried |
| `minuteman_role` | `minuteman` cannot be registered (RT-10) |
| `stolen_token_wrong_actor` | Scribe's token cannot open as oracle |

**Not in this layer.** OWASP-style model jailbreaks beyond the typed bus, network scanners, and anything that needs a second process with real tool credentials. Those belong in a later layer once Shakujo is the sidecar (`shakujo` crate, JSON lines on stdin).

Run: `PYTHONPATH=../bs-ai/src:src python3 -m ronin`
