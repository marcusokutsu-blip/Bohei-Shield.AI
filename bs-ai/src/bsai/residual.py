"""Residual telemetry. A data-quality interlock, not a key schedule and not an authorization."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .constants import KAPPA_FLOOR_DEFAULT, KLEIN_MAPS, LANES, QUORUM, UKEMI_ENERGY, UKEMI_KAPPA
from .errors import CharterFail


def klein_compose(a: str, b: str) -> str:
    """Group law on K. Checked by --verify-BS.AI. Not on the effect path."""
    if a == "id":
        return b
    if b == "id":
        return a
    if a == b:
        return "id"
    pair = {a, b}
    if pair == {"C", "tau"}:
        return "tauC"
    if pair == {"C", "tauC"}:
        return "tau"
    if pair == {"tau", "tauC"}:
        return "C"
    raise ValueError(f"invalid Klein element: {a}, {b}")


@dataclass
class ResidualToken:
    R: float
    H: float
    G: float
    L: float
    R_signed: float
    R_booked: float
    R_remainder: float
    closed_reconstructible: bool
    map_residuals: Dict[str, float] = field(default_factory=dict)
    map_remainders: Dict[str, float] = field(default_factory=dict)
    kappa_floor: float = KAPPA_FLOOR_DEFAULT

    @classmethod
    def from_klein_maps(
        cls,
        map_residuals: Dict[str, float],
        *,
        H: float = 0.0,
        L: float = 0.0,
        R_signed: Optional[float] = None,
        kappa_floor: float = KAPPA_FLOOR_DEFAULT,
        within_bounds: bool = True,
    ) -> "ResidualToken":
        vals = {m: float(map_residuals.get(m, 0.0)) for m in KLEIN_MAPS}
        paired = {
            "id": abs(vals["id"] - vals["C"]),
            "C": abs(vals["C"] - vals["id"]),
            "tau": abs(vals["tau"] - vals["tauC"]),
            "tauC": abs(vals["tauC"] - vals["tau"]),
        }
        mag = sum(abs(v) for v in vals.values()) / 4.0
        signed = float(R_signed) if R_signed is not None else (sum(vals.values()) / 4.0)
        rem = max(paired.values()) if paired else 0.0
        booked = max(0.0, mag - rem)
        gee = min(1.0, max(0.0, rem / max(kappa_floor, 1e-9)))
        closed = bool(within_bounds) and abs(signed) < kappa_floor and all(v < kappa_floor for v in paired.values())
        return cls(
            R=mag,
            H=float(H),
            G=gee,
            L=float(L),
            R_signed=signed,
            R_booked=booked,
            R_remainder=rem,
            closed_reconstructible=closed,
            map_residuals=vals,
            map_remainders=paired,
            kappa_floor=kappa_floor,
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "R": round(self.R, 6),
            "H": round(self.H, 6),
            "G": round(self.G, 6),
            "L": round(self.L, 6),
            "R_signed": round(self.R_signed, 6),
            "R_booked": round(self.R_booked, 6),
            "R_remainder": round(self.R_remainder, 6),
            "closed_reconstructible": self.closed_reconstructible,
            "kappa_floor": round(self.kappa_floor, 6),
            "map_remainders": {k: round(v, 6) for k, v in self.map_remainders.items()},
        }


@dataclass
class Phi20Ledger:
    omega_cosmo: float = 0.0
    integral_G_dt: float = 0.0
    phi_L: List[float] = field(default_factory=lambda: [0.0] * 5)
    phi_G: List[float] = field(default_factory=lambda: [0.0] * 5)
    phi_Em: List[float] = field(default_factory=lambda: [0.0] * 5)
    phi_Th: List[float] = field(default_factory=lambda: [0.0] * 5)
    committed_steps: int = 0
    rebound_steps: int = 0

    def commit_closed(self, token: ResidualToken, dt: float) -> None:
        if not token.closed_reconstructible:
            raise CharterFail("refused ledger commit on unclosed ResidualToken")
        step = max(0.0, float(dt))
        self.integral_G_dt += token.G * step
        self.phi_L[0] += token.L * step
        self.phi_G[0] += token.R_booked * step
        self.phi_Em[0] += token.R_signed * step
        self.phi_Th[0] += token.H * step
        self.committed_steps += 1

    def route_teach_rebound(self, token: ResidualToken, dt: float) -> None:
        step = max(0.0, float(dt))
        self.phi_Th[1] += token.R_remainder * step
        self.rebound_steps += 1

    def snapshot(self) -> Dict[str, object]:
        return {
            "Omega_cosmo": round(self.omega_cosmo, 6),
            "integral_G_dt": round(self.integral_G_dt, 6),
            "Phi_20": {
                "Live": [round(x, 6) for x in self.phi_L],
                "Love": [round(x, 6) for x in self.phi_G],
                "Learn": [round(x, 6) for x in self.phi_Em],
                "Teach": [round(x, 6) for x in self.phi_Th],
            },
            "committed_steps": self.committed_steps,
            "rebound_steps": self.rebound_steps,
        }


@dataclass
class HealthSnapshot:
    """Host-reported stress and residual. Never grants a capability."""

    C: float = 0.0
    kappa: float = 0.0
    H: float = 0.0
    key_epoch: int = 0
    live_faces: int = LANES
    L: float = 0.0
    dt: float = 1.0
    gradient_residual: float = 0.0
    kappa_floor: float = KAPPA_FLOOR_DEFAULT
    map_residuals: Optional[Dict[str, float]] = None
    R_signed: Optional[float] = None
    residual_token: Optional[ResidualToken] = None
    touched_paths: List[str] = field(default_factory=list)
    node_id: Optional[str] = None

    def ukemi(self) -> bool:
        return self.kappa >= UKEMI_KAPPA or self.H >= UKEMI_ENERGY

    def below_quorum(self) -> bool:
        return self.live_faces < QUORUM

    def resolve_token(self, within_bounds: bool = True) -> ResidualToken:
        if self.residual_token is not None:
            return self.residual_token
        if self.map_residuals is not None:
            tok = ResidualToken.from_klein_maps(
                self.map_residuals,
                H=self.H,
                L=self.L,
                R_signed=self.R_signed,
                kappa_floor=self.kappa_floor,
                within_bounds=within_bounds,
            )
            self.gradient_residual = tok.G
            return tok
        rem = self.gradient_residual * self.kappa_floor
        signed = float(self.R_signed) if self.R_signed is not None else rem
        closed = bool(within_bounds) and abs(signed) < self.kappa_floor and rem < self.kappa_floor
        return ResidualToken(
            R=rem,
            H=self.H,
            G=self.gradient_residual,
            L=self.L,
            R_signed=signed,
            R_booked=0.0 if not closed else rem,
            R_remainder=rem,
            closed_reconstructible=closed,
            kappa_floor=self.kappa_floor,
        )
