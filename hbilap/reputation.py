"""Reputation used only as a cost control: it sets how many cheap resumptions a device gets."""
from dataclasses import dataclass
@dataclass
class Policy:
    alpha: float = 0.85; tau0: float = 0.5; tau_min: float = 0.3; r_max: int = 64
def update(tau, ok, p): return p.alpha * tau + (1 - p.alpha) * (1.0 if ok else 0.0)
def budget(tau, p): return int(p.r_max * max(0.0, (tau - p.tau_min) / (1 - p.tau_min)) + 1e-9)
def naive_quorum(tau, N, qmin=3, qbase=2):
    """Reputation-scaled quorum: the rule analysed (and rejected) in the paper."""
    return max(qmin, int(N * (1 - tau) + 1e-9) + qbase)
