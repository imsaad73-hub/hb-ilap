"""Certified batch DAG. A gateway commits a Merkle root of authentication events per slot;
validators countersign; q = 2f+1 signatures of n = 3f+1 form a certificate. The quorum is fixed."""
import struct
from dataclasses import dataclass
from . import crypto as c
def merkle(leaves):
    lv = [c.H(b"L", x) for x in leaves]; levels = [lv]
    while len(lv) > 1:
        lv = [c.H(b"N", lv[i], lv[i+1]) if i + 1 < len(lv) else lv[i] for i in range(0, len(lv), 2)]; levels.append(lv)
    return lv[0], levels
def prove(levels, i):
    p = []
    for lv in levels[:-1]:
        s = i ^ 1
        if s < len(lv): p.append((s < i, lv[s]))
        i //= 2
    return p
def check(root, leaf, proof):
    h = c.H(b"L", leaf)
    for left, s in proof: h = c.H(b"N", s, h) if left else c.H(b"N", h, s)
    return h == root
@dataclass
class Header:
    gw: bytes; seq: int; parents: tuple; root: bytes; count: int; t: int
    def enc(s): return s.gw + struct.pack(">QIQ", s.seq, s.count, s.t) + s.root + b"".join(s.parents)
class Validator:
    def __init__(s, honest=True): s.sk, s.pk = c.dsa_keygen(); s.seen = {}; s.honest = honest
    def vote(s, h, gsig, gpk):
        e = h.enc()
        if not c.dsa_verify(gpk, e, gsig): return None
        if s.honest and s.seen.setdefault((h.gw, h.seq), e) != e: return None     # one vote per slot
        return c.dsa_sign(s.sk, b"vote" + e)
class Ledger:
    def __init__(s, n=4, byz=0):
        s.n, s.f = n, (n - 1) // 3; s.q = 2 * s.f + 1
        s.V = [Validator(k >= byz) for k in range(n)]
    def certify(s, h, gsig, gpk, voters=None):
        v = [(k, g) for k in (voters if voters is not None else range(s.n)) if (g := s.V[k].vote(h, gsig, gpk))]
        return v[:s.q] if len(v) >= s.q else None
    def valid(s, h, cert):
        return cert is not None and len({k for k, _ in cert}) >= s.q and all(c.dsa_verify(s.V[k].pk, b"vote" + h.enc(), g) for k, g in cert)
