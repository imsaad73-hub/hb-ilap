"""HB-ILAP: ledger-bound, tiered, post-quantum device authentication.
Tier A: symmetric forward-evolving chain only.   Tier B: ML-KEM-768 handshake + chain.
Tier C: X25519 + ML-KEM-768 handshake + chain."""
import os, struct
from dataclasses import dataclass, field
from . import crypto as c, reputation as rep

A, B, C = b"A", b"B", b"C"
FULL, RES = b"F", b"R"
class Reject(Exception): pass

@dataclass(frozen=True)
class Record:
    """Ledger record of a device or gateway. `rev` increases with every change."""
    id: bytes; tier: bytes; pk: bytes; home: bytes; rev: int = 0; status: str = "active"
    def enc(self): return b"|".join([self.id, self.tier, self.home, struct.pack(">I", self.rev), self.status.encode()]) + c.H(self.pk)
    def digest(self): return c.H(b"rec", self.enc())

def context(tier, mode, rD, rG): return c.H(b"HB-ILAP/2", tier, mode, rD, rG)
def chain_next(ck): return c.expand(ck, b"chain")
def chain_out(ck): return c.expand(ck, b"out")

@dataclass
class Flags:            # defences that the ablation study switches off one at a time
    bind_tier: bool = True      # gateway takes the tier from the ledger record, context binds it
    index_check: bool = True    # single-use, monotone chain index
    evolve: bool = True         # one-way chain evolution with erasure
    auth_rep: bool = True       # only authenticated events change reputation
    check_status: bool = True   # revocation status read from the ledger view
    device_limit: bool = True   # device itself refuses chain positions beyond r_max

class Device:
    def __init__(s, id, tier, gw_rec, sk=None, pk=b"", ck=None, home=b"", r_max=64):
        s.id, s.tier, s.sk, s.ck, s.j = id, tier, sk, ck, 0
        s.rec = Record(id, tier, pk, home); s.gw = gw_rec; s.sessions = []; s.r_max = r_max
    # ---- full handshake
    def full_1(s):
        s.esk, epk = c.kem_keygen(); s.ssG, ctG = c.kem_encaps(s.gw.pk)
        x = b""
        if s.tier == C: s.xsk, x = c.x_keygen()
        nD = os.urandom(32)
        s.m1 = s.id + s.tier + FULL + struct.pack(">I", s.rec.rev) + nD + epk + ctG + x
        return s.m1
    def full_3(s, m2):
        ctE, ctD, x, tag = m2[:1088], m2[1088:2176], m2[2176:-32], m2[-32:]
        ikm = c.kem_decaps(s.esk, ctE) + s.ssG + c.kem_decaps(s.sk, ctD)
        if s.tier == C: ikm += c.x_dh(s.xsk, x)
        ctx = context(s.tier, FULL, s.rec.digest(), s.gw.digest())
        th = c.H(ctx, s.m1, m2[:-32]); prk = c.extract(ctx, ikm)
        if not c.eq(tag, c.MAC(c.expand(prk, b"kG", th), th)): raise Reject("gateway tag")
        out = c.MAC(c.expand(prk, b"kD", th), th, tag)
        s.sk_sess = c.expand(prk, b"sk", th); s.ck = c.expand(prk, b"ck", th); s.j = 0
        s.esk = s.ssG = s.xsk = None; s.sessions.append(s.sk_sess); return out
    # ---- resumption (the only mode for tier A)
    def res_1(s, flags=Flags()):
        # without this limit a thief of the chain key could pose as the gateway for ever
        if s.tier != A and flags.device_limit and s.j >= s.r_max: raise Reject("full handshake required")
        out = chain_out(s.ck); s.jj = s.j
        if flags.evolve: s.ck = chain_next(s.ck)       # erase before sending
        s.j += 1
        ctx = context(s.tier, RES, s.rec.digest(), s.gw.digest())
        body = s.id + s.tier + RES + struct.pack(">I", s.jj) + os.urandom(16)
        s.out = out; s.m1 = body + c.MAC(c.expand(out, b"d"), ctx, body); return s.m1
    def resend(s):                      # lost reply: repeat the SAME bytes, consume no index
        return s.m1
    def res_2(s, m2):
        nG, tag = m2[:16], m2[16:]; ctx = context(s.tier, RES, s.rec.digest(), s.gw.digest())
        th = c.H(ctx, s.m1, nG)
        if not c.eq(tag, c.MAC(c.expand(s.out, b"g"), th)): raise Reject("gateway tag")
        s.sk_sess = c.expand(s.out, b"sk", th); s.out = None; s.sessions.append(s.sk_sess); return s.sk_sess

@dataclass
class Peer:
    ck: bytes = None; i: int = 0; left: int = 0; tau: float = 0.5; pend: dict = None; suspended: bool = False; last: tuple = None

class Gateway:
    def __init__(s, id, policy=None, flags=None, window=32):
        s.id = id; s.sk, pk = c.kem_keygen(); s.rec = Record(id, b"G", pk, id)
        s.p = policy or rep.Policy(); s.flags = flags or Flags(); s.W = window
        s.view = {}; s.peers = {}; s.events = []; s.noise = 0; s.weak = {}
    def register(s, rec, ck=None):
        s.view[rec.id] = rec; s.peers[rec.id] = Peer(ck=ck, tau=s.p.tau0)
    def _log(s, *f): s.events.append(c.H(*f))
    def _fail(s, id):
        s.noise += 1                                    # unauthenticated: rate-limit only
        if not s.flags.auth_rep and id in s.peers:      # ablation: naive rule
            s.report(id, False)
    def report(s, id, ok):
        q = s.peers[id]; q.tau = rep.update(q.tau, ok, s.p)
        if q.tau < s.p.tau_min: q.suspended = True
    def _rec(s, id, tier):
        r = s.view.get(id)
        if r is None: raise Reject("unknown device")
        if s.flags.check_status and r.status != "active": raise Reject("revoked")
        if s.peers[id].suspended: raise Reject("suspended")
        if s.flags.bind_tier and r.tier != tier: raise Reject("tier mismatch")
        return r
    # ---- full handshake
    def full_2(s, m1):
        id, tier = m1[:16], m1[16:17]; r = s._rec(id, tier)
        if tier == A: raise Reject("tier A has no KEM key")
        epk, ctG, x = m1[54:1238], m1[1238:2326], m1[2326:]
        ssG = c.kem_decaps(s.sk, ctG); ssE, ctE = c.kem_encaps(epk); ssD, ctD = c.kem_encaps(r.pk)
        ikm, xpub = ssE + ssG + ssD, b""
        if tier == C: xs, xpub = c.x_keygen(); ikm += c.x_dh(xs, x)
        body = ctE + ctD + xpub; ctx = context(tier, FULL, r.digest(), s.rec.digest())
        th = c.H(ctx, m1, body); prk = c.extract(ctx, ikm)
        tag = c.MAC(c.expand(prk, b"kG", th), th)
        q = s.peers[id]                                 # concurrent attempts are kept apart
        if q.pend is None: q.pend = {}
        if len(q.pend) >= 8: q.pend.pop(next(iter(q.pend)))
        q.pend[c.H(m1)] = (prk, th, tag); return body + tag
    def full_4(s, id, m3, m1):      # m1 stands for the connection the reply arrives on
        q = s.peers[id]
        got = (q.pend or {}).pop(c.H(m1), None)
        if got is None: raise Reject("no pending handshake")
        prk, th, tag = got
        if not c.eq(m3, c.MAC(c.expand(prk, b"kD", th), th, tag)): s._fail(id); raise Reject("device tag")
        q.ck = c.expand(prk, b"ck", th); q.i = 0; s.report(id, True); q.left = rep.budget(q.tau, s.p)
        s._log(b"full", id, th); return c.expand(prk, b"sk", th)
    # ---- resumption
    def res(s, m1):
        id, tier = m1[:16], m1[16:17]; j, = struct.unpack(">I", m1[18:22]); body, tag = m1[:38], m1[38:]
        r = s._rec(id, tier); q = s.peers[id]
        if q.last and s.flags.index_check and c.eq(q.last[0], c.H(m1)): return q.last[1], None   # idempotent reply, no new session
        if tier == A and id in s.weak and not s.flags.bind_tier: ck, i = s.weak[id], 0   # ablation only
        else: ck, i = q.ck, q.i
        if ck is None: raise Reject("no chain")
        if tier != A and q.left <= 0: raise Reject("budget exhausted")
        if s.flags.index_check and not (i <= j < i + s.W): raise Reject("index")
        k = ck
        if s.flags.evolve:
            for _ in range(max(0, j - i)): k = chain_next(k)
        out = chain_out(k); ctx = context(tier, RES, r.digest() if s.flags.bind_tier else Record(r.id, tier, r.pk, r.home, r.rev).digest(), s.rec.digest())
        if not c.eq(tag, c.MAC(c.expand(out, b"d"), ctx, body)): s._fail(id); raise Reject("device tag")
        if s.flags.evolve and s.flags.index_check: q.ck, q.i = chain_next(k), j + 1
        elif s.flags.evolve is False: q.i = j + 1 if s.flags.index_check else i
        if tier != A: q.left -= 1
        s.report(id, True)
        nG = os.urandom(16); th = c.H(ctx, m1, nG); s._log(b"res", id, th)
        m2 = nG + c.MAC(c.expand(out, b"g"), th); q.last = (c.H(m1), m2)
        return m2, c.expand(out, b"sk", th)

def provision(tier, gw, name=None):
    id = c.H(name or os.urandom(16))[:16]
    if tier == A:
        ck = os.urandom(32); d = Device(id, A, gw.rec, ck=ck, home=gw.id); gw.register(d.rec, ck)
    else:
        sk, pk = c.kem_keygen(); d = Device(id, tier, gw.rec, sk=sk, pk=pk, home=gw.id); gw.register(d.rec)
    return d
def run_full(d, g):
    m1 = d.full_1(); m2 = g.full_2(m1); m3 = d.full_3(m2); k = g.full_4(d.id, m3, m1)
    assert k == d.sk_sess; return len(m1), len(m2), len(m3)
def run_res(d, g):
    m1 = d.res_1(g.flags); m2, k = g.res(m1); assert d.res_2(m2) == k; return len(m1), len(m2)
