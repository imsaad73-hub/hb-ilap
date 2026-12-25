"""Baseline handshakes with pinned (pre-distributed) long-term keys, no certificates.
These are protocol PATTERNS, implemented here on the same primitives and key schedule."""
import os
from . import crypto as c
class Signed:
    """SIGMA-style mutual authentication: ephemeral exchange plus one signature per side."""
    def __init__(s, kex, sig):
        s.kex, s.sig = kex, sig
        s.kg, s.sg, s.vf = (c.ec_keygen, c.ec_sign, c.ec_verify) if sig == "ecdsa" else (c.dsa_keygen, c.dsa_sign, c.dsa_verify)
        s.dsk, s.dpk = s.kg(); s.gsk, s.gpk = s.kg(); s.id = os.urandom(16)
    def d1(s):
        s.m1 = s.id + os.urandom(32)
        if "k" in s.kex: s.esk, p = c.kem_keygen(); s.m1 += p
        if "x" in s.kex: s.xsk, p = c.x_keygen(); s.m1 += p
        return s.m1
    def g2(s, m1):
        o, ikm, b = 48, b"", b""
        if "k" in s.kex: ss, ct = c.kem_encaps(m1[o:o+1184]); o += 1184; ikm += ss; b += ct
        if "x" in s.kex: xs, xp = c.x_keygen(); ikm += c.x_dh(xs, m1[o:o+32]); b += xp
        th = c.H(m1, b); s.gprk = c.extract(th, ikm); sg = s.sg(s.gsk, b"G" + th)
        s.gth = c.H(th, sg); return b + sg + c.MAC(c.expand(s.gprk, b"kG"), th)
    def d3(s, m2):
        o, ikm = 0, b""
        if "k" in s.kex: ikm += c.kem_decaps(s.esk, m2[:1088]); o = 1088
        if "x" in s.kex: ikm += c.x_dh(s.xsk, m2[o:o+32]); o += 32
        th = c.H(s.m1, m2[:o]); prk = c.extract(th, ikm); sg = m2[o:-32]
        assert s.vf(s.gpk, b"G" + th, sg) and c.eq(m2[-32:], c.MAC(c.expand(prk, b"kG"), th))
        th2 = c.H(th, sg); s.k = c.expand(prk, b"sk", th2); sd = s.sg(s.dsk, b"D" + th2)
        return sd + c.MAC(c.expand(prk, b"kD"), th2)
    def g4(s, m3):
        assert s.vf(s.dpk, b"D" + s.gth, m3[:-32]) and c.eq(m3[-32:], c.MAC(c.expand(s.gprk, b"kD"), s.gth))
        assert c.expand(s.gprk, b"sk", s.gth) == s.k
