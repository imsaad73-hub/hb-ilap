"""Thin wrappers around standard primitives (OpenSSL via pyca/cryptography).
ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), X25519, ECDSA P-256, SHA-256, HMAC, HKDF."""
import hashlib, hmac
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x25519, ec
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

H = lambda *a: hashlib.sha256(b"".join(len(x).to_bytes(4, "big") + x for x in a)).digest()
MAC = lambda k, *a: hmac.digest(k, b"".join(len(x).to_bytes(4, "big") + x for x in a), "sha256")
eq = hmac.compare_digest

def extract(salt, ikm): return hmac.digest(salt, ikm, "sha256")
def expand(prk, label, info=b""): return hmac.digest(prk, label + info + b"\x01", "sha256")

def kem_keygen(): sk = mlkem.MLKEM768PrivateKey.generate(); return sk, sk.public_key().public_bytes_raw()
def kem_encaps(pk): return mlkem.MLKEM768PublicKey.from_public_bytes(pk).encapsulate()   # (ss, ct)
def kem_decaps(sk, ct): return sk.decapsulate(ct)
def x_keygen(): sk = x25519.X25519PrivateKey.generate(); return sk, sk.public_key().public_bytes_raw()
def x_dh(sk, pk): return sk.exchange(x25519.X25519PublicKey.from_public_bytes(pk))
def dsa_keygen(): sk = mldsa.MLDSA65PrivateKey.generate(); return sk, sk.public_key().public_bytes_raw()
def dsa_sign(sk, m): return sk.sign(m)
def dsa_verify(pk, m, s):
    try: mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(s, m); return True
    except Exception: return False
def ec_keygen():
    sk = ec.generate_private_key(ec.SECP256R1())
    return sk, sk.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.CompressedPoint)
def _ecpk(pk): return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk)
def ec_dh(sk, pk): return sk.exchange(ec.ECDH(), _ecpk(pk))
def ec_sign(sk, m):
    r, s = decode_dss_signature(sk.sign(m, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")
def ec_verify(pk, m, s):
    try:
        _ecpk(pk).verify(encode_dss_signature(int.from_bytes(s[:32], "big"), int.from_bytes(s[32:], "big")),
                         m, ec.ECDSA(hashes.SHA256())); return True
    except Exception: return False
