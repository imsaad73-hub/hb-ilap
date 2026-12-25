"""Device-side cost: exact operation/byte counts from the running code x published Cortex-M4 cycles."""
import sys, json, hashlib, hmac, math, re; sys.path.insert(0,'.')
from hbilap import crypto as c, baselines as b, reputation as rep, protocol as P
SHA_INSTR=0x000b3a06*40/10000; CPI=1.3; SHA=SHA_INSTR*CPI
cyc={'keygen':642096,'encaps':658754,'decaps':707827,'sign':6193171,'verify':2415944,'x25519':548873,'ec_keygen':327000,'ec_sign':375000,'ec_verify':976000}
cnt={'on':False,'sha':0}
def blk(n): return (n+8)//64+1
_s=hashlib.sha256; _h=hmac.digest
class S:
    def __call__(s,x=b''):
        if cnt['on']: cnt['sha']+=blk(len(x))
        return _s(x)
class HL: sha256=S()
class HM:
    compare_digest=hmac.compare_digest
    @staticmethod
    def digest(k,m,a):
        if cnt['on']: cnt['sha']+=blk(64+len(m))+blk(96)
        return _h(k,m,a)
c.hashlib=HL; c.hmac=HM
def dev(f,*a):
    cnt['on']=True; r=f(*a); cnt['on']=False; return r
g=P.Gateway(b'g'*16); out={}
def rec(name,ops,up,down):
    h=cnt['sha']; cnt['sha']=0; cy=sum(cyc[o]*n for o,n in ops.items())+h*SHA
    ncpu=cy/64e6
    def air(L):  # BLE 1M, data-length extension: 244-byte ATT payload, 17 B framing, empty ack PDU, 2 x 150 us IFS
        k=math.ceil(L/244); return (L+17*k)*8e-6, k*80e-6, k*300e-6
    tx=sum(air(L)[0] for L in up)+sum(air(L)[1] for L in down); rx=sum(air(L)[0] for L in down)+sum(air(L)[1] for L in up)
    ifs=sum(air(L)[2] for L in up+down)
    E=3.0*(3.328e-3*ncpu+4.8e-3*tx+4.6e-3*(rx+ifs))
    out[name]=dict(ops=ops,sha=h,cycles=cy,cpu_ms=ncpu*1e3,up=sum(up),down=sum(down),bytes=sum(up)+sum(down),air_ms=(tx+rx+ifs)*1e3,energy_mJ=E*1e3,e_cpu=3e3*3.328e-3*ncpu)
for t,n in ((P.B,'HB-ILAP full, tier B'),(P.C,'HB-ILAP full, tier C')):
    d=P.provision(t,g); m1=dev(d.full_1); m2=g.full_2(m1); m3=dev(d.full_3,m2); g.full_4(d.id,m3,m1)
    ops=dict(keygen=1,encaps=1,decaps=2); 
    if t==P.C: ops['x25519']=2
    rec(n,ops,[len(m1),len(m3)],[len(m2)])
d=P.provision(P.A,g); m1=dev(d.res_1); m2,_=g.res(m1); dev(d.res_2,m2); rec('HB-ILAP resumption',{},[len(m1)],[len(m2)])
for k,s,n in (('x','ecdsa','ECDHE-ECDSA'),('k','mldsa','ML-KEM + ML-DSA'),('xk','mldsa','Hybrid + ML-DSA')):
    z=b.Signed(k,s); m1=dev(z.d1); m2=z.g2(m1); m3=dev(z.d3,m2); z.g4(m3); ops={}
    if 'k' in k: ops.update(keygen=1,decaps=1)
    if 'x' in k: ops['x25519']=2
    ops.update({'ec_sign':1,'ec_verify':1} if s=='ecdsa' else {'sign':1,'verify':1}); rec(n,ops,[len(m1),len(m3)],[len(m2)])
# resumption with a fresh KEM exchange (TLS 1.3 psk_dhe_ke pattern): resumption messages + ephemeral ML-KEM
x=out['HB-ILAP resumption']; cnt['sha']=x['sha']; rec('PSK + ephemeral ML-KEM resumption',dict(keygen=1,decaps=1),[70+1184],[48+1088])
p=rep.Policy(); am={}
for R in (0,1,2,4,8,16,32,64,128,256):
    am[R]={}
    for nm,F,S_ in (('HB-ILAP, tier B','HB-ILAP full, tier B','HB-ILAP resumption'),('HB-ILAP, tier C','HB-ILAP full, tier C','HB-ILAP resumption'),
                    ('Signed + PSK resumption','ML-KEM + ML-DSA','HB-ILAP resumption'),('Signed + PSK-KEM resumption','ML-KEM + ML-DSA','PSK + ephemeral ML-KEM resumption')):
        am[R][nm]={m:(out[F][m]+R*out[S_][m])/(R+1) for m in ('bytes','cpu_ms','energy_mJ')}
json.dump(dict(sha_instr=SHA_INSTR,cpi=CPI,rows=out,amort=am),open('results/device.json','w'),indent=1)
for k,v in out.items(): print(f"{k:38s} sha={v['sha']:3d} cyc={v['cycles']/1e3:9.1f}k cpu={v['cpu_ms']:7.2f} up={v['up']} dn={v['down']} B={v['bytes']} air={v['air_ms']:.1f} E={v['energy_mJ']:.3f} (cpu {v['e_cpu']:.3f})")
for R in (0,8,16,64): print(R,{k:[round(x,2) for x in v.values()] for k,v in am[R].items()})
