import json, time, statistics as st, os, sys
sys.path.insert(0,'.'); os.sched_setaffinity(0,{0})
from hbilap import crypto as c, baselines as b
from hbilap.protocol import *
def T(f,n=2000,pre=None):
    v=[]
    for i in range(n+100):
        a=pre() if pre else (); t=time.perf_counter_ns(); f(*a); v.append((time.perf_counter_ns()-t)/1e3)
    v=sorted(v[100:]); return dict(median=v[len(v)//2],p5=v[len(v)//20],p95=v[-len(v)//20],n=n)
R={}
ks,kp=c.kem_keygen(); ss,ct=c.kem_encaps(kp); ds,dp=c.dsa_keygen(); m=os.urandom(64); sg=c.dsa_sign(ds,m)
es,ep=c.ec_keygen(); eg=c.ec_sign(es,m); xs,xp=c.x_keygen()
P=2**256-189
def cheb(x,n):   # T_n(x) mod p by square-and-multiply on the 2x2 recurrence matrix
    def mul(A,B): return ((A[0]*B[0]+A[1]*B[2])%P,(A[0]*B[1]+A[1]*B[3])%P,(A[2]*B[0]+A[3]*B[2])%P,(A[2]*B[1]+A[3]*B[3])%P)
    r=(1,0,0,1); M=(2*x%P,P-1,1,0)
    while n: 
        if n&1: r=mul(r,M)
        M=mul(M,M); n>>=1
    return (r[2]*x+r[3])%P
r1=int.from_bytes(os.urandom(32),'big');r2=int.from_bytes(os.urandom(32),'big');x=12345678901234567
assert cheb(cheb(x,r1),r2)==cheb(cheb(x,r2),r1); assert cheb(3,4)==577
prim={'ML-KEM-768 KeyGen':c.kem_keygen,'ML-KEM-768 Encaps':lambda:c.kem_encaps(kp),'ML-KEM-768 Decaps':lambda:c.kem_decaps(ks,ct),
'ML-DSA-65 Sign':lambda:c.dsa_sign(ds,m),'ML-DSA-65 Verify':lambda:c.dsa_verify(dp,m,sg),'X25519 KeyGen':c.x_keygen,'X25519 DH':lambda:c.x_dh(xs,xp),
'ECDSA P-256 Sign':lambda:c.ec_sign(es,m),'ECDSA P-256 Verify':lambda:c.ec_verify(ep,m,eg),'HMAC-SHA-256 (64 B)':lambda:c.MAC(m[:32],m)}
R['prim']={k:T(f) for k,f in prim.items()}; R['prim']['Chebyshev 256-bit (Python bigint)']=T(lambda:cheb(x,r1),300)
def proto(run,n=2000):
    d=[];g=[]
    for i in range(n+50):
        a,b_=run(); d.append(a);g.append(b_)
    q=lambda v:dict(median=sorted(v[50:])[n//2],p95=sorted(v[50:])[int(n*.95)],mean=sum(v[50:])/n)
    return dict(device=q(d),gateway=q(g))
now=time.perf_counter_ns
def full(t):
    g=Gateway(b'g'*16);d=provision(t,g)
    def r():
        a=now();m1=d.full_1();b_=now();m2=g.full_2(m1);e=now();m3=d.full_3(m2);f=now();g.full_4(d.id,m3,m1);h=now()
        return ((b_-a)+(f-e))/1e3,((e-b_)+(h-f))/1e3
    return r
def res():
    g=Gateway(b'g'*16);d=provision(A,g)
    def r():
        a=now();m1=d.res_1();b_=now();m2,k=g.res(m1);e=now();d.res_2(m2);f=now(); return ((b_-a)+(f-e))/1e3,(e-b_)/1e3
    return r
def sig(k,s):
    z=b.Signed(k,s)
    def r():
        a=now();m1=z.d1();b_=now();m2=z.g2(m1);e=now();m3=z.d3(m2);f=now();z.g4(m3);h=now()
        return ((b_-a)+(f-e))/1e3,((e-b_)+(h-f))/1e3
    return r
R['proto']={'HB-ILAP full, tier B':proto(full(B)),'HB-ILAP full, tier C':proto(full(C)),'HB-ILAP resumption':proto(res()),
 'ECDHE-ECDSA':proto(sig('x','ecdsa')),'ML-KEM + ML-DSA':proto(sig('k','mldsa')),'Hybrid + ML-DSA':proto(sig('xk','mldsa'))}
json.dump(R,open('results/bench.json','w'),indent=1)
for k,v in R['prim'].items(): print(k,round(v['median'],1),round(v['p95'],1))
for k,v in R['proto'].items(): print(k,{a:round(x['median'],1) for a,x in v.items()})
