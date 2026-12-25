"""Attack suite. Each attack runs against HB-ILAP and against a variant with ONE defence removed."""
import sys, json, os, random; sys.path.insert(0,'.')
from hbilap import crypto as c, reputation as rep, ledger as L
from hbilap.protocol import *
from hbilap.protocol import Reject
N=1000; R=[]
def ok(f):
    try: return bool(f())
    except (Reject, ValueError, AssertionError, TypeError): return False
def rec(name, defence, f, abl=None, n=N):
    s=sum(ok(f) for _ in range(n)); a=None if abl is None else sum(ok(abl) for _ in range(n))
    R.append(dict(attack=name,defence=defence,n=n,success=s,ablated=a)); print(name,s,a,flush=True)
def world(t=B,**f):
    g=Gateway(os.urandom(16),flags=Flags(**f)); d=provision(t,g)
    if t!=A: run_full(d,g)
    return g,d
def replay(**f):
    g,d=world(A,**f); m=d.res_1(g.flags); k1=g.res(m)[1]; return g.res(m)[1] is not None
rec('Replay of a resumption request','Single-use chain index',lambda:replay(),lambda:replay(index_check=False))
def replay_full():
    g,d=world(); m1=d.full_1(); m2=g.full_2(m1); m3=d.full_3(m2); g.full_4(d.id,m3,m1); g.full_2(m1); g.full_4(d.id,m3,m1); return True
rec('Replay of a full handshake','Fresh gateway KEM secrets',replay_full)
def imp_dev():
    g,d=world(); e=Device(d.id,B,g.rec,sk=c.kem_keygen()[0],pk=d.rec.pk,home=g.id); m1=e.full_1(); m2=g.full_2(m1)
    try: m3=e.full_3(m2)
    except Reject: m3=os.urandom(32)
    g.full_4(d.id,m3,m1); return True
rec('Device impersonation without its key','Device KEM secret',imp_dev)
def imp_gw():
    g,d=world(); f=Gateway(g.id); f.rec=g.rec; f.register(d.rec); m1=d.full_1(); d.full_3(f.full_2(m1)); return True
rec('Rogue gateway','Gateway KEM secret',imp_gw)
def mitm():
    g,d=world(C); m1=d.full_1(); _,epk=c.kem_keygen(); x=m1[:54]+epk+m1[1238:]; d.full_3(g.full_2(x)); return True
rec('Ephemeral-key substitution','Transcript in key schedule',mitm)
def tamper():
    g,d=world(A); m=bytearray(d.res_1()); m[random.randrange(len(m))]^=1<<random.randrange(8); g.res(bytes(m)); return True
rec('Random bit flip in a request','MAC over full message',tamper)
def down(**f):      # victim is tier C; its legacy tier-A key has leaked
    g,d=world(C,**f); leak=os.urandom(32); g.weak[d.id]=leak
    e=Device(d.id,A,g.rec,ck=leak,home=g.id); e.rec=Record(d.id,A,d.rec.pk,g.id); g.res(e.res_1()); return True
rec('Tier downgrade with a leaked weak key','Tier read from the ledger record',lambda:down(),lambda:down(bind_tier=False))
def fs(**f):
    g,d=world(A,**f); m=d.res_1(g.flags); m2,k=g.res(m); d.res_2(m2)
    st=d.ck; ctx=context(A,RES,d.rec.digest(),g.rec.digest()); th=c.H(ctx,m,m2[:16])
    for _ in range(64):
        if c.expand(chain_out(st),b'sk',th)==k: return True
        st=chain_next(st)
    return False
rec('Recover a past session key from stolen state','Chain evolution with erasure',lambda:fs(),lambda:fs(evolve=False))
def poison(**f):
    g,d=world(B,**f)
    for _ in range(20):
        try: g.res(d.id+B+RES+bytes(4)+os.urandom(16)+os.urandom(32)) if g.peers[d.id].i==0 else g.res(d.id+B+RES+(g.peers[d.id].i).to_bytes(4,'big')+os.urandom(48))
        except Reject: pass
    return g.peers[d.id].suspended
rec('Reputation poisoning by a keyless attacker','Only authenticated events count',lambda:poison(),lambda:poison(auth_rep=False))
def revoked(status=True,fresh=True):
    g,d=world(B,check_status=status); r=d.rec
    if fresh: g.view[d.id]=Record(r.id,r.tier,r.pk,r.home,r.rev+1,'revoked')   # certified revocation reaches the gateway
    g.res(d.res_1()); return True
rec('Access after revocation','Status check and record in context',lambda:revoked(),lambda:revoked(False,False))
rev1=sum(ok(lambda:revoked(False,True)) for _ in range(N)); print('revoked, status check alone removed',rev1)
def rogue(limit):   # thief of the chain key poses as the gateway; success = device accepts more than r_max sessions
    g,d=world(B); fake=Gateway(g.id); fake.rec=g.rec; fake.register(d.rec); q=fake.peers[d.id]; q.ck=d.ck; q.i=d.j; n=0
    try:
        for _ in range(100):
            q.left=10**6; m2,k=fake.res(d.res_1(Flags(device_limit=limit))); assert d.res_2(m2)==k; n+=1
    except Reject: pass
    rogue.n=n; return n>64
rec('Rogue gateway with a stolen chain key, over 64 sessions','Device-side limit R_max',lambda:rogue(True),lambda:rogue(False),n=200)
rogue(True); rn=rogue.n; print('sessions a device grants a thief-gateway',rn)
def desync(k):      # adversary drops k replies (half) and k requests; device retransmits the same bytes
    g,d=world(A); m=d.res_1()
    for i in range(k):
        if i%2: g.res(d.resend())
    m2,_=g.res(d.resend()); d.res_2(m2); m2,_=g.res(d.res_1()); d.res_2(m2); return True
def abandon(k):     # device loses state of k attempts (for example power failures) and starts new ones
    g,d=world(A)
    for _ in range(k): d.res_1()
    m2,_=g.res(d.res_1()); d.res_2(m2); return True
rec('Lock-out by dropping 1,000 messages','Idempotent retransmission',lambda:not desync(1000) ,lambda:not ok(lambda:abandon(1000)),n=200)
ab={k:sum(ok(lambda:abandon(k)) for _ in range(200)) for k in (1,8,31,32,33)}; print('abandoned attempts',ab)
def equiv(q=None):
    led=L.Ledger(4,byz=1); sk,pk=c.dsa_keygen(); 
    hs=[L.Header(b'g'*16,7,(),os.urandom(32),1,0) for _ in range(2)]; got=0
    vs=[random.sample([1,2,3],3) for _ in hs]
    cert=[]
    for h,first in zip(hs,((1,2),(3,2))):    # adversary shows each version to different honest validators first
        s=c.dsa_sign(sk,h.enc()); v=[(k,g) for k in (0,)+first if (g:=led.V[k].vote(h,s,pk))]; cert.append(len(v))
    return min(cert)>=(q or led.q)
rec('Gateway equivocation, 1 of 4 validators Byzantine','Fixed quorum 2f + 1',lambda:equiv(),lambda:equiv(2),n=300)
def ltam():
    ev=[os.urandom(32) for _ in range(256)]; root,lv=L.merkle(ev); i=random.randrange(256); p=L.prove(lv,i); assert L.check(root,ev[i],p)
    return L.check(root,os.urandom(32),p)
rec('Forged audit record','Merkle inclusion proof',ltam)
heal=[]
for _ in range(300):
    g,d=world(B)
    for _ in range(random.randrange(12)): run_full(d,g)          # raises reputation
    for _ in range(random.randrange(g.peers[d.id].left)): run_res(d,g)
    st=d.ck; left=g.peers[d.id].left; e=Device(d.id,B,g.rec,pk=d.rec.pk,ck=st,home=g.id); e.rec=d.rec; e.j=d.j; k=0
    while ok(lambda:(g.res(e.res_1()),True)[1]): k+=1
    assert k==left; run_full(d,g); heal.append(k); assert not ok(lambda:(g.res(e.res_1()),True)[1])
print('stolen chain usable for: max',max(heal),'mean',sum(heal)/300)
json.dump(dict(rogue_sessions=rn,revoked_status_only=rev1,heal_max=max(heal),heal_mean=sum(heal)/300,heal_n=300,rows=R,abandoned=ab),open('results/attacks.json','w'),indent=1)
