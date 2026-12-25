import sys,json,random; sys.path.insert(0,'.')
from math import comb,log,ceil
from hbilap.reputation import *
p=Policy(); out={}
def hyp_all(N,b,Q): return comb(b,Q)/comb(N,Q) if Q<=b else 0.0
def hyp_maj(N,b,Q):
    m=Q//2+1; return sum(comb(b,k)*comb(N-b,Q-k) for k in range(m,min(b,Q)+1) if Q-k<=N-b)/comb(N,Q)
rows=[]
for N in (4,7,10,13,16,19,22,25,31,40,61,100):
    f=(N-1)//3; rows.append(dict(N=N,f=f,Q=naive_quorum(1.0,N),unanimous=hyp_all(N,f,min(3,N)),majority=hyp_maj(N,f,min(3,N)),fixed=hyp_all(N,f,2*f+1)))
out['quorum']=rows
N,f=31,10; tr=[]; tau=.5
for k in range(0,41):
    Q=min(N,naive_quorum(tau,N)); tr.append(dict(k=k,tau=tau,Q=Q,unanimous=hyp_all(N,f,Q),majority=hyp_maj(N,f,Q),budget=budget(tau,p))); tau=update(tau,True,p)
out['farming']=tr
# Monte Carlo check of the closed form
rnd=random.Random(1); n=200000; h=[sum(x<10 for x in rnd.sample(range(31),3)) for _ in range(n)]
out['mc']=dict(unanimous=sum(x==3 for x in h)/n,majority=sum(x>=2 for x in h)/n,n=n)
t=1.0;k=0
while t>=p.tau_min: t=update(t,False,p);k+=1
out['poison_from_1']=k; t=.5;k=0
while t>=p.tau_min: t=update(t,False,p);k+=1
out['poison_from_05']=k
json.dump(out,open('results/reputation.json','w'),indent=1)
for r in rows: print(r)
print([ (x['k'],round(x['tau'],3),x['Q'],round(x['majority'],4),x['budget']) for x in tr if x['k'] in (0,1,5,10,15,16,17,18,19,20,30,40)],out['mc'],out['poison_from_1'],out['poison_from_05'])
