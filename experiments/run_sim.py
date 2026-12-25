import subprocess,json,sys; from concurrent.futures import ThreadPoolExecutor as TP; from math import sqrt
b=json.load(open('results/bench.json')); d=json.load(open('results/device.json'))['rows']; ms=lambda x:x/1000
pr={k:ms(v['median']) for k,v in b['prim'].items()}; g=lambda k:ms(b['proto'][k]['gateway']['mean'])
# ML-DSA signing time varies through rejection sampling: use a mean estimated from the protocol runs
gs=max(pr['ML-DSA-65 Sign'],g('ML-KEM + ML-DSA')-pr['ML-DSA-65 Verify']-pr['ML-KEM-768 Encaps']); gv=pr['ML-DSA-65 Verify']; r=d['HB-ILAP resumption']; F=d['HB-ILAP full, tier B']; S=d['ML-KEM + ML-DSA']; Ec=d['ECDHE-ECDSA']; K=d['PSK + ephemeral ML-KEM resumption']
base=dict(n=4,T=10000,dur=60000,delta=1000,B=256,R=64,rdev=r['cpu_ms'],rair=r['air_ms'],rgw=g('HB-ILAP resumption'),rbytes=r['bytes'],gs=gs,gv=gv,sig=3309)
ours=dict(fdev=F['cpu_ms'],fair=F['air_ms'],fgw=g('HB-ILAP full, tier B'),fbytes=F['bytes']); sig=dict(fdev=S['cpu_ms'],fair=S['air_ms'],fgw=g('ML-KEM + ML-DSA'),fbytes=S['bytes'])
ec=dict(fdev=Ec['cpu_ms'],fair=Ec['air_ms'],fgw=g('ECDHE-ECDSA'),fbytes=Ec['bytes'],gs=pr['ECDSA P-256 Sign'],gv=pr['ECDSA P-256 Verify'],sig=64)
C={'HB-ILAP':{**ours,'inline':0,'res':1},'HB-ILAP, no resumption':{**ours,'inline':0,'res':0},'HB-ILAP, per-event commit':{**ours,'inline':1,'res':1},
 'Signed PQ, batched':{**sig,'inline':0,'res':0},'Signed PQ, PSK-KEM, batched':{**sig,'inline':0,'res':1,'rdev':K['cpu_ms'],'rair':K['air_ms'],'rbytes':K['bytes'],'rgw':g('HB-ILAP resumption')+pr['ML-KEM-768 Encaps']},'Signed PQ, per-event commit':{**sig,'inline':1,'res':0},'ECDSA, per-event commit':{**ec,'inline':1,'res':0}}
def run(p): return json.loads(subprocess.run(['experiments/sim']+[f'{k}={v}' for k,v in p.items()],capture_output=True,text=True,check=True).stdout)
def agg(p,seeds=10):
    with TP(2) as e: x=list(e.map(lambda s:run({**p,'seed':s}),range(1,seeds+1)))
    o={}
    for k in x[0]:
        v=[i[k] for i in x]; m=sum(v)/len(v); sd=sqrt(sum((i-m)**2 for i in v)/(len(v)-1)); o[k]=m; o[k+'_ci']=2.262*sd/sqrt(len(v))
    return o
out={'scale':{},'batch':{},'valid':{},'params':base}
for nm,c in C.items():
    out['scale'][nm]={D:agg({**base,**c,'D':D}) for D in (100,500,1000,2500,5000,10000)}
    x=out['scale'][nm][10000]; print(f"{nm:30s} p50={x['p50']:.1f}±{x['p50_ci']:.2f} p95={x['p95']:.1f} p99={x['p99']:.1f} ledger={x['ledger']:.1f} wire={x['wire']:.0f} fin={x['fin50']:.0f}/{x['fin95']:.0f} g={100*x['gutil']:.2f}% v={100*x['vutil']:.2f}% done={x['done']:.0f}",flush=True)
for D in (100,500,1000,2500,5000): x=out['scale']['HB-ILAP'][D]; print(D,round(x['ledger'],1),round(x['p50'],1),round(x['p95'],1),round(x['fin50']))
for D in (1000,10000):
  out['batch'][D]={B:agg({**base,**C['HB-ILAP'],'D':D,'B':B}) for B in (1,4,16,64,256,1024)}
  print(D,{B:(round(x['ledger'],1),round(x['fin95'])) for B,x in out['batch'][D].items()},flush=True)
for n in (4,7,10,16,31):
  out['valid'][n]={k:agg({**base,**C[k],'D':10000,'n':n}) for k in ('HB-ILAP','Signed PQ, per-event commit')}; print(n,{k:(round(x['ledger'],1),round(x['p95'],1),round(100*x['vutil'],2),round(100*x['gutil'],2)) for k,x in out['valid'][n].items()},flush=True)
json.dump(out,open('results/sim.json','w'),indent=1)
