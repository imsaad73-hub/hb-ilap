"""Draws every figure from the JSON files in results/."""
import json, matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':8.5,'axes.titlesize':9,'axes.labelsize':8.5,'xtick.labelsize':8,'ytick.labelsize':8,'legend.fontsize':8,
 'axes.spines.top':False,'axes.spines.right':False,'legend.frameon':False,'savefig.dpi':400,'axes.titlelocation':'left','hatch.linewidth':.6})
J=lambda n:json.load(open(f'results/{n}.json')); dev,sim,rep,bench=J('device'),J('sim'),J('reputation'),J('bench')
BL,OR,GR,LB,RD='#1F5FBF','#C8641B','#7A7A7A','#8FB3E6','#B3261E'
def letter(ax,l,x=-.16): ax.text(x,1.05,l,transform=ax.transAxes,fontweight='bold',fontsize=10.5)
def save(f,n): f.savefig(f'figures/{n}.png',bbox_inches='tight',pad_inches=.05); plt.close(f)
def box(ax,x,y,w,h,t,fc='white',ec='#333',fs=8.5,bold=False,al='center'):
    ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0,rounding_size=.08',fc=fc,ec=ec,lw=1))
    ax.text(x+w/2 if al=='center' else x+.12,y+h/2,t,ha=al,va='center',fontsize=fs,fontweight='bold' if bold else None,linespacing=1.35)
def arr(ax,a,b,c='#333',st='-|>',ls='-'): ax.annotate('',b,a,arrowprops=dict(arrowstyle=st,color=c,lw=1.2,ls=ls,shrinkA=0,shrinkB=0))
# ---------- Fig 1 architecture
f,ax=plt.subplots(figsize=(7,3.9)); ax.set_xlim(0,15.4); ax.set_ylim(0,7.8); ax.axis('off'); F=7.6
for x,t in ((1.75,'Devices'),(7.05,'Edge gateways'),(13.0,'Consortium validators')): ax.text(x,7.45,t,ha='center',fontweight='bold',fontsize=9)
box(ax,.05,5.3,3.4,1.4,'Tier A: constrained\nsymmetric chain only',fc='#EEF3FB',fs=F); box(ax,.05,3.1,3.4,1.4,'Tier B: 32-bit MCU\nML-KEM-768 + chain',fc='#DCE8F8',fs=F); box(ax,.05,.9,3.4,1.4,'Tier C: Linux class\nX25519, ML-KEM-768\n+ chain',fc='#C9DBF4',fs=F)
ax.add_patch(FancyBboxPatch((5.1,.6),3.9,6.4,boxstyle='round,pad=0,rounding_size=.1',fc='#FAFAFA',ec='#333',lw=1))
box(ax,5.35,5.65,3.4,1.0,'Ledger view\n(tier, key, status)',fs=F); box(ax,5.35,4.2,3.4,1.0,'Handshake and\nchain state',fs=F); box(ax,5.35,2.75,3.4,1.0,'Reputation sets\nresumption budget',fs=F); box(ax,5.35,1.0,3.4,1.3,'Event batch,\nMerkle root,\nML-DSA-65 signature',fs=F)
for a,b in ((5.65,5.2),(4.2,3.75),(2.75,2.3)): arr(ax,(7.05,a),(7.05,b))
for y,z in ((6.0,4.95),(3.8,4.6),(1.6,4.25)): arr(ax,(3.5,y),(5.05,z),st='<|-|>')
box(ax,11.4,4.0,3.5,2.6,'$n = 3f+1$ validators\n\ncountersign one batch\nper gateway and slot\n\nfixed quorum $2f+1$',fs=F); box(ax,11.4,.9,3.5,2.1,'Certified batch DAG\nand device records\n(tier, key, status, rev)',fc='#F1F1F1',fs=F)
arr(ax,(8.8,1.65),(11.35,4.5)); ax.text(10.75,2.75,'root and\nsignature',ha='left',va='center',fontsize=F) if False else ax.text(9.15,4.35,'root and\nsignature',ha='left',va='center',fontsize=F)
arr(ax,(13.15,4.0),(13.15,3.0)); ax.plot([14.9,15.2,15.2,10.2,10.2],[1.95,1.95,7.05,7.05,6.15],color='#333',lw=1.2,ls='--'); arr(ax,(10.2,6.15),(8.8,6.15),ls='--'); ax.text(10.1,5.8,'records',fontsize=F,ha='center')
save(f,'fig1')
# ---------- Fig 2 message flow
f,axs=plt.subplots(1,2,figsize=(7,4.1))
for ax,t in zip(axs,('(a) Full handshake, tiers B and C','(b) Resumption, all tiers')):
    ax.set_xlim(0,10); ax.set_ylim(0,12); ax.axis('off'); ax.text(0,11.7,t,fontsize=9.5,fontweight='bold')
    for x,n in ((.9,'Device'),(9.1,'Gateway')): ax.text(x,10.8,n,ha='center',fontweight='bold'); ax.plot([x,x],[.6,10.5],color='#999',lw=1)
def msg(ax,y,t,b,r=True): arr(ax,(1,y) if r else (9,y),(9,y) if r else (1,y),BL); ax.text(5,y+.18,t,ha='center',va='bottom',fontsize=8.5); ax.text(5,y-.2,b,ha='center',va='top',fontsize=8,color='#555')
def act(ax,x,y,t): ax.text(x,y,t,ha='left' if x<5 else 'right',va='center',fontsize=8,bbox=dict(fc='white',ec='none',pad=1))
a=axs[0]; act(a,1.15,9.9,'ephemeral KeyGen; Encaps to gateway'); msg(a,8.3,r'$id, t, N_D, epk, ct_G\,[,X_D]$','2,326 B (2,358 B)')
act(a,8.85,6.75,'check ledger record; Decaps;\nEncaps to $epk$ and $pk_D$'); msg(a,5,r'$ct_E, ct_D\,[,X_G],\ tag_G$','2,208 B (2,240 B)',False); act(a,1.15,3.6,'2 × Decaps; check $tag_G$'); msg(a,2.4,r'$tag_D$','32 B'); act(a,8.85,.95,'set chain key and budget $R(\\tau)$')
a=axs[1]; act(a,1.15,9.7,'derive $o_j$; replace $ck_j$ by $ck_{j+1}$;\nerase $ck_j$'); msg(a,7.8,r'$id, t, j, n_D, tag_1$','70 B'); act(a,8.85,5.9,'check record, index, budget;\nverify $tag_1$, then advance chain'); msg(a,4,r'$n_G, tag_2$','48 B',False); act(a,1.15,2.3,'check $tag_2$; derive session key;\nerase $o_j$')
f.subplots_adjust(wspace=.08); save(f,'fig2')
# ---------- Fig 3 cost per authentication
R=dev['rows']; am=dev['amort']['64']; names=['Signed PQ\n(ML-KEM + ML-DSA)','Classical\n(ECDHE-ECDSA)','HB-ILAP full\n(tier B)','HB-ILAP full\n(tier C)','HB-ILAP\nresumption']; ks=['ML-KEM + ML-DSA','ECDHE-ECDSA','HB-ILAP full, tier B','HB-ILAP full, tier C','HB-ILAP resumption']; cs=[OR,GR,BL,BL,LB]; hs=['///','...','','','']
f,axs=plt.subplots(1,3,figsize=(7,2.7),sharey=True)
for ax,m,l,fm,L in zip(axs,('bytes','cpu_ms','energy_mJ'),('Bytes on the air','Device CPU time (ms)','Device energy (mJ)'),('{:,.0f}','{:.0f}','{:.2f}'),'abc'):
    v=[R[k][m] for k in ks]; ax.barh(range(5),v,color=cs,hatch=hs,edgecolor='white',height=.66)
    for i,x in enumerate(v): ax.text(x+max(v)*.02,i,fm.format(x),va='center',fontsize=8)
    ax.set_xlim(0,max(v)*1.27); ax.set_xlabel(l); letter(ax,L,-.04); ax.set_yticks(range(5),names); ax.invert_yaxis() if L=='a' else None; ax.tick_params(axis='y',length=0)
f.subplots_adjust(wspace=.1); save(f,'fig3')
# ---------- Fig 4 amortised cost
f,axs=plt.subplots(1,2,figsize=(7,2.9)); st={'Signed + PSK-KEM resumption':(OR,'s','--','Signed PQ, then PSK + ephemeral KEM'),'Signed + PSK resumption':(GR,'^',':','Signed PQ, then plain PSK (no forward secrecy)'),'HB-ILAP, tier B':(BL,'o','-','HB-ILAP, tier B')}
Rs=[int(x) for x in dev['amort']]
for ax,m,l,L in zip(axs,('bytes','energy_mJ'),('Bytes per authentication','Device energy (mJ)'),'ab'):
    for k,(c,mk,ls,lab) in st.items(): ax.plot(range(len(Rs)),[dev['amort'][str(r)][k][m] for r in Rs],color=c,marker=mk,ls=ls,ms=4,lw=1.5,label=lab)
    i=Rs.index(64); ax.axvline(i,color='#BBB',lw=.8,zorder=0); ax.set_yscale('log'); ax.set_xticks(range(len(Rs)),Rs); ax.set_xlabel('Resumptions per full handshake, R'); ax.set_ylabel(l); letter(ax,L)
axs[0].set_yticks([100,300,1000,3000,10000],['100','300','1,000','3,000','10,000']); axs[1].set_yticks([.1,.3,1,3],['0.1','0.3','1','3'])
for a in axs: a.minorticks_off()
axs[0].text(Rs.index(64)-.1,9000,'default\n$R_{max}=64$',ha='right',va='top',fontsize=8,color='#555') if False else None
h,l=axs[0].get_legend_handles_labels(); f.subplots_adjust(wspace=.3,bottom=.33); f.legend(h,l,loc='lower center',ncols=2,bbox_to_anchor=(.5,-.04)); save(f,'fig4')
# ---------- Fig 5 reputation-scaled quorum
f,axs=plt.subplots(1,2,figsize=(7,2.7)); t=rep['farming']; x=[r['k'] for r in t]
ax=axs[0]; ax.plot(x,[100*r['majority'] for r in t],color=RD,lw=1.6); ax.plot(x,[100*r['unanimous'] for r in t],color=OR,lw=1.6,ls='--'); ax.axhline(0,color=BL,lw=2)
ax.text(40,25,'majority of the scaled quorum',ha='right',color=RD,fontsize=8); ax.text(40,4,'all of the scaled quorum',ha='right',color='#A34E12',fontsize=8); ax.text(40,-1.9,'fixed quorum 2f + 1: 0',ha='right',color=BL,fontsize=8)
ax.set_ylim(-3,29); ax.set_xlim(0,41); ax.set_xlabel('Honest authentications before the attack'); ax.set_ylabel('False approval probability (%)'); letter(ax,'a')
ax=axs[1]; q=[r for r in rep['quorum']]; xs=range(len(q)); ax.plot(xs,[100*r['majority'] for r in q],color=RD,marker='s',ms=4,lw=1.4); ax.plot(xs,[100*r['unanimous'] for r in q],color=OR,marker='^',ms=4,ls='--',lw=1.4); ax.plot(xs,[0]*len(q),color=BL,marker='o',ms=4,lw=1.6)
ax.set_xticks(xs,[r['N'] for r in q],fontsize=7.5); ax.set_ylim(-3,29); ax.set_xlabel('Validators, N (f = ⌊(N − 1)/3⌋ Byzantine)'); letter(ax,'b'); f.subplots_adjust(wspace=.22); save(f,'fig5')
# ---------- Fig 6 system latency and ledger
S=sim['scale']; order=['Signed PQ, per-event commit','Signed PQ, batched','Signed PQ, PSK-KEM, batched','ECDSA, per-event commit','HB-ILAP, per-event commit','HB-ILAP, no resumption','HB-ILAP']; c=[OR,OR,OR,GR,LB,LB,BL]; h=['///','///','///','...','','','']
f,axs=plt.subplots(1,3,figsize=(7,3.3),sharey=True)
for ax,m,l,fm,L in zip(axs,('p95','wire','ledger'),('95th-percentile latency (ms)','Handshake bytes','Ledger bytes'),('{:.0f}','{:,.0f}','{:,.0f}'),'abc'):
    v=[S[k]['10000'][m] for k in order]; ax.barh(range(7),v,color=c,hatch=h,edgecolor='white',height=.66)
    for i,z in enumerate(v): ax.text(z+max(v)*.02,i,fm.format(z),va='center',fontsize=8)
    ax.set_xlim(0,max(v)*1.27); ax.set_xlabel(l); letter(ax,L,-.04); ax.set_yticks(range(7),[o.replace(', ',',\n',1) for o in order]); ax.tick_params(axis='y',length=0)
axs[0].invert_yaxis(); f.subplots_adjust(wspace=.1); save(f,'fig6')
# ---------- Fig 7 ledger cost vs load and batch size
f,axs=plt.subplots(1,2,figsize=(7,2.9)); D=[100,500,1000,2500,5000,10000]
ax=axs[0]
for k,cc,mk,ls,lab in (('Signed PQ, per-event commit',OR,'s','--','Signed PQ, per event'),('ECDSA, per-event commit',GR,'^',':','ECDSA, per event'),('HB-ILAP',BL,'o','-','HB-ILAP')): ax.plot(D,[S[k][str(d)]['ledger'] for d in D],color=cc,marker=mk,ls=ls,ms=4,lw=1.5,label=lab)
ax.set_xscale('log'); ax.set_yscale('log'); ax.set_xticks([100,1000,10000],['100','1,000','10,000']); ax.set_yticks([100,300,1000,3000,10000],['100','300','1,000','3,000','10,000']); ax.set_xlabel('Devices'); ax.set_ylabel('Ledger bytes per authentication'); ax.minorticks_off(); ax.set_ylim(80,13000); letter(ax,'a')
ax=axs[1]; B=sim['batch']['10000']; b=['1','4','16','64','256']; ax.plot([B[i]['fin95'] for i in b],[B[i]['ledger'] for i in b],color=BL,marker='o',ms=4,lw=1.5)
for i,(dx,dy) in zip(b,((8,0),(8,0),(8,2),(4,6),(-4,8))): ax.annotate(f'{i}',(B[i]['fin95'],B[i]['ledger']),(dx,dy),textcoords='offset points',fontsize=8,va='center')
ax.text(.95,.93,'labels: batch limit $B_{max}$',transform=ax.transAxes,ha='right',fontsize=8,color='#555'); ax.set_yscale('log'); ax.set_yticks([100,300,1000,3000,10000],['100','300','1,000','3,000','10,000']); ax.minorticks_off(); ax.set_ylim(80,20000); ax.set_xlim(0,1080); ax.set_xlabel('95th-percentile time to ledger finality (ms)'); letter(ax,'b')
hh,l=axs[0].get_legend_handles_labels(); f.subplots_adjust(wspace=.25,bottom=.3); f.legend(hh,l,loc='lower center',ncols=3,bbox_to_anchor=(.5,0)); save(f,'fig7')
