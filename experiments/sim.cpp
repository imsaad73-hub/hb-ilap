// Discrete-event model: devices -> gateways (c-core FCFS) -> validators (c-core FCFS). Times in ms.
#include <bits/stdc++.h>
using namespace std; typedef function<void()> F;
struct Ev{double t;long s;F f;bool operator<(const Ev&o)const{return t>o.t||(t==o.t&&s>o.s);}};
priority_queue<Ev> Q; double now=0; long sq=0; void at(double t,F f){Q.push({t,sq++,move(f)});}
struct Srv{int c;int busy=0;double work=0;deque<pair<double,F>> q;Srv(int c=4):c(c){}
 void go(double s,F f){if(busy<c){busy++;run(s,move(f));}else q.push_back({s,move(f)});}
 void run(double s,F f){work+=s;at(now+s,[this,f]{f();if(!q.empty()){auto x=move(q.front());q.pop_front();run(x.first,move(x.second));}else busy--;});}};
int main(int a,char**v){ map<string,double> P; for(int i=1;i<a;i++){string s=v[i];auto k=s.find('=');P[s.substr(0,k)]=stod(s.substr(k+1));}
 mt19937_64 r((long)P["seed"]); auto U=[&](double x,double y){return uniform_real_distribution<>(x,y)(r);}; auto X=[&](double m){return exponential_distribution<>(1/m)(r);};
 int D=P["D"],NG=10,n=P["n"],f=(n-1)/3,q=2*f+1,R=P["R"],B=P["B"]; double T=P["T"],W=20000,E=W+P["dur"]; bool inl=P["inline"],res=P["res"];
 vector<Srv> G(NG,Srv(4)),V(n,Srv(4)); struct Bt{vector<double> ev;long id=0;}; vector<Bt> bt(NG); vector<int> left(D),tier(D);
 vector<double> lat,fin; double bytes=0,wire=0; long done=0,arr=0,ncert=0;
 // certify: gateway signs, validators verify+sign, gateway verifies q votes
 auto cert=[&](int g,F cb){ G[g].go(P["gs"],[&,g,cb]{ auto got=make_shared<int>(0); auto ver=make_shared<int>(0);
   for(int k=0;k<n;k++) at(now+U(5,25),[&,g,k,got,ver,cb]{V[k].go(P["gv"]+P["gs"],[&,g,got,ver,cb]{at(now+U(5,25),[&,g,got,ver,cb]{
     if(++*got<=q) G[g].go(P["gv"],[&,ver,cb]{ if(++*ver==q) cb(); }); });});}); }); };
 double hdr=132+P["sig"]+q*(P["sig"]+2);
 function<void(int)> flush=[&](int g){ auto e=make_shared<vector<double>>(); e->swap(bt[g].ev); bt[g].id++; if(e->empty())return; if(now>=W&&now<E){bytes+=hdr;ncert++;}
   cert(g,[&,e]{for(double t:*e) if(t>=W&&t<E) fin.push_back(now-t);}); };
 auto log=[&](int g){ bt[g].ev.push_back(now); if((int)bt[g].ev.size()>=B) flush(g); else if(bt[g].ev.size()==1){long id=bt[g].id; at(now+P["delta"],[&,g,id]{if(bt[g].id==id) flush(g);});} };
 auto net=[&]{return U(5,15);};
 function<void(int)> start=[&](int d){ if(now>=E) return; double t0=now; int g=d%NG; arr++; bool rs= res&&(tier[d]==0||left[d]>0);
   auto fini=[&,t0]{ if(t0>=W&&t0<E){lat.push_back(now-t0);done++;} };
   if(rs){ if(tier[d]) left[d]--; if(t0>=W) wire+=P["rbytes"];
     at(now+P["rdev"]+P["rair"]+net(),[&,g,fini]{G[g].go(P["rgw"],[&,g,fini]{ if(inl) cert(g,[&,fini]{at(now+net(),fini);}); else {log(g); at(now+net(),fini);} });}); if(inl&&t0>=W) bytes+=96+P["sig"]+q*(P["sig"]+2)/256.; }
   else { left[d]=R; if(t0>=W) wire+=P["fbytes"]; double h=P["fdev"]/2,ai=P["fair"]/3;
     at(now+h+ai+net(),[&,g,fini,h,ai,t0]{G[g].go(P["fgw"]/2,[&,g,fini,h,ai,t0]{at(now+net()+ai+h,[&,g,fini,ai,t0]{
        if(!inl) fini();
        at(now+ai+net(),[&,g,fini,t0]{G[g].go(P["fgw"]/2,[&,g,fini,t0]{ if(inl){ cert(g,[&,fini]{at(now+net(),fini);}); if(t0>=W) bytes+=96+P["sig"]+q*(P["sig"]+2)/256.; } else log(g); });}); });});}); }
   at(now+X(T),[&,d]{start(d);}); };
 for(int d=0;d<D;d++){ double u=U(0,1); tier[d]=u<.5?0:1; left[d]=R?(int)U(0,R+1):0; at(X(T),[&,d]{start(d);}); }
 while(!Q.empty()){auto e=Q.top();Q.pop();now=e.t;if(now>E+60000)break;e.f();}
 auto pc=[](vector<double>&x,double p){if(x.empty())return 0.;size_t k=min(x.size()-1,(size_t)(p*x.size()));nth_element(x.begin(),x.begin()+k,x.end());return x[k];};
 double gw=0,vw=0; for(auto&s:G)gw+=s.work; for(auto&s:V)vw+=s.work; double c=max(1L,done);
 printf("{\"done\":%ld,\"p50\":%.4f,\"p95\":%.4f,\"p99\":%.4f,\"fin50\":%.3f,\"fin95\":%.3f,\"ledger\":%.3f,\"wire\":%.2f,\"gutil\":%.6f,\"vutil\":%.6f}\n",done,pc(lat,.5),pc(lat,.95),pc(lat,.99),pc(fin,.5),pc(fin,.95),bytes/c,wire/c,gw/(NG*4*E),vw/(n*4*E));
}
