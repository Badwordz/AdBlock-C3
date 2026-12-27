#include "../AdBlock_C3/dns_cache.h"
#include "../AdBlock_C3/stats.h"
#include <cassert>
#include <cstdio>
#include <vector>
#include <string>
static int fails=0;
#define CHECK(c) do{ if(!(c)){ printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } }while(0)
// build a query
static std::vector<uint8_t> mkq(uint16_t id, const char* name, uint16_t type, bool edns){
  std::vector<uint8_t> p={ (uint8_t)(id>>8),(uint8_t)id, 0x01,0x00, 0,1, 0,0, 0,0, 0,(uint8_t)(edns?1:0) };
  const char* s=name; while(*s){ const char* d=strchr(s,'.'); int n=d? d-s : strlen(s); p.push_back(n); for(int i=0;i<n;i++)p.push_back(s[i]); s+=n; if(*s=='.')s++; }
  p.push_back(0); p.push_back(type>>8); p.push_back(type); p.push_back(0); p.push_back(1);
  if(edns){ uint8_t o[]={0,0,41,0x10,0,0,0,0,0,0,0}; p.insert(p.end(),o,o+11); }
  return p;
}
// response: question + CNAME (ttl t1) + A (ttl t2) + OPT
static std::vector<uint8_t> mkr(const std::vector<uint8_t>& q, int qend, uint32_t t1, uint32_t t2){
  std::vector<uint8_t> r(q.begin(), q.begin()+qend); r[2]=0x81; r[3]=0x80; r[7]=2; r[11]=1;
  uint8_t cn[]={0xC0,0x0C, 0,5, 0,1, (uint8_t)(t1>>24),(uint8_t)(t1>>16),(uint8_t)(t1>>8),(uint8_t)t1, 0,6, 3,'c','d','n',0xC0,0x0C};
  r.insert(r.end(),cn,cn+sizeof cn);
  uint8_t a[]={0xC0,(uint8_t)(qend+12), 0,1, 0,1, (uint8_t)(t2>>24),(uint8_t)(t2>>16),(uint8_t)(t2>>8),(uint8_t)t2, 0,4, 1,2,3,4};
  r.insert(r.end(),a,a+sizeof a);
  uint8_t o[]={0,0,41,0x04,0xD0,0,0,0,0,0,0}; r.insert(r.end(),o,o+11);
  return r;
}
int main(){
  // --- parse + blocked answers
  auto q=mkq(0xBEEF,"Ads.Example.COM",dns::T_A,true); dns::Query Q;
  CHECK(dns::parseQuery(q.data(),q.size(),Q)); CHECK(strcmp(Q.name,"ads.example.com")==0); CHECK(Q.qtype==1);
  std::vector<uint8_t> b(q); b.resize(600); int n=dns::buildBlocked(b.data(),600,Q);
  CHECK(n==Q.qend+16); CHECK(b[7]==1 && b[11]==0 && (b[2]&0x80) && b[3]==0x80);
  uint8_t ip[4]={192,168,1,53}; b.assign(q.begin(),q.end()); b.resize(600); n=dns::buildAddress(b.data(),600,Q,ip,60); CHECK(memcmp(b.data()+n-4,ip,4)==0);
  b.assign(q.begin(),q.end()); n=dns::buildRcode(b.data(),q.size(),Q.qend,3); CHECK(n==Q.qend && (b[3]&0xF)==3 && b[7]==0);
  // --- RR walk / TTL
  auto r=mkr(q,Q.qend,300,120); CHECK(dns::minTtl(r.data(),r.size())==120);
  // --- cache: put, get with different case + id, aging
  dns::Cache<4,512> c; c.put(Q.key,r.data(),r.size(),1000);
  auto q2=mkq(0x1234,"aDS.eXAMPLE.cOM",dns::T_A,true); dns::Query Q2; dns::parseQuery(q2.data(),q2.size(),Q2);
  CHECK(Q2.key==Q.key);
  uint8_t out[600]; int len=c.get(Q2.key, 1000+45000, q2.data(), Q2.qend, out, 600);
  CHECK(len==(int)r.size()); CHECK(out[0]==0x12&&out[1]==0x34); CHECK(memcmp(out+12,q2.data()+12,Q2.qend-12)==0);
  CHECK(dns::minTtl(out,len)==75);       // 120 - 45
  CHECK(c.get(Q2.key, 1000+121000, q2.data(), Q2.qend, out, 600)==0);   // expired
  // AAAA is a different key
  auto q3=mkq(1,"ads.example.com",dns::T_AAAA,false); dns::Query Q3; dns::parseQuery(q3.data(),q3.size(),Q3); CHECK(Q3.key!=Q.key);
  // SERVFAIL / truncated not cached
  auto r2=r; r2[3]=0x82; c.clear(); c.put(Q.key,r2.data(),r2.size(),0); CHECK(c.get(Q.key,1,q.data(),Q.qend,out,600)==0);
  auto r3=r; r3[2]|=0x02; c.put(Q.key,r3.data(),r3.size(),0); CHECK(c.get(Q.key,1,q.data(),Q.qend,out,600)==0);
  // malformed (rdlen too long) not cached
  auto r4=r; r4[Q.qend+11]=200; c.put(Q.key,r4.data(),r4.size(),0); CHECK(c.get(Q.key,1,q.data(),Q.qend,out,600)==0);
  // eviction: 5 entries in a 4-slot cache keeps the newest
  for(int i=0;i<5;i++){ char nm[32]; snprintf(nm,32,"h%d.example.com",i); auto qq=mkq(i,nm,1,false); dns::Query QQ; dns::parseQuery(qq.data(),qq.size(),QQ); auto rr=mkr(qq,QQ.qend,300,300); c.put(QQ.key,rr.data(),rr.size(),i*10);
    if(i==4){ CHECK(c.get(QQ.key,50,qq.data(),QQ.qend,out,600)>0); } }
  CHECK(c.used(60)==4);
  // --- PTR query + answer
  uint8_t pq[128]; uint8_t cip[4]={192,168,1,23}; int pl=dns::buildPtrQuery(pq,0x55AA,cip);
  dns::Query PQ; CHECK(dns::parseQuery(pq,pl,PQ)); CHECK(strcmp(PQ.name,"23.1.168.192.in-addr.arpa")==0); CHECK(PQ.qtype==12);
  std::vector<uint8_t> pr(pq,pq+pl); pr[2]=0x85; pr[3]=0x80; pr[7]=1;
  uint8_t ans[]={0xC0,0x0C,0,12,0,1,0,0,0,60,0,19, 6,'L','a','p','t','o','p',4,'h','o','m','e',3,'l','a','n',0 };
  ans[11]=sizeof(ans)-12; pr.insert(pr.end(),ans,ans+sizeof ans);
  char nm[40]; CHECK(dns::firstPtr(pr.data(),pr.size(),nm,sizeof nm)); CHECK(strcmp(nm,"laptop.home.lan")==0);
  // compression loop must not hang
  uint8_t loop[]={0,0,0x81,0x80,0,0,0,1,0,0,0,0, 0xC0,12, 0,12,0,1,0,0,0,1,0,2, 0xC0,24};
  CHECK(!dns::firstPtr(loop,sizeof loop,nm,sizeof nm));
  // --- normalise
  char d1[]=" https://WWW.Example.com/path?x "; CHECK(dns::normaliseDomain(d1) && strcmp(d1,"example.com")==0);
  char d2[]="exa mple.com"; CHECK(!dns::normaliseDomain(d2) || strcmp(d2,"exa")!=0);
  char d3[]="<script>"; CHECK(!dns::normaliseDomain(d3));
  // --- stats: top-k, log, history
  st::TopK<8> tk; for(int i=0;i<100;i++) tk.add("a.com"); for(int i=0;i<50;i++) tk.add("b.com"); for(int i=0;i<200;i++){ char x[16]; snprintf(x,16,"r%d.com",i); tk.add(x);} for(int i=0;i<30;i++) tk.add("c.com");
  int idx[3]; int k=tk.top(idx,3); CHECK(k==3); CHECK(strcmp(tk.it[idx[0]].d,"a.com")==0); CHECK(strcmp(tk.it[idx[1]].d,"b.com")==0);
  printf("top3: %s %u, %s %u, %s %u\n", tk.it[idx[0]].d, tk.score(idx[0]), tk.it[idx[1]].d, tk.score(idx[1]), tk.it[idx[2]].d, tk.score(idx[2]));
  st::QueryLog<3> lg; for(int i=0;i<5;i++){ char x[16]; snprintf(x,16,"q%d<b>.com",i); lg.add(i,0,1,0,x);} CHECK(lg.count()==3); CHECK(strcmp(lg.recent(0)->d,"q4?b?.com")==0); CHECK(strcmp(lg.recent(2)->d,"q2?b?.com")==0); CHECK(lg.recent(3)==nullptr);
  st::History h; h.add(1000000,false); h.add(1000001,true); h.add(1000000+600,true); uint32_t o,bb; h.get(1000600,0,o,bb); CHECK(o==0&&bb==1); h.get(1000600,1,o,bb); CHECK(o==1&&bb==1); h.get(1000600+600*144,0,o,bb); CHECK(o==0&&bb==0);
  st::Clients<2> cl; cl.get(1,10); cl.get(2,20); cl.get(1,30); cl.get(3,40); CHECK(cl.find(2)==nullptr && cl.find(1) && cl.find(3));
  CHECK(strcmp(st::typeName(28),"AAAA")==0 && strcmp(st::typeName(99),"T99")==0);
  printf(fails? "%d FAILURES\n" : "all dns/cache/stats checks passed\n", fails);
  return fails;
}
