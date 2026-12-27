#include "stubs.h"
#include "../AdBlock_C3/gravity.h"
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <set>
#include <random>
long norErr=0, eraseErr=0; static long ylds=0; static void y(){ylds++;}
static std::string slurp(const char*f){ std::ifstream i(f, std::ios::binary); std::stringstream s; s<<i.rdbuf(); return s.str(); }
int main(){
  std::vector<uint8_t> mem(0x130000, 0x5A); esp_partition_t P{(uint32_t)mem.size(), mem.data()};
  std::string oisd = slurp("oisd_big.txt");
  std::string hosts = "# StevenBlack-like\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0\n0.0.0.0 Tracker.Example.COM # comment\n::1 ip6-localhost\n0.0.0.0\tads.example.net\n";
  std::string plain = "# plain\nplain-one.example.org\n*.wild.example.org\n.dotted.example.org\nbad domain here\n@@||allowed.example^\n||opt.example^$third-party\nhttps://x.y/z\n";
  // reference set
  std::set<uint64_t> ref; size_t refO=0;
  { std::istringstream is(oisd); std::string l; while(std::getline(is,l)){ if(l.size()>3 && l[0]=='|'&&l[1]=='|'){ size_t e=l.find('^'); std::string d=l.substr(2,e-2); for(auto&c:d)c=tolower(c); ref.insert(dns::fnv40(d.c_str())); refO++; } } }
  for (const char* d : {"tracker.example.com","ads.example.net","plain-one.example.org","wild.example.org","dotted.example.org"}) ref.insert(dns::fnv40(d));
  auto b = std::make_unique<grav::Builder>(); b->yieldFn=y;
  if(!b->begin(&P)){puts(b->why);return 1;}
  printf("capacity %u regionCap %u\n", b->capacity(), b->regionCap);
  std::mt19937 r(7);
  for (auto* src : {&oisd, &hosts, &plain}) {
    b->startSource(); size_t pos=0;
    while(pos<src->size()){ size_t k=std::min<size_t>(1+r()%3000, src->size()-pos); b->feed((const uint8_t*)src->data()+pos,k); pos+=k; }
    b->endSource();
    printf("source: %u domains, %u skipped, header says %u\n", b->srcDomains, b->srcSkipped, b->srcHeader);
  }
  uint32_t n = b->finish();
  printf("ok=%d why='%s' unique=%u ref=%zu (oisd lines %zu)\n", b->ok, b->why, n, ref.size(), refO);
  bool eq = n==ref.size(); auto it=ref.begin(); for(uint32_t i=0;eq&&i<n;i++,++it) eq = dns::entryAt(mem.data(),i)==*it;
  printf("matches reference: %d sorted: %d NOR violations %ld erase errors %ld yields %ld\n", eq, dns::isSorted(mem.data(),n), norErr, eraseErr, ylds);
  // lookups through suffix walk
  auto blk=[&](const char*d){ return dns::anySuffix(d,[&](uint64_t h){return dns::listContains(mem.data(),n,h);}); };
  for (const char* d: {"ad-g.doubleclick.net","x.ad-g.doubleclick.net","4.afs.googleadservices.com","sub.wild.example.org","tracker.example.com"}) printf("  block %-28s %d\n", d, blk(d));
  for (const char* d: {"google.com","www.google.com","github.com","nos.nl","raw.githubusercontent.com","allowed.example","opt.example","whatsapp.net","localhost"}) printf("  allow %-28s %d\n", d, !blk(d));
  return !(eq && norErr==0 && eraseErr==0);
}
