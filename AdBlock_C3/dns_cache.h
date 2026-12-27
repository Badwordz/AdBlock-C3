// dns_cache.h — small answer cache (pure C++, unit-tested on a PC).
// Stores whole upstream responses keyed by (name, type, class). A hit is served with
// TTLs lowered by the time it spent in the cache, the asking client's own question
// bytes (so 0x20 case randomisation still matches) and its transaction id.
#pragma once
#include "dns_core.h"

namespace dns {

template <int N, int MAXLEN>
struct Cache {
  struct Entry { uint64_t key; uint32_t stored, expires; uint16_t len; uint8_t data[MAXLEN]; };
  Entry    e[N];
  uint32_t hits = 0, misses = 0, inserts = 0;

  Cache() { clear(); }
  void clear() { for (int i = 0; i < N; i++) { e[i].key = 0; e[i].len = 0; } }
  int  used(uint32_t now) const {
    int c = 0; for (int i = 0; i < N; i++) if (e[i].key && (int32_t)(e[i].expires - now) > 0) c++;
    return c;
  }

  void put(uint64_t key, const uint8_t* r, int len, uint32_t now) {
    if (!key || len < 12 || len > MAXLEN) return;
    const uint8_t rcode = r[3] & 0x0F;
    if ((rcode != 0 && rcode != 3) || (r[2] & 0x02)) return;   // only NOERROR/NXDOMAIN, not truncated
    int64_t ttl = minTtl(r, len);
    if (ttl == -2) return;                                     // malformed
    if (ttl < 0) ttl = rcode == 3 ? 60 : 30;                   // no records: short negative cache
    if (ttl > 3600) ttl = 3600;
    if (ttl == 0) return;
    int slot = -1, oldest = 0;
    for (int i = 0; i < N; i++) {
      if (e[i].key == key) { slot = i; break; }
      if (slot < 0 && (!e[i].key || (int32_t)(e[i].expires - now) <= 0)) slot = i;
      if ((int32_t)(e[i].stored - e[oldest].stored) < 0) oldest = i;
    }
    if (slot < 0) slot = oldest;
    Entry& x = e[slot];
    x.key = key; x.stored = now; x.expires = now + (uint32_t)ttl * 1000UL; x.len = (uint16_t)len;
    memcpy(x.data, r, len);
    inserts++;
  }

  // On a hit, writes the answer for `query` (its question ends at qend) into out.
  int get(uint64_t key, uint32_t now, const uint8_t* query, int qend, uint8_t* out, int cap) {
    for (int i = 0; i < N; i++) {
      Entry& x = e[i];
      if (x.key != key) continue;
      if ((int32_t)(x.expires - now) <= 0) { x.key = 0; break; }
      if (x.len > cap) break;
      const int rq = skipName(x.data, x.len, 12);
      if (rq < 0 || rq + 4 != qend) break;                     // question layout must match
      memcpy(out, x.data, x.len);
      memcpy(out + 12, query + 12, qend - 12);                 // client's exact question bytes
      out[0] = query[0]; out[1] = query[1];
      ageTtls(out, x.len, (now - x.stored) / 1000);
      hits++;
      return x.len;
    }
    misses++;
    return 0;
  }
};

}  // namespace dns
