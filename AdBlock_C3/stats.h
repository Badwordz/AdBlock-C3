// stats.h — Pi-hole style statistics in fixed RAM (pure C++, unit-tested on a PC).
#pragma once
#include <stdint.h>
#include <string.h>
#include "dns_core.h"

namespace st {

enum Status : uint8_t {
  S_FORWARDED = 0,   // OK, answered by an upstream
  S_CACHED,          // OK, answered from cache
  S_ALLOWED,         // OK, on the allowlist (forwarded)
  S_LOCAL,           // OK, answered locally (this device's own name)
  S_GRAVITY,         // blocked by the downloaded lists
  S_DENY,            // blocked by your own deny list
  S_SPECIAL,         // blocked: browser DoH canary / iCloud Private Relay
  S_SERVFAIL,        // no upstream answered
  S_PENDING,         // waiting for upstream
  S_COUNT
};
inline bool isBlocked(uint8_t s) { return s == S_GRAVITY || s == S_DENY || s == S_SPECIAL; }

// Copies a domain into a fixed buffer, replacing anything unusual (DNS names can carry
// arbitrary bytes) so the dashboard never has to escape them.
inline void safeCopy(char* dst, size_t cap, const char* src) {
  size_t i = 0;
  for (; src[i] && i + 1 < cap; i++) {
    char c = src[i];
    dst[i] = ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') ? c : '?';
  }
  dst[i] = 0;
}

// ---------------------------------------------------------------- query log
struct LogEntry { uint32_t t; uint32_t ip; uint16_t type; uint8_t status; uint8_t upstream; uint16_t ms; char d[54]; };

template <int N>
struct QueryLog {
  LogEntry e[N];
  uint32_t seq = 0;                 // total ever written; slot = seq % N
  int add(uint32_t t, uint32_t ip, uint16_t type, uint8_t status, const char* name) {
    const int slot = (int)(seq % N);
    LogEntry& x = e[slot];
    x.t = t; x.ip = ip; x.type = type; x.status = status; x.upstream = 0; x.ms = 0;
    safeCopy(x.d, sizeof(x.d), name);
    seq++;
    return slot;
  }
  // i = 0 is the newest entry
  const LogEntry* recent(int i) const {
    if (i < 0 || (uint32_t)i >= seq || i >= N) return nullptr;
    return &e[(int)((seq - 1 - i) % N)];
  }
  int count() const { return seq < (uint32_t)N ? (int)seq : N; }
};

// ---------------------------------------------------------------- top-N (Space-Saving)
// Keeps the K most frequent names with bounded error: once full, a new name replaces
// the smallest counter and inherits its count (Metwally et al., "Space-Saving"). The
// inherited part is kept in `err`, so n - err is a guaranteed lower bound; ranking and
// display use that, which keeps one-off names that arrive late from looking popular.
template <int K>
struct TopK {
  struct Item { uint64_t h; uint32_t n, err; char d[46]; };
  Item it[K]; int used = 0;
  uint32_t score(int i) const { return it[i].n - it[i].err; }
  void add(const char* name) {
    const uint64_t h = dns::fnv64(name, strlen(name));
    for (int i = 0; i < used; i++) if (it[i].h == h) { it[i].n++; return; }
    int slot;
    if (used < K) { slot = used++; it[slot].n = 1; it[slot].err = 0; }
    else {
      slot = 0; for (int i = 1; i < K; i++) if (it[i].n < it[slot].n) slot = i;
      it[slot].err = it[slot].n; it[slot].n++;
    }
    it[slot].h = h; safeCopy(it[slot].d, sizeof(it[slot].d), name);
  }
  // Indices of the top `want` items, highest first. Returns how many were written.
  int top(int* idx, int want) const {
    int k = 0;
    for (int i = 0; i < used; i++) {
      int j = k < want ? k++ : want;                  // insertion into a small sorted array
      if (j == want) { if (score(i) <= score(idx[want - 1])) continue; j = want - 1; }
      while (j > 0 && score(idx[j - 1]) < score(i)) { idx[j] = idx[j - 1]; j--; }
      idx[j] = i;
    }
    return k;
  }
  void clear() { used = 0; }
};

// ---------------------------------------------------------------- clients
struct ClientInfo { uint32_t ip; uint32_t total, blocked, lastSeen; uint8_t nameState; char name[33]; };
enum : uint8_t { NAME_UNKNOWN = 0, NAME_PENDING = 1, NAME_DONE = 2 };

template <int N>
struct Clients {
  ClientInfo c[N]; int used = 0;
  ClientInfo* get(uint32_t ip, uint32_t now) {
    for (int i = 0; i < used; i++) if (c[i].ip == ip) { c[i].lastSeen = now; return &c[i]; }
    int slot;
    if (used < N) slot = used++;
    else { slot = 0; for (int i = 1; i < N; i++) if ((int32_t)(c[i].lastSeen - c[slot].lastSeen) < 0) slot = i; }
    ClientInfo& x = c[slot];
    x.ip = ip; x.total = x.blocked = 0; x.lastSeen = now; x.nameState = NAME_UNKNOWN; x.name[0] = 0;
    return &x;
  }
  ClientInfo* find(uint32_t ip) { for (int i = 0; i < used; i++) if (c[i].ip == ip) return &c[i]; return nullptr; }
};

// ---------------------------------------------------------------- 24 h history
// 144 slots of 10 minutes, keyed by absolute slot number so stale slots reset themselves.
struct History {
  static const int SLOTS = 144;
  static const uint32_t SLOT_S = 600;
  uint32_t slotNo[SLOTS]; uint32_t ok[SLOTS], blocked[SLOTS];
  History() { clear(); }
  void clear() { for (int i = 0; i < SLOTS; i++) { slotNo[i] = 0xFFFFFFFF; ok[i] = blocked[i] = 0; } }
  void add(uint32_t t, bool isBlocked) {
    const uint32_t s = t / SLOT_S; const int i = (int)(s % SLOTS);
    if (slotNo[i] != s) { slotNo[i] = s; ok[i] = blocked[i] = 0; }
    if (isBlocked) blocked[i]++; else ok[i]++;
  }
  // Value for the slot `back` steps before the current one (0 = current).
  void get(uint32_t now, int back, uint32_t& o, uint32_t& b) const {
    const uint32_t s = now / SLOT_S - (uint32_t)back; const int i = (int)(s % SLOTS);
    if (slotNo[i] == s) { o = ok[i]; b = blocked[i]; } else { o = b = 0; }
  }
};

// Query-type buckets for the doughnut chart.
inline int typeBucket(uint16_t t) {
  switch (t) {
    case dns::T_A: return 0; case dns::T_AAAA: return 1; case dns::T_HTTPS: return 2; case dns::T_SVCB: return 3;
    case dns::T_PTR: return 4; case dns::T_TXT: return 5; case dns::T_SRV: return 6; case dns::T_MX: return 7;
    case dns::T_CNAME: return 8; case dns::T_NS: return 9; case dns::T_SOA: return 10; default: return 11;
  }
}
static const char* const TYPE_NAMES[12] = { "A", "AAAA", "HTTPS", "SVCB", "PTR", "TXT", "SRV", "MX", "CNAME", "NS", "SOA", "OTHER" };
inline const char* typeName(uint16_t t) {
  static char buf[8];
  int b = typeBucket(t);
  if (b < 11) return TYPE_NAMES[b];
  int n = 0; buf[n++] = 'T'; uint16_t v = t; char tmp[6]; int k = 0;
  do { tmp[k++] = '0' + v % 10; v /= 10; } while (v);
  while (k) buf[n++] = tmp[--k];
  buf[n] = 0; return buf;
}

}  // namespace st
