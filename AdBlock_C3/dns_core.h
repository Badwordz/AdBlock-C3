// dns_core.h — hashing, blocklist lookup and DNS packet helpers.
// Pure C++ (no Arduino), unit-tested on a PC.
//
// Blocklist format (same as M-Abozaid's / Tr04blesome's .bin): a flat array of 5-byte
// little-endian entries, each the low 40 bits of the 64-bit FNV-1a hash of a lowercase
// domain, sorted strictly ascending. A listed domain also blocks its subdomains.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace dns {

static const uint32_t HASH_BYTES = 5;
static const uint64_t HASH_MASK  = (1ULL << (HASH_BYTES * 8)) - 1;

inline uint64_t fnv64(const char* s, size_t n, uint64_t h = 0xcbf29ce484222325ULL) {
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h;
}
inline uint64_t fnv40(const char* s, size_t n) { return fnv64(s, n) & HASH_MASK; }
inline uint64_t fnv40(const char* s) { return fnv40(s, strlen(s)); }

inline uint64_t entryAt(const uint8_t* base, uint32_t i) {
  const uint8_t* b = base + (size_t)i * HASH_BYTES;
  return (uint64_t)b[0] | ((uint64_t)b[1] << 8) | ((uint64_t)b[2] << 16) |
         ((uint64_t)b[3] << 24) | ((uint64_t)b[4] << 32);
}
inline void packEntry(uint8_t* b, uint64_t h) {
  for (uint32_t k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}

inline bool listContains(const uint8_t* base, uint32_t n, uint64_t h) {
  if (!base || !n) return false;
  uint32_t lo = 0, hi = n;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    uint64_t v = entryAt(base, mid);
    if (v == h) return true;
    if (v < h) lo = mid + 1; else hi = mid;
  }
  return false;
}

inline bool isSorted(const uint8_t* base, uint32_t n) {
  if (!base || !n) return false;
  uint64_t prev = entryAt(base, 0);
  for (uint32_t i = 1; i < n; i++) {
    uint64_t v = entryAt(base, i);
    if (v <= prev) return false;
    prev = v;
  }
  return true;
}

// pred(hash) for "a.b.example.com", "b.example.com", "example.com" (never the TLD).
template <typename F>
inline bool anySuffix(const char* d, F pred) {
  const char* p = d;
  while (p && *p) {
    if (pred(fnv40(p))) return true;
    const char* dot = strchr(p, '.');
    if (!dot) break;
    const char* next = dot + 1;
    if (!strchr(next, '.')) break;
    p = next;
  }
  return false;
}

// Trim, lowercase, strip "www." / trailing dot / scheme / path. False if not a domain.
inline bool normaliseDomain(char* d) {
  char* s = d;
  while (*s == ' ' || *s == '\t') s++;
  if (strncmp(s, "http://", 7) == 0) s += 7; else if (strncmp(s, "https://", 8) == 0) s += 8;
  if (s != d) memmove(d, s, strlen(s) + 1);
  char* cut = strpbrk(d, "/ \t\r\n"); if (cut) *cut = 0;
  size_t n = strlen(d);
  while (n && d[n - 1] == '.') d[--n] = 0;
  for (size_t i = 0; i < n; i++) {
    char c = d[i];
    if (c >= 'A' && c <= 'Z') d[i] = c + 32;
    else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')) return false;
  }
  if (n > 4 && strncmp(d, "www.", 4) == 0) { memmove(d, d + 4, n - 3); n -= 4; }
  return n >= 3 && n < 100 && strchr(d, '.') && d[0] != '.' && !strstr(d, "..");
}

// ---------------------------------------------------------------- packets
enum : uint16_t { T_A = 1, T_NS = 2, T_CNAME = 5, T_SOA = 6, T_PTR = 12, T_MX = 15, T_TXT = 16,
                  T_AAAA = 28, T_SRV = 33, T_OPT = 41, T_SVCB = 64, T_HTTPS = 65, T_ANY = 255 };

struct Query {
  char     name[254];   // lowercase, dotted, no trailing dot
  uint16_t qtype, qclass;
  int      qend;        // offset just past the question
  uint64_t key;         // cache / match key: name + type + class
};

inline uint64_t queryKey(const char* name, uint16_t qtype, uint16_t qclass) {
  uint64_t h = fnv64(name, strlen(name));
  uint8_t t[4] = { (uint8_t)(qtype >> 8), (uint8_t)qtype, (uint8_t)(qclass >> 8), (uint8_t)qclass };
  h = fnv64((const char*)t, 4, h);
  return h ? h : 1;
}

// Parses the single question of a query or response (QDCOUNT must be 1).
inline bool parseQuestion(const uint8_t* pkt, int len, Query& q) {
  if (len < 17) return false;
  if (((pkt[2] >> 3) & 0x0F) != 0) return false;            // opcode QUERY only
  if (pkt[4] != 0 || pkt[5] != 1) return false;
  int i = 12; size_t o = 0;
  for (;;) {
    if (i >= len) return false;
    uint8_t l = pkt[i++];
    if (l == 0) break;
    if (l & 0xC0) return false;
    if (i + l > len || o + l + 2 > sizeof(q.name)) return false;
    if (o) q.name[o++] = '.';
    for (uint8_t k = 0; k < l; k++) {
      char c = (char)pkt[i++];
      q.name[o++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
  }
  q.name[o] = 0;
  if (i + 4 > len) return false;
  q.qtype  = (uint16_t)((pkt[i] << 8) | pkt[i + 1]);
  q.qclass = (uint16_t)((pkt[i + 2] << 8) | pkt[i + 3]);
  q.qend   = i + 4;
  q.key    = queryKey(q.name, q.qtype, q.qclass);
  return true;
}
inline bool parseQuery(const uint8_t* pkt, int len, Query& q) {
  return len >= 12 && !(pkt[2] & 0x80) && parseQuestion(pkt, len, q);
}

// Header for an answer we generate ourselves; drops everything after the question.
inline void answerHeader(uint8_t* pkt, uint8_t rcode, uint8_t ancount) {
  pkt[2] = (uint8_t)(0x80 | (pkt[2] & 0x01));                // QR, keep RD
  pkt[3] = (uint8_t)(0x80 | (rcode & 0x0F));                 // RA
  pkt[6] = 0; pkt[7] = ancount;
  pkt[8] = pkt[9] = pkt[10] = pkt[11] = 0;
}

// Answer A/AAAA with the given address (all zero = sinkhole), other types NODATA.
inline int buildAddress(uint8_t* pkt, int cap, const Query& q, const uint8_t* v4, uint32_t ttl) {
  const bool a = q.qclass == 1 && q.qtype == T_A, aaaa = q.qclass == 1 && q.qtype == T_AAAA;
  const int rdl = a ? 4 : (aaaa ? 16 : 0);
  if (q.qend + (rdl ? 12 + rdl : 0) > cap) return 0;
  answerHeader(pkt, 0, rdl ? 1 : 0);
  int p = q.qend;
  if (rdl) {
    pkt[p++] = 0xC0; pkt[p++] = 0x0C;
    pkt[p++] = (uint8_t)(q.qtype >> 8); pkt[p++] = (uint8_t)q.qtype;
    pkt[p++] = 0; pkt[p++] = 1;
    pkt[p++] = (uint8_t)(ttl >> 24); pkt[p++] = (uint8_t)(ttl >> 16); pkt[p++] = (uint8_t)(ttl >> 8); pkt[p++] = (uint8_t)ttl;
    pkt[p++] = 0; pkt[p++] = (uint8_t)rdl;
    memset(pkt + p, 0, rdl);
    if (a && v4) memcpy(pkt + p, v4, 4);
    p += rdl;
  }
  return p;
}
inline int buildBlocked(uint8_t* pkt, int cap, const Query& q, uint32_t ttl = 10) { return buildAddress(pkt, cap, q, nullptr, ttl); }
inline int buildRcode(uint8_t* pkt, int len, int qend, uint8_t rcode) {   // NXDOMAIN=3, SERVFAIL=2, REFUSED=5
  if (len < 12) return 0;
  const int end = (qend >= 12 && qend <= len) ? qend : 12;
  answerHeader(pkt, rcode, 0);
  if (end == 12) pkt[4] = pkt[5] = 0;
  return end;
}

// ---------------------------------------------------------------- RR walking
// Skips a (possibly compressed) name. Returns the offset after it, or -1.
inline int skipName(const uint8_t* p, int len, int i) {
  for (int guard = 0; guard < 128; guard++) {
    if (i >= len) return -1;
    uint8_t l = p[i];
    if (l == 0) return i + 1;
    if ((l & 0xC0) == 0xC0) return (i + 2 <= len) ? i + 2 : -1;
    if (l & 0xC0) return -1;
    i += 1 + l;
  }
  return -1;
}
// Reads a name with decompression into out (dotted). Returns false on malformed input.
inline bool readName(const uint8_t* p, int len, int i, char* out, size_t cap) {
  size_t o = 0;
  for (int guard = 0; guard < 64; guard++) {
    if (i >= len) return false;
    uint8_t l = p[i];
    if (l == 0) { if (cap) out[o < cap ? o : cap - 1] = 0; return o > 0; }
    if ((l & 0xC0) == 0xC0) { if (i + 1 >= len) return false; i = ((l & 0x3F) << 8) | p[i + 1]; continue; }
    if (l & 0xC0) return false;
    if (i + 1 + l > len) return false;
    if (o && o + 1 < cap) out[o++] = '.';
    for (int k = 0; k < l && o + 1 < cap; k++) {
      char c = (char)p[i + 1 + k];
      out[o++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    i += 1 + l;
  }
  return false;
}

// Calls f(offsetOfTtlField, type, rdataOffset, rdlen) for every RR after the
// question. Returns false if the packet is malformed.
template <typename F>
inline bool forEachRR(const uint8_t* p, int len, F f) {
  if (len < 12) return false;
  const int qd = (p[4] << 8) | p[5];
  const int rr = ((p[6] << 8) | p[7]) + ((p[8] << 8) | p[9]) + ((p[10] << 8) | p[11]);
  int i = 12;
  for (int k = 0; k < qd; k++) { i = skipName(p, len, i); if (i < 0 || i + 4 > len) return false; i += 4; }
  for (int k = 0; k < rr; k++) {
    i = skipName(p, len, i); if (i < 0 || i + 10 > len) return false;
    const uint16_t type = (uint16_t)((p[i] << 8) | p[i + 1]);
    const int ttlOff = i + 4;
    const int rdl = (p[i + 8] << 8) | p[i + 9];
    if (i + 10 + rdl > len) return false;
    f(ttlOff, type, i + 10, rdl);
    i += 10 + rdl;
  }
  return true;
}

// Smallest TTL of all records except OPT; for an answer with no records, -1.
inline int64_t minTtl(const uint8_t* p, int len) {
  int64_t m = -1;
  bool ok = forEachRR(p, len, [&](int t, uint16_t type, int, int) {
    if (type == T_OPT) return;
    uint32_t v = ((uint32_t)p[t] << 24) | ((uint32_t)p[t + 1] << 16) | ((uint32_t)p[t + 2] << 8) | p[t + 3];
    if (m < 0 || v < m) m = v;
  });
  return ok ? m : -2;
}
// Lowers every TTL (except OPT) by `elapsed` seconds, clamping at 0.
inline void ageTtls(uint8_t* p, int len, uint32_t elapsed) {
  forEachRR(p, len, [&](int t, uint16_t type, int, int) {
    if (type == T_OPT) return;
    uint32_t v = ((uint32_t)p[t] << 24) | ((uint32_t)p[t + 1] << 16) | ((uint32_t)p[t + 2] << 8) | p[t + 3];
    v = v > elapsed ? v - elapsed : 0;
    p[t] = v >> 24; p[t + 1] = v >> 16; p[t + 2] = v >> 8; p[t + 3] = v;
  });
}
// First PTR record's target name.
inline bool firstPtr(const uint8_t* p, int len, char* out, size_t cap) {
  bool got = false;
  forEachRR(p, len, [&](int, uint16_t type, int rd, int) {
    if (!got && type == T_PTR) got = readName(p, len, rd, out, cap);
  });
  return got;
}

// "d.c.b.a.in-addr.arpa" PTR query for a.b.c.d (ip in network byte order).
inline int buildPtrQuery(uint8_t* pkt, uint16_t id, const uint8_t ip[4]) {
  memset(pkt, 0, 12);
  pkt[0] = id >> 8; pkt[1] = id; pkt[2] = 0x01; pkt[5] = 1;
  int p = 12;
  for (int k = 3; k >= 0; k--) {
    char num[4]; int n = 0; uint8_t v = ip[k];
    if (v >= 100) num[n++] = '0' + v / 100;
    if (v >= 10) num[n++] = '0' + (v / 10) % 10;
    num[n++] = '0' + v % 10;
    pkt[p++] = n; memcpy(pkt + p, num, n); p += n;
  }
  const char* tail[] = { "in-addr", "arpa" };
  for (const char* t : tail) { int n = strlen(t); pkt[p++] = n; memcpy(pkt + p, t, n); p += n; }
  pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = T_PTR; pkt[p++] = 0; pkt[p++] = 1;
  return p;
}

}  // namespace dns
