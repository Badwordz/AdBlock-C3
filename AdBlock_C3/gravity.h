// gravity.h — builds the sorted 40-bit hash table from text blocklists, on the device.
//
// There is no PSRAM to sort ~220k hashes in, so:
//   1. while downloading, each domain's hash goes into one of 32 buckets by its top
//      5 bits; every bucket is a fixed region of the (pre-erased) target partition;
//   2. afterwards each bucket (~7k hashes, ~39 KB RAM) is loaded, sorted, de-duplicated
//      and written back from the start of the partition. Output never overtakes unread
//      input, so this works in place;
//   3. the result is the same sorted 5-byte table that the DNS path binary-searches.
// Accepts Adblock Plus (||domain^), hosts files (0.0.0.0 domain) and plain domain
// lists, as published by OISD, Hagezi, StevenBlack, 1Hosts and others.
//
// Uses only esp_partition_* (stubbed on a PC for the unit test).
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include "dns_core.h"

namespace grav {

// 5-byte entry that sorts by its little-endian value; sorting these in place needs
// 39 KB per bucket instead of 62 KB for uint64_t.
struct H5 { uint8_t b[dns::HASH_BYTES]; };
inline bool operator<(const H5& x, const H5& y) {
  for (int k = (int)dns::HASH_BYTES - 1; k >= 0; k--) if (x.b[k] != y.b[k]) return x.b[k] < y.b[k];
  return false;
}
inline bool operator==(const H5& x, const H5& y) { return memcmp(x.b, y.b, dns::HASH_BYTES) == 0; }

static const int      GROUPS      = 32;
static const uint32_t GROUP_SHIFT = 40 - 5;
static const int      GBUF_N      = 51;          // entries buffered per bucket before a flash write
static const uint32_t SECTOR      = 4096;

struct Builder {
  const esp_partition_t* p = nullptr;
  void     (*yieldFn)() = nullptr;               // called regularly so other tasks can run
  uint32_t regionBytes = 0, regionCap = 0;
  uint32_t count[GROUPS]; uint8_t fill[GROUPS];
  uint8_t  gbuf[GROUPS][GBUF_N * dns::HASH_BYTES];
  uint8_t  sec[SECTOR];                          // sector buffer for the in-place rewrite
  char     line[256]; uint16_t len = 0; bool longLine = false;
  uint32_t added = 0, srcDomains = 0, srcSkipped = 0, srcHeader = 0;
  bool     ok = true; char why[96] = "";

  uint32_t capacity() const { return regionCap * GROUPS; }

  bool begin(const esp_partition_t* part) {
    p = part; ok = true; why[0] = 0; added = 0;
    regionBytes = (uint32_t)(p->size / GROUPS);
    regionCap   = regionBytes / dns::HASH_BYTES;
    memset(count, 0, sizeof(count)); memset(fill, 0, sizeof(fill));
    for (uint32_t off = 0; off + SECTOR <= p->size; off += SECTOR) {
      if (esp_partition_erase_range(p, off, SECTOR) != 0) { fail("flash erase failed"); return false; }
      if (yieldFn && (off & 0x7FFF) == 0) yieldFn();
    }
    return true;
  }
  void fail(const char* m) { if (ok) { ok = false; strncpy(why, m, sizeof(why) - 1); why[sizeof(why) - 1] = 0; } }

  void startSource() { len = 0; longLine = false; srcDomains = srcSkipped = srcHeader = 0; }
  void endSource()   { if (ok && len && !longLine) processLine(); len = 0; longLine = false; }

  void feed(const uint8_t* d, size_t n) {
    for (size_t i = 0; i < n && ok; i++) {
      const char c = (char)d[i];
      if (c == '\n') { if (!longLine) processLine(); len = 0; longLine = false; }
      else if (c == '\r') {}
      else if (len < sizeof(line) - 1) line[len++] = c;
      else longLine = true;
    }
  }

  bool flushGroup(int g) {
    if (!fill[g]) return true;
    const uint32_t off = (uint32_t)g * regionBytes + count[g] * dns::HASH_BYTES;
    if (esp_partition_write(p, off, gbuf[g], fill[g] * dns::HASH_BYTES) != 0) return false;
    count[g] += fill[g]; fill[g] = 0;
    return true;
  }
  void addHash(uint64_t h) {
    const int g = (int)(h >> GROUP_SHIFT);
    if (count[g] + fill[g] >= regionCap) {
      char m[96]; snprintf(m, sizeof(m), "too many domains for this board (max ~%u)", (unsigned)(capacity() * 9 / 10));
      fail(m); return;
    }
    dns::packEntry(gbuf[g] + fill[g] * dns::HASH_BYTES, h);
    if (++fill[g] == GBUF_N && !flushGroup(g)) fail("flash write failed");
    added++;
  }

  static bool isIpToken(const char* s, const char* e) {
    if (s == e) return false;
    for (const char* c = s; c < e; c++) if (!((*c >= '0' && *c <= '9') || *c == '.' || *c == ':')) return false;
    return true;
  }
  void processLine() {
    line[len] = 0;
    char* s = line;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) return;
    if (*s == '#' || *s == '!' || *s == '[') {                 // comment / header
      const char* k = strstr(s, "Entries:");
      if (!k) k = strstr(s, "entries:");
      if (k && !srcHeader) srcHeader = (uint32_t)strtoul(k + 8, nullptr, 10);
      return;
    }
    if (s[0] == '@' && s[1] == '@') { srcSkipped++; return; }  // ABP exception rule
    char* e = s; while (*e && *e != ' ' && *e != '\t') e++;
    if (isIpToken(s, e)) {                                     // hosts file: "0.0.0.0 domain"
      s = e; while (*s == ' ' || *s == '\t') s++;
      if (!*s) { srcSkipped++; return; }
    }
    if (s[0] == '|' && s[1] == '|') s += 2;
    e = s;
    while (*e && *e != ' ' && *e != '\t' && *e != '#' && *e != '^' && *e != '$') e++;
    if (*e == '^' && e[1] && e[1] != ' ' && e[1] != '\t' && e[1] != '#') { srcSkipped++; return; }   // ||x^$opts
    if (*e == '$') { srcSkipped++; return; }
    *e = 0;
    if (s[0] == '*' && s[1] == '.') s += 2;
    while (*s == '.') s++;
    size_t n = 0;
    for (char* c = s; *c; c++, n++) {
      if (*c >= 'A' && *c <= 'Z') *c += 32;
      else if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-' || *c == '.' || *c == '_')) { srcSkipped++; return; }
    }
    while (n && s[n - 1] == '.') s[--n] = 0;
    if (n < 3 || n > 253 || !strchr(s, '.') || isIpToken(s, s + n) || strcmp(s, "localhost.localdomain") == 0) { srcSkipped++; return; }
    addHash(dns::fnv40(s, n));
    srcDomains++;
  }

  // Sorts every bucket into place. Returns the number of unique hashes (0 on failure).
  uint32_t finish() {
    for (int g = 0; g < GROUPS && ok; g++) if (!flushGroup(g)) fail("flash write failed");
    if (!ok) return 0;
    H5* arr = (H5*)malloc((size_t)regionCap * sizeof(H5));
    if (!arr) { fail("out of memory while sorting"); return 0; }
    const void* mp = nullptr; esp_partition_mmap_handle_t mh;
    if (esp_partition_mmap(p, 0, p->size, ESP_PARTITION_MMAP_DATA, &mp, &mh) != 0) { free(arr); fail("mmap failed"); return 0; }
    const uint8_t* m = (const uint8_t*)mp;
    uint32_t out = 0, secFill = 0, secOff = 0, total = 0;
    auto flushSec = [&](bool last) -> bool {
      if (!secFill) return true;
      if (esp_partition_erase_range(p, secOff, SECTOR) != 0) return false;
      if (esp_partition_write(p, secOff, sec, secFill) != 0) return false;
      if (!last) { secOff += SECTOR; secFill = 0; }
      return true;
    };
    for (int g = 0; g < GROUPS && ok; g++) {
      const uint8_t* src = m + (size_t)g * regionBytes;
      memcpy(arr, src, (size_t)count[g] * dns::HASH_BYTES);
      std::sort(arr, arr + count[g]);
      for (uint32_t i = 0; i < count[g] && ok; i++) {
        if (i && arr[i] == arr[i - 1]) continue;
        for (uint32_t k = 0; k < dns::HASH_BYTES; k++) {
          sec[secFill++] = arr[i].b[k];
          if (secFill == SECTOR && !flushSec(false)) fail("flash write failed");
        }
        total++;
      }
      out = total;
      if (yieldFn) yieldFn();
    }
    if (ok && !flushSec(true)) fail("flash write failed");
    esp_partition_munmap(mh);
    free(arr);
    return ok ? out : 0;
  }
};

}  // namespace grav
