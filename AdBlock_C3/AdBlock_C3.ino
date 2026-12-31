// C3AdBlock v3 — Pi-hole style network ad blocker for the ESP32-C3 SuperMini (4 MB, no PSRAM).
// Arduino IDE sketch. Ideas from Tr04blesome/ESP32-C3-SUPERMINI-AdBlocker and
// M-Abozaid/esp32-c3-adblock (hash-in-flash blocklist); this is an independent implementation.
//
//   * DNS on UDP 53. Blocked names get 0.0.0.0 / ::, the rest goes to Quad9/Cloudflare
//     without blocking the loop (up to 16 queries in flight) and through a small cache.
//   * Blocklist = sorted 40-bit FNV-1a hashes in a raw flash partition, memory-mapped and
//     binary-searched (~18 probes). Two partitions: the live one, and one to build into.
//   * "Gravity" (list update) runs in its own FreeRTOS task: downloads the text lists
//     (OISD Big by default), hashes + sorts them on the board, then swaps atomically.
//     DNS and the dashboard keep running the whole time.
//   * Dashboard at http://adblock.local, laid out like the Pi-hole admin page.
//
// Board settings (Tools menu): "ESP32C3 Dev Module", USB CDC On Boot: Enabled,
// Flash Size: 4MB. partitions.csv in this folder is used automatically.

#include <WiFi.h>
#include <WiFiUdp.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <HTTPClient.h>
#include <NetworkClientSecure.h>
#include <ESPmDNS.h>
#include <Preferences.h>
#include <esp_partition.h>
#include <esp_netif.h>
#include <esp_timer.h>
#include <esp_random.h>
#include <esp_system.h>
#include <esp_core_dump.h>
#include <nvs_flash.h>
#include <mbedtls/sha256.h>
#include <time.h>
#include <stdarg.h>
#include <memory>
#include <new>

#include "config.h"
#include "dns_core.h"
#include "dns_cache.h"
#include "stats.h"
#include "gravity.h"
#include "web_page.h"

static const char* FW_VERSION = "3.1";

// ------------------------------------------------------------------ sizes
static const int MAX_ADLISTS = 8;
// RAM budget: the list update needs ~45 KB for TLS plus ~30 KB for the builder while
// WiFi keeps its own buffers, so everything here is sized to leave >= 60 KB free.
static const int MAX_DOMS    = 100;     // per allow / deny list
static const int PEND_N      = 10;      // upstream queries in flight
static const int LOG_N       = 150;     // query log entries kept
static const int TOP_K       = 40;
static const int CLIENTS_N   = 32;
static const int CACHE_N     = 24;
static const uint32_t UP_TIMEOUT_MS = 1200;

// ------------------------------------------------------------------ settings
Preferences store;                      // NVS namespace "c3" on the "cfg" partition
struct Settings {
  String ssid, pass, host = HOSTNAME;
  bool   staticIp = false;
  IPAddress ip, gw, mask;
  IPAddress up1, up2;
  uint16_t ivh = DEFAULT_UPDATE_H;
  bool   doh = true;                    // answer the DoH/Private Relay canaries
  bool   ledBlink = true;
  String pwh, salt;                     // dashboard password: sha256(salt + pw), hex
} cfg;

struct DomList {
  String d[MAX_DOMS]; uint64_t h[MAX_DOMS]; int n = 0; const char* key;
  bool has(uint64_t x) const { for (int i = 0; i < n; i++) if (h[i] == x) return true; return false; }
};
DomList allowL, denyL;

struct Adlist { String url, etag, st; bool on = true; uint32_t dom = 0, hdr = 0, upd = 0; };
Adlist adl[MAX_ADLISTS]; int nAdl = 0;

// ------------------------------------------------------------------ live blocklist
struct LiveList { const uint8_t* data = nullptr; uint32_t n = 0; esp_partition_mmap_handle_t h = 0; int slot = -1; };
static const esp_partition_t* slotPart[2] = { nullptr, nullptr };
static LiveList live;
static SemaphoreHandle_t listMux;
static uint32_t gravTime = 0;           // epoch of the last successful build

// ------------------------------------------------------------------ DNS state
WiFiUDP dnsUdp, upUdp;
static uint8_t rx[1536], tx[1536];
static dns::Cache<CACHE_N, 400> cache;
struct Pending {
  bool used; bool internal; uint8_t attempt; uint16_t upId, cid, cport, qlen;
  uint32_t cip, upIp, sentMs, startMs, logSeq; uint64_t key; uint8_t status; uint8_t q[320];
};
static Pending pend[PEND_N];
static volatile bool cacheClearReq = false;

// ------------------------------------------------------------------ statistics
static st::QueryLog<LOG_N> qlog;
static st::TopK<TOP_K> topOk, topBlk;
static st::Clients<CLIENTS_N> clients;
static st::History hist;
static uint32_t nQueries = 0, nBlocked = 0, nCached = 0, nForwarded = 0, nFailed = 0, nLocal = 0;
static uint32_t typeCnt[12], upCnt[2];
static bool clockWasValid = false;

// ------------------------------------------------------------------ blocking state
static bool blockingOn = true;
static uint32_t resumeAt = 0;           // millis(); 0 = disabled until re-enabled

// ------------------------------------------------------------------ gravity task state
static volatile bool gravRunning = false;
static volatile int  gravResult = 0;    // 1 ok, 2 unchanged, -1 failed
static bool gravRequested = false, gravForce = false;
static uint32_t nextGravMs = 0;
static SemaphoreHandle_t logMux, adlMux;   // adlMux: adl[] Strings shared with the gravity task
static const int GLOG_N = 16;
static char gLog[GLOG_N][110]; static int gLogN = 0;
static volatile uint32_t gBytes = 0;

// ------------------------------------------------------------------ misc
WebServer web(80);
DNSServer portalDns;
static String bootInfo;
static uint32_t ledOffAt = 0; static bool ledOn = false;
struct Sess { char tok[33]; uint32_t exp; };
static Sess sess[4];
static uint8_t loginFails = 0; static uint32_t loginLockUntil = 0;

// ================================================================== helpers
static inline bool due(uint32_t at) { return (int32_t)(millis() - at) >= 0; }
static uint32_t uptimeS() { return (uint32_t)(esp_timer_get_time() / 1000000ULL); }
static uint32_t epochNow() { time_t t = time(nullptr); return t > 1700000000 ? (uint32_t)t : 0; }
static uint32_t statTime() { uint32_t e = epochNow(); return e ? e : uptimeS(); }

static void ledSet(bool on) { ledOn = on; digitalWrite(LED_PIN, (on ^ (bool)LED_ACTIVE_LOW) ? HIGH : LOW); }
static void ledFlash() { if (cfg.ledBlink) { ledSet(true); ledOffAt = millis() + 20; } }

static String jsonEsc(const String& s) {
  String o; o.reserve(s.length() + 8);
  for (char c : s) {
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if ((uint8_t)c < 0x20) o += ' ';
    else if (c == '<') o += "\\u003c";
    else o += c;
  }
  return o;
}
static String htmlEsc(const String& s) {
  String o; o.reserve(s.length() + 8);
  for (char c : s) {
    if (c == '<') o += "&lt;"; else if (c == '>') o += "&gt;"; else if (c == '&') o += "&amp;";
    else if (c == '"') o += "&quot;"; else if (c == '\'') o += "&#39;"; else o += c;
  }
  return o;
}
static String ipStr(uint32_t ip) { return IPAddress(ip).toString(); }

static String sha256hex(const String& s) {
  uint8_t out[32];
  mbedtls_sha256((const unsigned char*)s.c_str(), s.length(), out, 0);
  char hex[65]; for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", out[i]);
  return String(hex);
}
static String randomHex(int bytes) {
  String s; char b[3];
  for (int i = 0; i < bytes; i++) { snprintf(b, sizeof(b), "%02x", (unsigned)(esp_random() & 0xFF)); s += b; }
  return s;
}

static bool blockingActive() {
  if (!blockingOn && resumeAt && due(resumeAt)) { blockingOn = true; resumeAt = 0; Serial.println("[block] re-enabled"); }
  return blockingOn;
}
static void setBlocking(long seconds) {     // 0 = enable, <0 = disable until enabled, >0 = disable for N s
  if (seconds == 0) { blockingOn = true; resumeAt = 0; }
  else { blockingOn = false; resumeAt = seconds > 0 ? (millis() + (uint32_t)seconds * 1000UL) | 1 : 0; }
  Serial.printf("[block] %s\n", blockingOn ? "enabled" : "disabled");
}

// ================================================================== settings storage
static String loadBlob(const char* key) {
  size_t n = store.getBytesLength(key);
  if (!n) return "";
  std::unique_ptr<char[]> b(new (std::nothrow) char[n + 1]);
  if (!b) return "";
  store.getBytes(key, b.get(), n); b[n] = 0;
  return String(b.get());
}
static void saveBlob(const char* key, const String& v) {
  if (v.length()) store.putBytes(key, v.c_str(), v.length()); else store.remove(key);
}
static bool parseIp(const String& s, IPAddress& out) { IPAddress t; if (!t.fromString(s)) return false; out = t; return true; }

static void loadSettings() {
  cfg.ssid = store.getString("ssid", WIFI_SSID);
  cfg.pass = store.getString("pass", WIFI_PASS);
  cfg.host = store.getString("host", HOSTNAME);
  cfg.staticIp = store.getBool("static", false);
  parseIp(store.getString("ip", ""), cfg.ip);
  parseIp(store.getString("gw", ""), cfg.gw);
  if (!parseIp(store.getString("mask", ""), cfg.mask)) cfg.mask = IPAddress(255, 255, 255, 0);
  if (!parseIp(store.getString("up1", DEFAULT_UPSTREAM_1), cfg.up1)) parseIp(DEFAULT_UPSTREAM_1, cfg.up1);
  if (!parseIp(store.getString("up2", DEFAULT_UPSTREAM_2), cfg.up2)) cfg.up2 = IPAddress((uint32_t)0);
  cfg.ivh = store.getUShort("ivh", DEFAULT_UPDATE_H); if (cfg.ivh < 1) cfg.ivh = 1;
  cfg.doh = store.getBool("doh", true);
  cfg.ledBlink = store.getBool("led", true);
  cfg.pwh = store.getString("pwh", ""); cfg.salt = store.getString("salt", "");
  gravTime = store.getUInt("gtime", 0);
}

static void domLoad(DomList& L) {
  L.n = 0;
  String all = loadBlob(L.key);
  int start = 0;
  while (start < (int)all.length() && L.n < MAX_DOMS) {
    int end = all.indexOf('\n', start); if (end < 0) end = all.length();
    String d = all.substring(start, end); start = end + 1;
    if (d.length()) { L.d[L.n] = d; L.h[L.n] = dns::fnv40(d.c_str()); L.n++; }
  }
}
static void domSave(const DomList& L) {
  String all; for (int i = 0; i < L.n; i++) { all += L.d[i]; all += '\n'; }
  saveBlob(L.key, all);
}
// Adds one or more domains (newline / space / comma separated). Returns a message.
static String domAdd(DomList& L, const String& input) {
  int added = 0, bad = 0, dup = 0, full = 0; String cur;
  auto flush = [&](String s) {
    s.trim(); if (!s.length()) return;
    char d[128]; s.toCharArray(d, sizeof(d));
    if (!dns::normaliseDomain(d)) { bad++; return; }
    uint64_t h = dns::fnv40(d);
    if (L.has(h)) { dup++; return; }
    if (L.n >= MAX_DOMS) { full++; return; }
    L.d[L.n] = d; L.h[L.n] = h; L.n++; added++;
  };
  for (char c : input) { if (c == '\n' || c == '\r' || c == ',' || c == ' ' || c == ';') { flush(cur); cur = ""; } else cur += c; }
  flush(cur);
  if (added) domSave(L);
  String m = String(added) + " added";
  if (dup) m += ", " + String(dup) + " already listed";
  if (bad) m += ", " + String(bad) + " invalid";
  if (full) m += ", " + String(full) + " skipped (list full)";
  return m;
}
static bool domDel(DomList& L, const String& d) {
  for (int i = 0; i < L.n; i++) if (L.d[i] == d) {
    for (int k = i; k < L.n - 1; k++) { L.d[k] = L.d[k + 1]; L.h[k] = L.h[k + 1]; }
    L.n--; domSave(L); return true;
  }
  return false;
}

// Adlists are stored as lines: on \t url \t domains \t header \t updated \t etag \t status
static void adlSave() {
  String all;
  for (int i = 0; i < nAdl; i++) {
    String st = adl[i].st; st.replace("\t", " "); st.replace("\n", " ");
    all += String(adl[i].on ? 1 : 0) + "\t" + adl[i].url + "\t" + adl[i].dom + "\t" + adl[i].hdr + "\t" +
           adl[i].upd + "\t" + adl[i].etag + "\t" + st + "\n";
  }
  saveBlob("adl", all);
}
static void adlLoad() {
  nAdl = 0;
  String all = loadBlob("adl");
  if (!all.length() && !store.getBool("adlinit", false)) {          // first boot: default list
    adl[0] = Adlist(); adl[0].url = DEFAULT_ADLIST; adl[0].st = "not downloaded yet"; nAdl = 1;
    store.putBool("adlinit", true); adlSave(); return;
  }
  int start = 0;
  while (start < (int)all.length() && nAdl < MAX_ADLISTS) {
    int end = all.indexOf('\n', start); if (end < 0) end = all.length();
    String line = all.substring(start, end); start = end + 1;
    String f[7]; int k = 0, s = 0;
    for (int i = 0; i <= (int)line.length() && k < 7; i++)
      if (i == (int)line.length() || line[i] == '\t') { f[k++] = line.substring(s, i); s = i + 1; }
    if (k < 2 || !f[1].length()) continue;
    Adlist& a = adl[nAdl++];
    a = Adlist(); a.on = f[0] == "1"; a.url = f[1]; a.dom = f[2].toInt(); a.hdr = f[3].toInt();
    a.upd = f[4].toInt(); a.etag = f[5]; a.st = f[6];
  }
}

// ================================================================== live list
static bool mapSlot(int slot, uint32_t n, LiveList& out) {
  const esp_partition_t* p = (slot >= 0 && slot < 2) ? slotPart[slot] : nullptr;
  if (!p || !n || (size_t)n * dns::HASH_BYTES > p->size) return false;
  const void* ptr = nullptr; esp_partition_mmap_handle_t h;
  if (esp_partition_mmap(p, 0, (size_t)n * dns::HASH_BYTES, ESP_PARTITION_MMAP_DATA, &ptr, &h) != ESP_OK) return false;
  if (!dns::isSorted((const uint8_t*)ptr, n)) { esp_partition_munmap(h); return false; }
  out.data = (const uint8_t*)ptr; out.n = n; out.h = h; out.slot = slot;
  return true;
}
static bool inGravity(const char* name) {
  xSemaphoreTake(listMux, portMAX_DELAY);
  const bool r = live.n && dns::anySuffix(name, [](uint64_t h) { return dns::listContains(live.data, live.n, h); });
  xSemaphoreGive(listMux);
  return r;
}
static uint32_t liveCount() { return live.n; }

// ================================================================== DNS
static void sendUdp(WiFiUDP& u, IPAddress ip, uint16_t port, const uint8_t* b, int n) {
  if (n <= 0) return;
  u.beginPacket(ip, port); u.write(b, n); u.endPacket();
}

static bool isLocalName(const char* n) {
  const size_t hl = cfg.host.length();
  if (strncmp(n, cfg.host.c_str(), hl) != 0) return false;
  const char* r = n + hl;
  return !*r || !strcmp(r, ".lan") || !strcmp(r, ".local") || !strcmp(r, ".home") || !strcmp(r, ".home.arpa");
}
static bool isCanary(const char* n) {
  return !strcmp(n, "use-application-dns.net") || !strcmp(n, "mask.icloud.com") || !strcmp(n, "mask-h2.icloud.com");
}

static void logFinish(uint32_t seq, uint8_t status, uint8_t up, uint32_t ms) {
  if (qlog.seq - seq > (uint32_t)LOG_N || seq >= qlog.seq) return;   // slot already reused
  st::LogEntry& e = qlog.e[seq % LOG_N];
  e.status = status; e.upstream = up; e.ms = ms > 65535 ? 65535 : ms;
}

static int freePending() { for (int i = 0; i < PEND_N; i++) if (!pend[i].used) return i; return -1; }

static void sendPending(Pending& p) {
  p.upId = (uint16_t)esp_random();
  p.q[0] = p.upId >> 8; p.q[1] = p.upId & 0xFF;
  p.sentMs = millis();
  sendUdp(upUdp, IPAddress(p.upIp), 53, p.q, p.qlen);
}

// Ask the router for a client's name (PTR), like Pi-hole's hostname column.
static void lookupClientName(st::ClientInfo* c) {
  c->nameState = st::NAME_DONE;
  const uint32_t gw = (uint32_t)WiFi.gatewayIP();
  if (!gw || c->ip == (uint32_t)WiFi.localIP()) return;
  int used = 0; for (int i = 0; i < PEND_N; i++) used += pend[i].used;
  if (used > PEND_N - 6) { c->nameState = st::NAME_UNKNOWN; return; }   // keep room for real queries
  int i = freePending(); if (i < 0) { c->nameState = st::NAME_UNKNOWN; return; }
  Pending& p = pend[i];
  memset(&p, 0, offsetof(Pending, q));
  uint8_t ipb[4]; memcpy(ipb, &c->ip, 4);
  p.qlen = dns::buildPtrQuery(p.q, 0, ipb);
  dns::Query q; if (dns::parseQuery(p.q, p.qlen, q)) p.key = q.key;
  p.used = true; p.internal = true; p.cip = c->ip; p.upIp = gw; p.startMs = millis();
  c->nameState = st::NAME_PENDING;
  sendPending(p);
}

static void countQuery(uint16_t type, uint8_t status, st::ClientInfo* c, const char* name) {
  nQueries++;
  typeCnt[st::typeBucket(type)]++;
  const bool b = st::isBlocked(status);
  if (b) { nBlocked++; if (c) c->blocked++; topBlk.add(name); ledFlash(); }
  else topOk.add(name);
  if (c) c->total++;
  hist.add(statTime(), b);
}

static void handleClientQuery(int len, IPAddress cipA, uint16_t cport) {
  const uint32_t cip = (uint32_t)cipA;
  dns::Query q;
  const bool parsed = dns::parseQuery(rx, len, q);
  st::ClientInfo* c = clients.get(cip, uptimeS());
  if (c->nameState == st::NAME_UNKNOWN) lookupClientName(c);

  if (!parsed) {                                     // not a plain query: refuse politely
    int n = dns::buildRcode(rx, len, 0, 4);          // NOTIMP
    sendUdp(dnsUdp, cipA, cport, rx, n);
    return;
  }
  uint8_t status = st::S_FORWARDED;
  int n = 0;
  const uint32_t t0 = millis();
  if (isLocalName(q.name)) {
    IPAddress me = WiFi.localIP(); uint8_t v4[4] = { me[0], me[1], me[2], me[3] };
    n = dns::buildAddress(rx, sizeof(rx), q, v4, 60); status = st::S_LOCAL; nLocal++;
  } else if (cfg.doh && isCanary(q.name)) {
    n = dns::buildRcode(rx, len, q.qend, 3); status = st::S_SPECIAL;            // NXDOMAIN
  } else if (blockingActive()) {
    if (dns::anySuffix(q.name, [](uint64_t h) { return allowL.has(h); })) status = st::S_ALLOWED;
    else if (dns::anySuffix(q.name, [](uint64_t h) { return denyL.has(h); })) status = st::S_DENY;
    else if (inGravity(q.name)) status = st::S_GRAVITY;
    if (status == st::S_DENY || status == st::S_GRAVITY) n = dns::buildBlocked(rx, sizeof(rx), q, 10);
  }
  const uint32_t slotSeq = qlog.seq;
  qlog.add(statTime(), cip, q.qtype, status, q.name);
  if (n > 0) {                                       // answered locally
    sendUdp(dnsUdp, cipA, cport, rx, n);
    countQuery(q.qtype, status, c, q.name);
    return;
  }
  n = cache.get(q.key, millis(), rx, q.qend, tx, sizeof(tx));
  if (n > 0) {
    sendUdp(dnsUdp, cipA, cport, tx, n);
    nCached++;
    if (status == st::S_FORWARDED) status = st::S_CACHED;
    logFinish(slotSeq, status, 0, millis() - t0);
    countQuery(q.qtype, status, c, q.name);
    return;
  }
  const int i = freePending();
  if (i < 0 || len > (int)sizeof(pend[0].q)) {       // overloaded: let the client retry
    n = dns::buildRcode(rx, len, q.qend, 2);
    sendUdp(dnsUdp, cipA, cport, rx, n);
    nFailed++; logFinish(slotSeq, st::S_SERVFAIL, 0, 0);
    countQuery(q.qtype, st::S_SERVFAIL, c, q.name);
    return;
  }
  Pending& p = pend[i];
  memset(&p, 0, offsetof(Pending, q));
  p.used = true; p.cip = cip; p.cport = cport; p.cid = (uint16_t)((rx[0] << 8) | rx[1]);
  p.key = q.key; p.status = status; p.logSeq = slotSeq; p.startMs = millis();
  p.qlen = len; memcpy(p.q, rx, len);
  p.upIp = (uint32_t)cfg.up1;
  logFinish(slotSeq, st::S_PENDING, 0, 0);
  countQuery(q.qtype, p.status, c, q.name);
  sendPending(p);
}

static void handleUpstreamReply(int n) {
  if (n < 12) return;
  const uint16_t id = (uint16_t)((rx[0] << 8) | rx[1]);
  const uint32_t from = (uint32_t)upUdp.remoteIP();
  for (int i = 0; i < PEND_N; i++) {
    Pending& p = pend[i];
    if (!p.used || p.upId != id || p.upIp != from || upUdp.remotePort() != 53) continue;
    dns::Query rq;                                    // the answer must be for our question
    if (p.key && (!dns::parseQuestion(rx, n, rq) || rq.key != p.key)) return;
    if (p.internal) {                                 // PTR lookup for a client name
      st::ClientInfo* c = clients.find(p.cip);
      char nm[64];
      if (c && (rx[3] & 0x0F) == 0 && dns::firstPtr(rx, n, nm, sizeof(nm))) {
        st::safeCopy(c->name, sizeof(c->name), nm);
        Serial.printf("[name] %s = %s\n", ipStr(p.cip).c_str(), c->name);
      }
      p.used = false; return;
    }
    cache.put(p.key, rx, n, millis());
    rx[0] = p.cid >> 8; rx[1] = p.cid & 0xFF;
    sendUdp(dnsUdp, IPAddress(p.cip), p.cport, rx, n);
    nForwarded++;
    upCnt[p.attempt ? 1 : 0]++;
    logFinish(p.logSeq, p.status, p.attempt + 1, millis() - p.startMs);
    p.used = false;
    return;
  }
}

static void checkTimeouts() {
  for (int i = 0; i < PEND_N; i++) {
    Pending& p = pend[i];
    if (!p.used || millis() - p.sentMs < UP_TIMEOUT_MS) continue;
    if (p.internal) { p.used = false; continue; }    // no name from the router; fine
    if (p.attempt == 0 && (uint32_t)cfg.up2) {        // try the second upstream once
      p.attempt = 1; p.upIp = (uint32_t)cfg.up2;
      sendPending(p);
      continue;
    }
    memcpy(tx, p.q, p.qlen);
    tx[0] = p.cid >> 8; tx[1] = p.cid & 0xFF;
    dns::Query q; const int qend = dns::parseQuery(tx, p.qlen, q) ? q.qend : 0;
    const int n = dns::buildRcode(tx, p.qlen, qend, 2);
    sendUdp(dnsUdp, IPAddress(p.cip), p.cport, tx, n);
    nFailed++;
    logFinish(p.logSeq, st::S_SERVFAIL, 0, millis() - p.startMs);
    p.used = false;
  }
}

static bool dnsPoll() {
  bool did = false;
  for (int k = 0; k < 8; k++) {                      // replies first: they free slots
    int sz = upUdp.parsePacket(); if (sz <= 0) break;
    did = true;
    int n = upUdp.read(rx, sizeof(rx)); upUdp.clear();
    if (sz <= (int)sizeof(rx)) handleUpstreamReply(n);
  }
  for (int k = 0; k < 8; k++) {
    int sz = dnsUdp.parsePacket(); if (sz <= 0) break;
    did = true;
    const IPAddress cip = dnsUdp.remoteIP(); const uint16_t cport = dnsUdp.remotePort();
    int n = dnsUdp.read(rx, sizeof(rx)); dnsUdp.clear();
    if (n >= 12 && sz <= (int)sizeof(rx)) handleClientQuery(n, cip, cport);
  }
  checkTimeouts();
  if (cacheClearReq) { cacheClearReq = false; cache.clear(); }
  return did;
}

// The board's own lookups (github, NTP) must not go to itself: if the router hands out
// this box as DNS server, DHCP would point the ESP at its own server.
static void pinOwnResolvers() {
  esp_netif_t* nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (!nif) return;
  esp_netif_dns_info_t d = {};
  d.ip.type = ESP_IPADDR_TYPE_V4;
  d.ip.u_addr.ip4.addr = (uint32_t)cfg.up1;
  esp_netif_set_dns_info(nif, ESP_NETIF_DNS_MAIN, &d);
  if ((uint32_t)cfg.up2) { d.ip.u_addr.ip4.addr = (uint32_t)cfg.up2; esp_netif_set_dns_info(nif, ESP_NETIF_DNS_BACKUP, &d); }
}

// ================================================================== gravity (list update task)
static void glog(const char* fmt, ...) {
  char b[110]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof(b), fmt, ap); va_end(ap);
  Serial.printf("[gravity] %s\n", b);
  xSemaphoreTake(logMux, portMAX_DELAY);
  if (gLogN == GLOG_N) { memmove(gLog[0], gLog[1], sizeof(gLog[0]) * (GLOG_N - 1)); gLogN--; }
  strncpy(gLog[gLogN], b, sizeof(gLog[0]) - 1); gLog[gLogN][sizeof(gLog[0]) - 1] = 0; gLogN++;
  xSemaphoreGive(logMux);
}
static void glogClear() { xSemaphoreTake(logMux, portMAX_DELAY); gLogN = 0; xSemaphoreGive(logMux); }

struct GravStream : public Stream {
  grav::Builder* b; uint32_t bytes = 0;
  explicit GravStream(grav::Builder* bb) : b(bb) {}
  size_t write(const uint8_t* d, size_t n) override {
    if (!b->ok) return 0;
    b->feed(d, n); bytes += n; gBytes = bytes;
    return b->ok ? n : 0;                              // short write stops the download
  }
  size_t write(uint8_t c) override { return write(&c, 1); }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  void flush() override {}
};

// GET one list. b == nullptr: only check whether it changed (conditional request).
// Returns 200 / 304, or <= 0 with err set.
static int fetchList(const String& url, const String& etag, grav::Builder* b, String& newTag, String& err) {
  NetworkClientSecure tls; tls.setInsecure();        // public lists; parsing rejects garbage
  NetworkClient plain;
  HTTPClient http;
  http.setConnectTimeout(10000); http.setTimeout(20000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  http.setUserAgent(String("AdBlock-C3/") + FW_VERSION);
  const char* hdrs[] = { "ETag" }; http.collectHeaders(hdrs, 1);
  const bool okBegin = url.startsWith("https://") ? http.begin(tls, url) : http.begin(plain, url);
  if (!okBegin) { err = "invalid URL"; return 0; }
  if (!b && etag.length()) http.addHeader("If-None-Match", etag);
  const int code = http.GET();
  if (code == HTTP_CODE_NOT_MODIFIED) { http.end(); return 304; }
  if (code != HTTP_CODE_OK) {
    err = code < 0 ? HTTPClient::errorToString(code) : "HTTP " + String(code);
    http.end(); return code < 0 ? code : -code;
  }
  newTag = http.header("ETag");
  if (!b) { http.end(); return 200; }
  GravStream gs(b);
  b->startSource();
  const int wr = http.writeToStream(&gs);
  b->endSource();
  http.end();
  if (!b->ok) { err = b->why; return -1; }
  if (wr < 0) { err = HTTPClient::errorToString(wr); return wr; }
  return 200;
}

static String shortUrl(const String& u) {
  String s = u; int i = s.indexOf("://"); if (i >= 0) s = s.substring(i + 3);
  return s.length() > 60 ? s.substring(0, 28) + "..." + s.substring(s.length() - 28) : s;
}

static void runGravity(bool force) {
  glogClear();
  gBytes = 0;
  int enabled = 0; for (int i = 0; i < nAdl; i++) enabled += adl[i].on;
  if (!enabled) { glog("[x] No enabled adlists"); gravResult = -1; return; }
  if (!slotPart[0] || !slotPart[1]) { glog("[x] Partition table missing (keep partitions.csv in the sketch folder)"); gravResult = -1; return; }
  pinOwnResolvers();
  const uint32_t t0 = millis();
  if (!force && liveCount()) {
    bool changed = false;
    for (int i = 0; i < nAdl && !changed; i++) {
      if (!adl[i].on) continue;
      if (!adl[i].etag.length() || !adl[i].dom) { changed = true; break; }
      String tag, err;
      const int r = fetchList(adl[i].url, adl[i].etag, nullptr, tag, err);
      if (r == 304) glog("[i] Unchanged: %s", shortUrl(adl[i].url).c_str());
      else if (r == 200) { glog("[i] New version: %s", shortUrl(adl[i].url).c_str()); changed = true; }
      else { glog("[x] %s: %s (keeping current list)", shortUrl(adl[i].url).c_str(), err.c_str()); gravResult = -1; return; }
    }
    if (!changed) { glog("[✓] All lists are up to date"); gravResult = 2; return; }
  }
  const int target = live.slot == 0 ? 1 : 0;
  std::unique_ptr<grav::Builder> b(new (std::nothrow) grav::Builder());
  if (!b) { glog("[x] Out of memory"); gravResult = -1; return; }
  b->yieldFn = []() { vTaskDelay(1); };
  glog("[i] Preparing flash area %s (%u KB)", target ? "B" : "A", (unsigned)(slotPart[target]->size / 1024));
  if (!b->begin(slotPart[target])) { glog("[x] %s", b->why); gravResult = -1; return; }
  uint32_t dom[MAX_ADLISTS] = {}, hdr[MAX_ADLISTS] = {}; String tags[MAX_ADLISTS];
  for (int i = 0; i < nAdl; i++) {
    if (!adl[i].on) continue;
    glog("[i] Downloading %s", shortUrl(adl[i].url).c_str());
    String err;
    gBytes = 0;
    const int r = fetchList(adl[i].url, "", b.get(), tags[i], err);
    if (r != 200) {
      glog("[x] Failed: %s (keeping current list)", err.c_str());
      xSemaphoreTake(adlMux, portMAX_DELAY); adl[i].st = "error: " + err; adlSave(); xSemaphoreGive(adlMux);
      gravResult = -1; return;
    }
    dom[i] = b->srcDomains; hdr[i] = b->srcHeader;
    glog("[✓] %u domains (%u KB)%s", (unsigned)dom[i], (unsigned)(gBytes / 1024),
         hdr[i] ? (String(", list says ") + hdr[i]).c_str() : "");
  }
  glog("[i] Sorting and de-duplicating %u entries (free RAM %u KB, largest block %u KB)...", (unsigned)b->added,
       (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) / 1024));
  const uint32_t n = b->finish();
  if (!n) { glog("[x] %s (keeping current list)", b->why); gravResult = -1; return; }
  if (n < 1000) { glog("[x] Only %u domains: not a blocklist? (keeping current list)", (unsigned)n); gravResult = -1; return; }
  const uint32_t cap = b->capacity();
  b.reset();
  LiveList fresh;
  if (!mapSlot(target, n, fresh)) { glog("[x] Verification of the new list failed (keeping current list)"); gravResult = -1; return; }
  xSemaphoreTake(listMux, portMAX_DELAY);
  LiveList old = live; live = fresh;
  xSemaphoreGive(listMux);
  if (old.data) esp_partition_munmap(old.h);
  store.putChar("slot", (int8_t)target);
  store.putUInt("n", n);
  gravTime = epochNow(); store.putUInt("gtime", gravTime);
  xSemaphoreTake(adlMux, portMAX_DELAY);
  for (int i = 0; i < nAdl; i++) if (adl[i].on) {
    adl[i].dom = dom[i]; adl[i].hdr = hdr[i]; adl[i].etag = tags[i]; adl[i].upd = gravTime; adl[i].st = "ok";
  }
  adlSave();
  xSemaphoreGive(adlMux);
  cacheClearReq = true;
  glog("[✓] Done in %u s: %u unique domains blocked (%u%% of capacity)", (unsigned)((millis() - t0) / 1000),
       (unsigned)n, (unsigned)(100ULL * n / cap));
  gravResult = 1;
}

static void gravityTask(void* arg) {
  runGravity(arg != nullptr);
  Serial.printf("[gravity] task stack left %u B, lowest free heap %u B\n",
                (unsigned)uxTaskGetStackHighWaterMark(nullptr), (unsigned)ESP.getMinFreeHeap());
  gravRunning = false;
  vTaskDelete(nullptr);
}
static bool startGravity(bool force) {
  if (gravRunning) return false;
  gravRunning = true; gravResult = 0;
  if (xTaskCreate(gravityTask, "gravity", 16384, force ? (void*)1 : nullptr, 1, nullptr) != pdPASS) {
    gravRunning = false; glog("[x] Could not start the update task"); return false;
  }
  return true;
}
static void scheduleGravity() {
  static bool wasRunning = false;
  if (wasRunning && !gravRunning) {                  // a run just finished
    const bool ok = gravResult > 0;
    nextGravMs = millis() + (ok ? (uint32_t)cfg.ivh * 3600000UL : (liveCount() ? 30UL : 5UL) * 60000UL);
  }
  wasRunning = gravRunning;
  if (gravRunning || WiFi.status() != WL_CONNECTED) return;
  if (gravRequested) { gravRequested = false; startGravity(gravForce); return; }
  if (due(nextGravMs)) startGravity(false);
}

// ================================================================== web: auth
static bool authed() {
  if (!cfg.pwh.length()) return true;
  const String c = web.header("Cookie");
  const int i = c.indexOf("c3sid=");
  if (i < 0) return false;
  const String t = c.substring(i + 6, i + 6 + 32);
  for (auto& s : sess) if (s.tok[0] && t == s.tok && !due(s.exp)) return true;
  return false;
}
static bool needAuth() {
  if (authed()) return true;
  web.send(401, "application/json", "{\"auth\":false}");
  return false;
}
static bool needPost() {
  if (web.method() != HTTP_POST || web.header("X-Requested-With") != "c3") { web.send(403, "text/plain", "forbidden"); return false; }
  return needAuth();
}
static void sendOk(const String& msg = "ok") { web.send(200, "text/plain", msg); }

static void handleLogin() {
  if (web.method() != HTTP_POST || web.header("X-Requested-With") != "c3") { web.send(403, "text/plain", "forbidden"); return; }
  if (loginLockUntil && !due(loginLockUntil)) { web.send(429, "text/plain", "Too many attempts, wait a minute"); return; }
  if (!cfg.pwh.length() || sha256hex(cfg.salt + web.arg("pw")) == cfg.pwh) {
    loginFails = 0;
    int slot = 0; for (int i = 1; i < 4; i++) if ((int32_t)(sess[i].exp - sess[slot].exp) < 0) slot = i;
    String t = randomHex(16); strncpy(sess[slot].tok, t.c_str(), 32); sess[slot].tok[32] = 0;
    sess[slot].exp = millis() + 7UL * 24 * 3600 * 1000;
    web.sendHeader("Set-Cookie", "c3sid=" + t + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800");
    sendOk();
  } else {
    if (++loginFails >= 5) { loginFails = 0; loginLockUntil = (millis() + 60000) | 1; }
    web.send(401, "text/plain", "Wrong password");
  }
}

// ================================================================== web: API
static void apiSummary() {
  if (!needAuth()) return;
  const bool on = blockingActive();
  int pendN = 0; for (auto& p : pend) pendN += p.used && !p.internal;
  String j; j.reserve(1200);
  j += "{\"ver\":\""; j += FW_VERSION;
  j += "\",\"on\":"; j += on ? "true" : "false";
  j += ",\"resume\":"; j += (!on && resumeAt) ? (resumeAt - millis()) / 1000 : 0;
  j += ",\"q\":"; j += nQueries; j += ",\"b\":"; j += nBlocked; j += ",\"c\":"; j += nCached;
  j += ",\"f\":"; j += nForwarded; j += ",\"fail\":"; j += nFailed;
  j += ",\"dom\":"; j += liveCount();
  j += ",\"cap\":"; j += slotPart[0] ? (uint32_t)(slotPart[0]->size / 5 * 92 / 100) : 0;
  j += ",\"clients\":"; j += clients.used;
  j += ",\"ip\":\""; j += WiFi.localIP().toString();
  j += "\",\"host\":\""; j += jsonEsc(cfg.host);
  j += "\",\"ssid\":\""; j += jsonEsc(WiFi.SSID());
  j += "\",\"rssi\":"; j += WiFi.RSSI();
  j += ",\"up\":"; j += uptimeS();
  j += ",\"heap\":"; j += ESP.getFreeHeap(); j += ",\"minheap\":"; j += ESP.getMinFreeHeap();
  j += ",\"temp\":"; j += String(temperatureRead(), 1);
  j += ",\"time\":"; j += epochNow();
  j += ",\"gr\":"; j += gravRunning ? "true" : "false";
  j += ",\"gtime\":"; j += gravTime;
  j += ",\"next\":"; j += (gravRunning || due(nextGravMs)) ? 0 : (nextGravMs - millis()) / 1000;
  j += ",\"pw\":"; j += cfg.pwh.length() ? "true" : "false";
  j += ",\"cache\":["; j += cache.used(millis()); j += ","; j += CACHE_N; j += ","; j += cache.hits; j += ","; j += cache.misses; j += "]";
  j += ",\"pend\":"; j += pendN;
  j += ",\"up1\":\""; j += cfg.up1.toString(); j += "\",\"up2\":\""; j += (uint32_t)cfg.up2 ? cfg.up2.toString() : String("");
  j += "\",\"boot\":\""; j += jsonEsc(bootInfo);
  j += "\",\"crash\":\""; j += jsonEsc(store.getString("crash", ""));
  j += "\"}";
  web.send(200, "application/json", j);
}

static void apiHistory() {
  if (!needAuth()) return;
  const uint32_t now = statTime();
  String o, b; o.reserve(800); b.reserve(800);
  for (int back = st::History::SLOTS - 1; back >= 0; back--) {
    uint32_t vo, vb; hist.get(now, back, vo, vb);
    o += vo; b += vb; if (back) { o += ','; b += ','; }
  }
  String j = "{\"now\":" + String(now) + ",\"real\":" + (epochNow() ? "true" : "false") + ",\"slot\":600,\"ok\":[" + o + "],\"bl\":[" + b + "]}";
  web.send(200, "application/json", j);
}

static void appendTop(String& j, const st::TopK<TOP_K>& t) {
  int idx[10]; const int k = t.top(idx, 10);
  j += '[';
  for (int i = 0; i < k; i++) { if (i) j += ','; j += "[\""; j += t.it[idx[i]].d; j += "\","; j += t.score(idx[i]); j += ']'; }
  j += ']';
}
static void apiTop() {
  if (!needAuth()) return;
  String j; j.reserve(4000);
  j += "{\"pd\":"; appendTop(j, topOk);
  j += ",\"bd\":"; appendTop(j, topBlk);
  // clients sorted by total
  int idx[CLIENTS_N]; int n = clients.used;
  for (int i = 0; i < n; i++) idx[i] = i;
  std::sort(idx, idx + n, [](int a, int b) { return clients.c[a].total > clients.c[b].total; });
  j += ",\"cl\":[";
  for (int i = 0; i < n; i++) {
    const st::ClientInfo& c = clients.c[idx[i]];
    if (i) j += ',';
    j += "[\""; j += ipStr(c.ip); j += "\",\""; j += c.name; j += "\","; j += c.total; j += ','; j += c.blocked;
    j += ','; j += uptimeS() - c.lastSeen; j += ']';
  }
  j += "],\"types\":[";
  for (int i = 0; i < 12; i++) { if (i) j += ','; j += typeCnt[i]; }
  j += "],\"ups\":[";
  j += nBlocked; j += ','; j += nCached; j += ','; j += upCnt[0]; j += ','; j += upCnt[1]; j += ','; j += nLocal; j += ','; j += nFailed;
  j += "]}";
  web.send(200, "application/json", j);
}

// Sent in pieces: the whole log as one String would need ~12 KB of heap at once.
struct ChunkOut {
  String buf;
  ChunkOut() { buf.reserve(1100); web.setContentLength(CONTENT_LENGTH_UNKNOWN); web.send(200, "application/json", ""); }
  void add(const String& x) { buf += x; if (buf.length() > 1000) flush(); }
  void add(const char* x) { buf += x; if (buf.length() > 1000) flush(); }
  void flush() { if (buf.length()) { web.sendContent(buf); buf = ""; } }
  void end() { flush(); web.sendContent(""); }
};
static void apiQueries() {
  if (!needAuth()) return;
  int want = web.hasArg("n") ? web.arg("n").toInt() : 100;
  if (want < 1) want = 1;
  if (want > LOG_N) want = LOG_N;
  ChunkOut o;
  o.add("{\"q\":[");
  char line[140];
  for (int i = 0, k = 0; i < want; i++) {
    const st::LogEntry* e = qlog.recent(i); if (!e) break;
    snprintf(line, sizeof(line), "%s[%u,\"%s\",\"%s\",\"%s\",%u,%u,%u]", k++ ? "," : "", (unsigned)e->t, st::typeName(e->type),
             e->d, ipStr(e->ip).c_str(), (unsigned)e->status, (unsigned)e->ms, (unsigned)e->upstream);
    o.add(line);
  }
  o.add("],\"names\":{");
  for (int i = 0; i < clients.used; i++) {
    snprintf(line, sizeof(line), "%s\"%s\":\"%s\"", i ? "," : "", ipStr(clients.c[i].ip).c_str(), clients.c[i].name);
    o.add(line);
  }
  o.add(String("},\"real\":") + (epochNow() ? "true" : "false") + ",\"up1\":\"" + cfg.up1.toString() + "\",\"up2\":\"" +
        ((uint32_t)cfg.up2 ? cfg.up2.toString() : String("")) + "\"}");
  o.end();
}

static void apiLists() {
  if (!needAuth()) return;
  String j; j.reserve(4000);
  j += "{\"adl\":[";
  xSemaphoreTake(adlMux, portMAX_DELAY);
  for (int i = 0; i < nAdl; i++) {
    if (i) j += ',';
    j += "{\"url\":\""; j += jsonEsc(adl[i].url); j += "\",\"on\":"; j += adl[i].on ? "true" : "false";
    j += ",\"dom\":"; j += adl[i].dom; j += ",\"hdr\":"; j += adl[i].hdr; j += ",\"upd\":"; j += adl[i].upd;
    j += ",\"st\":\""; j += jsonEsc(adl[i].st); j += "\"}";
  }
  xSemaphoreGive(adlMux);
  j += "],\"allow\":[";
  for (int i = 0; i < allowL.n; i++) { if (i) j += ','; j += '"'; j += allowL.d[i]; j += '"'; }
  j += "],\"deny\":[";
  for (int i = 0; i < denyL.n; i++) { if (i) j += ','; j += '"'; j += denyL.d[i]; j += '"'; }
  j += "],\"gr\":"; j += gravRunning ? "true" : "false";
  j += ",\"res\":"; j += gravResult;
  j += ",\"bytes\":"; j += gBytes;
  j += ",\"dom\":"; j += liveCount();
  j += ",\"cap\":"; j += slotPart[0] ? (uint32_t)(slotPart[0]->size / 5 * 92 / 100) : 0;
  j += ",\"gtime\":"; j += gravTime;
  j += ",\"log\":[";
  xSemaphoreTake(logMux, portMAX_DELAY);
  for (int i = 0; i < gLogN; i++) { if (i) j += ','; j += '"'; j += jsonEsc(gLog[i]); j += '"'; }
  xSemaphoreGive(logMux);
  j += "]}";
  web.send(200, "application/json", j);
}

static void apiBlocking() { if (!needPost()) return; setBlocking(web.arg("sec").toInt()); sendOk(); }

static void apiAdlist() {
  if (!needPost()) return;
  if (gravRunning) { web.send(409, "text/plain", "An update is running, try again when it has finished"); return; }
  const String op = web.arg("op"); const int i = web.arg("i").toInt();
  if (op == "add") {
    String url = web.arg("url"); url.trim();
    if (!(url.startsWith("https://") || url.startsWith("http://")) || url.length() > 300 || url.indexOf('\t') >= 0 || url.indexOf(' ') >= 0) { web.send(400, "text/plain", "Enter a full http(s):// URL"); return; }
    for (int k = 0; k < nAdl; k++) if (adl[k].url == url) { web.send(400, "text/plain", "That list is already added"); return; }
    if (nAdl >= MAX_ADLISTS) { web.send(400, "text/plain", "Maximum of 8 lists"); return; }
    adl[nAdl] = Adlist(); adl[nAdl].url = url; adl[nAdl].st = "added — run Update gravity"; nAdl++;
  } else if (i < 0 || i >= nAdl) { web.send(400, "text/plain", "no such list"); return; }
  else if (op == "del") { for (int k = i; k < nAdl - 1; k++) adl[k] = adl[k + 1]; nAdl--; }
  else if (op == "toggle") { adl[i].on = !adl[i].on; adl[i].etag = ""; }
  else { web.send(400, "text/plain", "bad op"); return; }
  adlSave();
  sendOk("Saved. Click 'Update gravity' to apply.");
}

static void apiDomain() {
  if (!needPost()) return;
  DomList* L = web.arg("list") == "allow" ? &allowL : web.arg("list") == "deny" ? &denyL : nullptr;
  if (!L) { web.send(400, "text/plain", "list must be allow or deny"); return; }
  const String op = web.arg("op");
  if (op == "add") {
    const String d = web.arg("d");
    // moving a name from the other list (e.g. "allow" from the query log) removes it there
    DomList* other = L == &allowL ? &denyL : &allowL;
    char tmp[128]; d.toCharArray(tmp, sizeof(tmp));
    if (dns::normaliseDomain(tmp)) domDel(*other, String(tmp));
    sendOk(domAdd(*L, d));
  } else if (op == "del") { sendOk(domDel(*L, web.arg("d")) ? "removed" : "not listed"); }
  else web.send(400, "text/plain", "bad op");
  cacheClearReq = true;
}

static void apiGravity() {
  if (!needPost()) return;
  if (gravRunning) { web.send(409, "text/plain", "Already running"); return; }
  gravRequested = true; gravForce = web.hasArg("force");
  sendOk("started");
}

static void apiSettingsGet() {
  if (!needAuth()) return;
  String j = "{\"up1\":\"" + cfg.up1.toString() + "\",\"up2\":\"" + ((uint32_t)cfg.up2 ? cfg.up2.toString() : String("")) +
             "\",\"ivh\":" + cfg.ivh + ",\"doh\":" + (cfg.doh ? "true" : "false") + ",\"led\":" + (cfg.ledBlink ? "true" : "false") +
             ",\"static\":" + (cfg.staticIp ? "true" : "false") + ",\"ip\":\"" + ((uint32_t)cfg.ip ? cfg.ip.toString() : WiFi.localIP().toString()) +
             "\",\"gw\":\"" + ((uint32_t)cfg.gw ? cfg.gw.toString() : WiFi.gatewayIP().toString()) + "\",\"mask\":\"" + cfg.mask.toString() +
             "\",\"ssid\":\"" + jsonEsc(cfg.ssid) + "\",\"host\":\"" + jsonEsc(cfg.host) + "\",\"pw\":" + (cfg.pwh.length() ? "true" : "false") + "}";
  web.send(200, "application/json", j);
}
static void apiSettingsPost() {
  if (!needPost()) return;
  const String what = web.arg("what");
  if (what == "dns") {
    IPAddress a, b;
    if (!parseIp(web.arg("up1"), a) || !(uint32_t)a) { web.send(400, "text/plain", "Upstream 1 is not a valid IPv4 address"); return; }
    if (web.arg("up2").length() && !parseIp(web.arg("up2"), b)) { web.send(400, "text/plain", "Upstream 2 is not a valid IPv4 address"); return; }
    cfg.up1 = a; cfg.up2 = web.arg("up2").length() ? b : IPAddress((uint32_t)0);
    cfg.doh = web.arg("doh") == "1"; cfg.ledBlink = web.arg("led") == "1";
    int h = web.arg("ivh").toInt(); cfg.ivh = h < 1 ? 1 : (h > 720 ? 720 : h);
    store.putString("up1", cfg.up1.toString()); store.putString("up2", (uint32_t)cfg.up2 ? cfg.up2.toString() : String(""));
    store.putBool("doh", cfg.doh); store.putBool("led", cfg.ledBlink); store.putUShort("ivh", cfg.ivh);
    cache.clear(); pinOwnResolvers();
    sendOk("Saved");
  } else if (what == "pw") {
    const String pw = web.arg("pw");
    if (pw.length() && pw.length() < 4) { web.send(400, "text/plain", "Use at least 4 characters"); return; }
    if (!pw.length()) { cfg.pwh = ""; store.remove("pwh"); sendOk("Password removed"); return; }
    cfg.salt = randomHex(8); cfg.pwh = sha256hex(cfg.salt + pw);
    store.putString("salt", cfg.salt); store.putString("pwh", cfg.pwh);
    for (auto& s : sess) s.tok[0] = 0;
    sendOk("Password set — log in again");
  } else if (what == "net") {
    const bool st = web.arg("static") == "1";
    IPAddress ip, gw, mask;
    if (st && (!parseIp(web.arg("ip"), ip) || !parseIp(web.arg("gw"), gw) || !parseIp(web.arg("mask"), mask))) {
      web.send(400, "text/plain", "Enter a valid IP address, gateway and subnet mask"); return;
    }
    store.putBool("static", st);
    if (st) { store.putString("ip", ip.toString()); store.putString("gw", gw.toString()); store.putString("mask", mask.toString()); }
    sendOk("Saved — rebooting");
    delay(500); ESP.restart();
  } else if (what == "stats") {
    nQueries = nBlocked = nCached = nForwarded = nFailed = nLocal = 0;
    memset(typeCnt, 0, sizeof(typeCnt)); memset(upCnt, 0, sizeof(upCnt));
    topOk.clear(); topBlk.clear(); hist.clear(); qlog.seq = 0; clients.used = 0;
    sendOk("Statistics cleared");
  } else web.send(400, "text/plain", "bad request");
}

static void setupWebDashboard() {
  const char* hdrs[] = { "Cookie", "X-Requested-With" };
  web.collectHeaders(hdrs, 2);
  web.on("/", HTTP_GET, []() {
    web.sendHeader("Cache-Control", "no-cache");
    web.sendHeader("Content-Encoding", "gzip");
    web.send_P(200, "text/html", (const char*)PAGE_GZ, PAGE_GZ_LEN);
  });
  web.on("/api/login", HTTP_POST, handleLogin);
  web.on("/api/logout", HTTP_POST, []() { web.sendHeader("Set-Cookie", "c3sid=; Path=/; Max-Age=0"); sendOk(); });
  web.on("/api/summary", HTTP_GET, apiSummary);
  web.on("/api/history", HTTP_GET, apiHistory);
  web.on("/api/top", HTTP_GET, apiTop);
  web.on("/api/queries", HTTP_GET, apiQueries);
  web.on("/api/lists", HTTP_GET, apiLists);
  web.on("/api/blocking", HTTP_POST, apiBlocking);
  web.on("/api/adlist", HTTP_POST, apiAdlist);
  web.on("/api/domain", HTTP_POST, apiDomain);
  web.on("/api/gravity", HTTP_POST, apiGravity);
  web.on("/api/settings", HTTP_GET, apiSettingsGet);
  web.on("/api/settings", HTTP_POST, apiSettingsPost);
  web.on("/api/reboot", HTTP_POST, []() { if (!needPost()) return; sendOk("rebooting"); delay(400); ESP.restart(); });
  web.on("/api/forgetwifi", HTTP_POST, []() {
    if (!needPost()) return;
    store.remove("ssid"); store.remove("pass"); store.putBool("portal", true);
    sendOk("WiFi forgotten — rebooting into setup"); delay(400); ESP.restart();
  });
  web.onNotFound([]() { web.send(404, "text/plain", "not found"); });
  web.begin();
}

// ================================================================== WiFi setup portal
static String portalOptions;
static void portalPage() {
  String h; h.reserve(5000);
  h += F("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
         "<title>AdBlock-C3 setup</title><style>"
         "body{margin:0;min-height:100vh;font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;color:#e6edf7;background:radial-gradient(900px 500px at 0 -10%,#16223a,transparent 60%),radial-gradient(800px 500px at 100% 0,#241a3d,transparent 55%),#0b0f17}"
         "header{text-align:center;padding:30px 16px 6px;font-weight:700;font-size:24px;color:#38bdf8}"
         "main{max-width:440px;margin:14px auto;padding:0 16px 30px}.box{background:linear-gradient(180deg,#182131,#131a26);border:1px solid #243049;border-radius:14px;padding:16px 18px;margin-bottom:14px}"
         "label{display:block;font-size:13px;color:#8a97ad;margin:10px 0 4px}input,select{width:100%;box-sizing:border-box;padding:10px;border-radius:9px;border:1px solid #243049;background:#0c121d;color:#e6edf7;font:inherit}"
         "button{width:100%;padding:12px;border:0;border-radius:9px;background:linear-gradient(90deg,#0ea5e9,#6366f1);color:#fff;font:inherit;font-weight:600;cursor:pointer}"
         ".row{display:flex;gap:8px}.row>*{flex:1}small{color:#8a97ad}.chk{display:flex;gap:8px;align-items:center;margin-top:12px}.chk input{width:auto}</style>"
         "<header>AdBlock-C3</header><main><form method=post action=/save>"
         "<div class=box><b>WiFi</b><label>Network</label><input name=s list=nets required placeholder='WiFi name' autocomplete=off><datalist id=nets>");
  h += portalOptions;
  h += F("</datalist><label>Password</label><input name=p type=password autocomplete=current-password>"
         "<small>2.4 GHz only (the ESP32-C3 cannot join 5 GHz).</small></div>"
         "<div class=box><b>Address</b><div class=chk><input type=checkbox id=st name=static value=1><label for=st style='margin:0'>Use a fixed IP address</label></div>"
         "<div id=sf style='display:none'><label>IP address</label><input name=ip placeholder='192.168.1.53'>"
         "<div class=row><div><label>Gateway (router)</label><input name=gw placeholder='192.168.1.1'></div><div><label>Subnet mask</label><input name=mask value='255.255.255.0'></div></div></div>"
         "<small>Leave unticked to get an address from the router (DHCP). Your router will hand this address out as DNS server, so a fixed address or a DHCP reservation is recommended.</small></div>"
         "<div class=box><b>Dashboard password</b> <small>(optional)</small><label>Password</label><input name=pw type=password autocomplete=new-password></div>"
         "<button>Save and connect</button></form></main>"
         "<script>st.onchange=()=>sf.style.display=st.checked?'block':'none'</script></html>");
  web.send(200, "text/html", h);
}
static void portalSave() {
  const String s = web.arg("s"), p = web.arg("p");
  if (!s.length()) { web.send(400, "text/plain", "Choose a network"); return; }
  const bool stc = web.arg("static") == "1";
  IPAddress ip, gw, mask;
  if (stc && (!parseIp(web.arg("ip"), ip) || !parseIp(web.arg("gw"), gw) || !parseIp(web.arg("mask"), mask))) {
    web.send(400, "text/plain", "Enter a valid IP address, gateway and subnet mask"); return;
  }
  store.putString("ssid", s); store.putString("pass", p); store.putBool("static", stc); store.remove("portal");
  if (stc) { store.putString("ip", ip.toString()); store.putString("gw", gw.toString()); store.putString("mask", mask.toString()); }
  if (web.arg("pw").length() >= 4) { String salt = randomHex(8); store.putString("salt", salt); store.putString("pwh", sha256hex(salt + web.arg("pw"))); }
  String h = F("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
               "<body style='font:16px system-ui;background:#0b0f17;color:#e6edf7;text-align:center;padding:50px 20px'>"
               "&#9989; Saved. The board now restarts and joins <b>");
  h += htmlEsc(s);
  h += F("</b>.<br><br>Reconnect this phone/PC to your normal WiFi and open<br><b>http://");
  h += htmlEsc(cfg.host);
  h += F(".local</b><br><br><small>No page? Look up the board's IP address in your router.</small></body>");
  web.send(200, "text/html", h);
  delay(1200); ESP.restart();
}
// Never returns. With saved credentials (router briefly down?) it retries after 5 min.
static void runPortal(bool hadCreds) {
  WiFi.mode(WIFI_STA); WiFi.disconnect();
  const int n = WiFi.scanNetworks();
  portalOptions = "";
  for (int i = 0; i < n && i < 20; i++) portalOptions += "<option value=\"" + htmlEsc(WiFi.SSID(i)) + "\">";
  uint8_t mac[6]; WiFi.macAddress(mac);
  char ap[24]; snprintf(ap, sizeof(ap), "C3-AdBlock-%02X%02X", mac[4], mac[5]);
  WiFi.mode(WIFI_AP); WiFi.softAP(ap);
  WiFi.setTxPower(WIFI_POWER_8_5dBm);               // SuperMini antennas: full power often makes the hotspot invisible
  const IPAddress apIp = WiFi.softAPIP();
  portalDns.start(53, "*", apIp);
  web.on("/", HTTP_GET, portalPage);
  web.on("/save", HTTP_POST, portalSave);
  web.onNotFound(portalPage);                        // captive-portal probes land on the form
  web.begin();
  Serial.printf("[setup] Join the WiFi network \"%s\" — the setup page opens (or browse to http://%s)\n", ap, apIp.toString().c_str());
  const uint32_t t0 = millis();
  for (;;) {
    portalDns.processNextRequest();
    web.handleClient();
    ledSet((millis() / 500) % 2);
    if (hadCreds && millis() - t0 > 300000UL && WiFi.softAPgetStationNum() == 0) { Serial.println("[setup] retrying saved WiFi"); ESP.restart(); }
    delay(2);
  }
}

static bool connectWiFi() {
  if (!cfg.ssid.length() || store.getBool("portal", false)) return false;
  WiFi.persistent(false);
  WiFi.setHostname(cfg.host.c_str());
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);                              // modem sleep adds 100+ ms to every answer
  WiFi.setAutoReconnect(true);
  if (cfg.staticIp && (uint32_t)cfg.ip && (uint32_t)cfg.gw) WiFi.config(cfg.ip, cfg.gw, cfg.mask, cfg.up1, cfg.up2);
  for (int attempt = 0; attempt < 2; attempt++) {
    Serial.printf("[wifi] connecting to \"%s\"%s", cfg.ssid.c_str(), attempt ? " (reduced TX power)" : "");
    WiFi.begin(cfg.ssid.c_str(), cfg.pass.c_str());
    if (attempt) WiFi.setTxPower(WIFI_POWER_8_5dBm); // some SuperMini antennas need this
    const uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) { delay(250); Serial.print('.'); ledSet(!ledOn); }
    Serial.println();
    if (WiFi.status() == WL_CONNECTED) { ledSet(false); return true; }
    WiFi.disconnect(); delay(300);
  }
  return false;
}

// ================================================================== boot diagnostics
static const char* resetReasonStr(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON: return "power-on";        case ESP_RST_SW: return "software restart";
    case ESP_RST_PANIC: return "CRASH (panic)";     case ESP_RST_INT_WDT: return "CRASH (interrupt watchdog)";
    case ESP_RST_TASK_WDT: return "CRASH (task watchdog)"; case ESP_RST_WDT: return "CRASH (watchdog)";
    case ESP_RST_BROWNOUT: return "brownout (weak power supply)"; case ESP_RST_USB: return "USB reset";
    case ESP_RST_EXT: return "reset pin";           default: return "other";
  }
}
static String takeCrashReport() {
  if (esp_core_dump_image_check() != ESP_OK) return "";
  std::unique_ptr<esp_core_dump_summary_t> s(new (std::nothrow) esp_core_dump_summary_t);
  String out;
  if (s && esp_core_dump_get_summary(s.get()) == ESP_OK) {
    char b[200];
    snprintf(b, sizeof(b), "task %.15s, pc 0x%08lx, ra 0x%08lx, mcause %lu, mtval 0x%08lx; trace",
             s->exc_task, (unsigned long)s->exc_pc, (unsigned long)s->ex_info.ra,
             (unsigned long)s->ex_info.mcause, (unsigned long)s->ex_info.mtval);
    out = b;
    int found = 0;
    for (uint32_t i = 0; i + 4 <= s->exc_bt_info.dump_size && found < 10; i += 4) {
      uint32_t v; memcpy(&v, s->exc_bt_info.stackdump + i, 4);
      if ((v >= 0x42000000 && v < 0x42800000) || (v >= 0x40380000 && v < 0x403E0000)) { snprintf(b, sizeof(b), " 0x%08lx", (unsigned long)v); out += b; found++; }
    }
  } else out = "crash dump present but unreadable";
  esp_core_dump_image_erase();
  return out;
}

// ================================================================== setup / loop
void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.printf("\n[c3adblock] v%s booting\n", FW_VERSION);
  pinMode(LED_PIN, OUTPUT); ledSet(false);
  pinMode(BUTTON_PIN, INPUT_PULLUP);
  listMux = xSemaphoreCreateMutex();
  logMux = xSemaphoreCreateMutex();
  adlMux = xSemaphoreCreateMutex();

  bool cfgOk = store.begin("c3", false, "cfg");
  if (!cfgOk && esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, "cfg")) {
    // Leftovers from an older firmware's layout: format our own settings partition once.
    Serial.println("[boot] settings partition unreadable (old data?) — formatting it");
    nvs_flash_erase_partition("cfg");
    cfgOk = store.begin("c3", false, "cfg");
  }
  if (!cfgOk) {
    Serial.println("[boot] !! settings partition 'cfg' missing — partitions.csv was not used. "
                   "Keep it in the sketch folder and upload over USB with 'Erase All Flash' enabled.");
    store.begin("c3", false);                        // fall back to the default NVS so we still run
  }
  const esp_reset_reason_t rr = esp_reset_reason();
  bootInfo = String("last reset: ") + resetReasonStr(rr);
  const String crash = takeCrashReport();
  if (crash.length()) { bootInfo += " — " + crash; store.putString("crash", bootInfo); }
  Serial.printf("[boot] %s\n", bootInfo.c_str());

  loadSettings();
  allowL.key = "allow"; denyL.key = "deny";
  domLoad(allowL); domLoad(denyL); adlLoad();
  Serial.printf("[boot] %d adlist(s), %d allowed, %d denied\n", nAdl, allowL.n, denyL.n);

  slotPart[0] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x40, "listA");
  slotPart[1] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x41, "listB");
  if (!slotPart[0] || !slotPart[1]) Serial.println("[boot] !! blocklist partitions missing — partitions.csv was not used");
  const int8_t slot = store.getChar("slot", -1);
  const uint32_t n = store.getUInt("n", 0);
  if (slot >= 0 && n && mapSlot(slot, n, live)) Serial.printf("[boot] blocklist: %u domains (area %c)\n", (unsigned)n, 'A' + slot);
  else Serial.println("[boot] no blocklist yet — it downloads automatically once WiFi is up");

  // Hold BOOT for 2 s at power-on: forget WiFi and open the setup hotspot.
  if (digitalRead(BUTTON_PIN) == LOW) {
    const uint32_t t0 = millis();
    while (digitalRead(BUTTON_PIN) == LOW && millis() - t0 < 2000) delay(10);
    if (millis() - t0 >= 2000) { store.remove("ssid"); store.remove("pass"); cfg.ssid = ""; Serial.println("[setup] BOOT held: WiFi forgotten"); }
  }
  if (!connectWiFi()) runPortal(cfg.ssid.length() > 0);
  Serial.printf("[wifi] connected to \"%s\" as %s (RSSI %d dBm)\n", WiFi.SSID().c_str(), WiFi.localIP().toString().c_str(), WiFi.RSSI());
  pinOwnResolvers();
  configTzTime(TIMEZONE, "pool.ntp.org", "time.cloudflare.com");
  if (MDNS.begin(cfg.host.c_str())) MDNS.addService("http", "tcp", 80);
  dnsUdp.begin(53);
  upUdp.begin(0);
  setupWebDashboard();
  nextGravMs = millis() + (live.n ? 120000UL : 5000UL);   // no list: fetch now; else check in 2 min
  Serial.printf("[c3adblock] ready — DNS on %s:53, dashboard http://%s.local or http://%s\n",
                WiFi.localIP().toString().c_str(), cfg.host.c_str(), WiFi.localIP().toString().c_str());
}

void loop() {
  web.handleClient();
  const bool busy = dnsPoll();
  scheduleGravity();
  if (ledOn && due(ledOffAt)) ledSet(false);

  if (!clockWasValid && epochNow()) { clockWasValid = true; hist.clear(); qlog.seq = 0; }   // switch to wall-clock time

  static bool lastBtn = true; static uint32_t btnAt = 0;     // BOOT: pause 5 min / resume
  const bool btn = digitalRead(BUTTON_PIN);
  if (btn != lastBtn && millis() - btnAt > 50) { btnAt = millis(); lastBtn = btn; if (!btn) setBlocking(blockingActive() ? 300 : 0); }

  static uint32_t downSince = 0;                             // reboot after 3 min without WiFi
  if (WiFi.status() == WL_CONNECTED) downSince = 0;
  else if (!downSince) downSince = millis() | 1;
  else if (millis() - downSince > 180000UL) { Serial.println("[wifi] down for 3 min, rebooting"); ESP.restart(); }

  if (!busy) delay(1);
}
