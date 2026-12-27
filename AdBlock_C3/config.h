// config.h — defaults. Everything here can be changed later on the dashboard
// (Settings / Adlists); these values are used on first boot.
#pragma once

// ---- WiFi ---------------------------------------------------------------------
// Leave empty: on first boot the board opens the hotspot "C3-AdBlock-XXXX" with a
// setup page (choose your network, password, DHCP or fixed IP). Fill them in only
// if you'd rather skip that step.
#define WIFI_SSID   ""
#define WIFI_PASS   ""

#define HOSTNAME    "adblock"        // dashboard: http://adblock.local (mDNS) or http://adblock.lan
#define TIMEZONE    "CET-1CEST,M3.5.0,M10.5.0/3"   // Europe/Amsterdam (POSIX TZ string)

// ---- DNS ------------------------------------------------------------------------
#define DEFAULT_UPSTREAM_1  "9.9.9.9"   // Quad9 (also filters malware domains)
#define DEFAULT_UPSTREAM_2  "1.1.1.1"   // Cloudflare, used when the first doesn't answer

// ---- Blocklists (Pi-hole calls these "adlists") -----------------------------------
// Text lists are downloaded and turned into the on-board hash table automatically.
// Adblock Plus (||domain^), hosts files and plain domain lists all work. Room for
// ~230k unique domains in total (OISD Big alone is ~219k).
#define DEFAULT_ADLIST   "https://raw.githubusercontent.com/sjhgvr/oisd/main/oisd_big.txt"
#define DEFAULT_UPDATE_H 24             // check the lists every N hours (unchanged = tiny 304 reply)

// ---- Board (ESP32-C3 SuperMini) -------------------------------------------------
#define LED_PIN        8                // blue LED, active LOW
#define LED_ACTIVE_LOW 1
#define BUTTON_PIN     9                // BOOT: press = pause 5 min / resume;
                                        //       hold at power-on = forget WiFi, open setup
