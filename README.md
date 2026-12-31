<p align="center"><img src="docs/assets/banner.png" alt="AdBlock-C3: Pi-hole style DNS ad blocker for the ESP32-C3 SuperMini" width="100%"></p>

<p align="center">
  <a href="https://badwordz.github.io/AdBlock-C3/"><img alt="Flash from your browser" src="https://img.shields.io/badge/%E2%9A%A1%20Flash%20from%20your%20browser-00a65a?style=for-the-badge&labelColor=0b1218"></a>
</p>

<p align="center">
  <img alt="ESP32-C3 SuperMini" src="https://img.shields.io/badge/ESP32--C3-SuperMini%204%20MB-00c0ef?style=flat-square&labelColor=0b1218">
  <img alt="No PSRAM needed" src="https://img.shields.io/badge/PSRAM-not%20needed-00c0ef?style=flat-square&labelColor=0b1218">
  <img alt="Arduino" src="https://img.shields.io/badge/Arduino-esp32%20core%203.3-38bdf8?style=flat-square&labelColor=0b1218">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square&labelColor=0b1218">
</p>

# AdBlock-C3

A network-wide ad blocker that runs on a tiny, cheap **ESP32-C3 SuperMini**. Point your router's DNS at it and every device on your network stops loading ads, trackers and malware domains. No app per device, no Raspberry Pi.

It looks and works much like Pi-hole: a dashboard with live statistics, a query log, adlists that update themselves and your own allow and deny lists. The default list is **[OISD Big](https://oisd.nl)** (about 219,000 domains), downloaded and built into a lookup table **on the board itself**.

**[Open the web installer](https://badwordz.github.io/AdBlock-C3/)** and flash it from Chrome or Edge. No toolchain needed.

## Screens

<p align="center">
  <img src="docs/assets/dashboard.png" width="100%" alt="Dashboard">
</p>
<p align="center">
  <img src="docs/assets/queries.png" width="49%" alt="Query log"> <img src="docs/assets/adlists.png" width="49%" alt="Blocklists and update log">
  <img src="docs/assets/domains.png" width="49%" alt="Allow and deny lists"> <img src="docs/assets/settings.png" width="49%" alt="Settings">
</p>
<p align="center">
  <img src="docs/assets/mobile.png" width="30%" alt="Dashboard on a phone"> <img src="docs/assets/setup.png" width="30%" alt="Wi-Fi setup page">
</p>

Screenshots made with sample data.

## Features

- **Dashboard in Pi-hole style** (dark theme, same design as [AdBlock-S3](https://github.com/Badwordz/AdBlock-S3)): queries, blocked share, blocklist size, a 24-hour chart, system status, query types, upstream servers, most used and most blocked domains, busiest devices
- **Query log** with time, type, client name, status and reply time, plus one-click *Allow* and *Block* buttons
- **Blocklists that update themselves**: Adblock Plus (`||domain^`), hosts files and plain domain lists. The board checks every 24 hours (adjustable) with `If-None-Match`, so an unchanged list costs a tiny 304 reply
- **Safe updates**: a new list is built in a second flash area and verified before it goes live. DNS and the dashboard keep working during the update, and a failed download never replaces a working list
- **Allow and deny lists** (they cover subdomains; the allow list always wins)
- **Fast DNS**: up to 10 upstream queries in flight, a small answer cache, Quad9 with Cloudflare as fallback. Blocked names get `0.0.0.0` / `::`
- **Client names** looked up from your router, like Pi-hole's hostname column
- **Stops bypasses**: answers the canary domains for browser DNS-over-HTTPS and iCloud Private Relay, so devices keep using the filter
- **Pause blocking** for 30 s, 5 min, 1 h, a custom time or until you resume, from the status button or with the BOOT button
- **Wi-Fi setup hotspot**, no credentials in the code. DHCP or fixed IP. Optional dashboard password
- Reachable as `http://adblock.local` (mDNS) and `http://adblock.lan` (answered by its own DNS)
- Saves a crash report to flash and shows it on the dashboard after a restart

## Hardware

- **ESP32-C3 SuperMini** with 4 MB flash. No PSRAM needed; other ESP32-C3 boards with 4 MB should work too
- A stable 5 V USB supply, for example a phone charger or the USB port on your router

## First start

1. Flash the board with the [web installer](https://badwordz.github.io/AdBlock-C3/) and let it erase the flash.
2. Join the open Wi-Fi network **`C3-AdBlock-XXXX`**. The setup page opens by itself (or browse to `http://192.168.4.1`).
3. Pick your network (2.4 GHz only, the ESP32-C3 cannot join 5 GHz), enter the password and choose DHCP or a fixed IP address.
4. The board restarts, joins your network and downloads OISD Big. On the test board this took 38 seconds.
5. Open **`http://adblock.local`**, or the IP address your router gave the board.
6. In your router's DHCP or LAN settings, set the board's IP address as the **only** DNS server. A second, public DNS server lets devices bypass the filter.

Hold BOOT for 2 seconds while the board powers up to forget the Wi-Fi network and open the setup hotspot again. A short press on BOOT pauses blocking for 5 minutes.

Test it from a computer:

```sh
nslookup ad-g.doubleclick.net 192.168.1.53   # -> 0.0.0.0 (blocked)
nslookup github.com 192.168.1.53             # -> real address (forwarded)
```

## Blocklists

OISD Big is enabled by default. You can add up to 8 lists on the **Blocklists** page, or tap one of the suggested lists; together they have room for about 230,000 unique domains. OISD Big alone fills about 87% of that, so it is meant to be used on its own. If a set of lists does not fit, the update stops with a clear message and the current list stays active.

Other lists that work: OISD Small, Hagezi (`*-onlydomains.txt`), StevenBlack hosts.

OISD blocks on purpose only the ad subdomains of some services (for example parts of `doubleclick.net`), so that sites keep working: *"Block. Don't break."*

## Limits

- Ads inside YouTube, Instagram or Facebook come from the same domains as the content. No DNS blocker can remove them.
- Devices that use their own encrypted DNS (Android *Private DNS*, a browser's *Secure DNS* set to a fixed provider) bypass any DNS filter.
- DNS over UDP and IPv4. If your router also hands out its own IPv6 DNS server, devices may use that one.
- One firmware slot, to leave room for the blocklist: firmware updates go over USB.
- The dashboard uses plain HTTP. Set a password if other people use your network.

## Build from source

The sketch is in [`AdBlock_C3/`](AdBlock_C3). With the Arduino IDE, choose **ESP32C3 Dev Module**, **USB CDC On Boot: Enabled** and **Flash Size: 4MB**; `partitions.csv` in the sketch folder is used automatically.

With the Arduino CLI (esp32 core 3.3.x):

```sh
arduino-cli compile --upload -p COM4 --fqbn "esp32:esp32:esp32c3:CDCOnBoot=cdc,FlashSize=4M" AdBlock_C3
```

The dashboard is `AdBlock_C3/extras/dashboard.html`; after editing it, run `python3 AdBlock_C3/extras/make_web_page.py` to regenerate the gzip-compressed `web_page.h`.

### How it works

The blocklist is stored as sorted 5-byte (40-bit) FNV-1a hashes in a raw flash partition. The firmware memory-maps that partition and binary-searches it, about 18 flash reads per lookup and no RAM for the list. A blocked domain also blocks its subdomains.

The ESP32-C3 has no PSRAM, so 219,000 hashes cannot be sorted in RAM. During the download each hash goes into one of 32 buckets in the second flash area, chosen by its top bits. Each bucket (about 7,000 hashes, 39 KB) is then sorted in RAM, de-duplicated and written back from the start of the area. Output never overtakes unread input, so this works in place. The list update runs as its own FreeRTOS task.

The hashing, DNS and bucket-sort code is plain C++ with unit tests in [`tests/`](tests). The bucket-sort test runs on emulated NOR flash with the real `oisd_big.txt`:

```sh
cd tests
curl -LO https://raw.githubusercontent.com/sjhgvr/oisd/main/oisd_big.txt
g++ -O2 -std=c++17 -include memory tgrav.cpp -o tgrav && ./tgrav
g++ -O2 -std=c++17 tdns.cpp -o tdns && ./tdns
```

### Flash layout (4 MB)

| Partition | Size | Use |
|---|---|---|
| `factory` | 1.375 MB | firmware (about 1.27 MB) |
| `listA`, `listB` | 1.19 MB each | live blocklist and build area, swapped after every update |
| `cfg` | 128 KB | settings, adlists, allow and deny lists |
| `coredump` | 64 KB | crash report |

## Credits

- Hash-in-flash idea and list format from [M-Abozaid/esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock) (MIT)
- Setup hotspot and single-slot layout inspired by [Tr04blesome/ESP32-C3-SUPERMINI-AdBlocker](https://github.com/Tr04blesome/ESP32-C3-SUPERMINI-AdBlocker)
- Default blocklist: [OISD](https://oisd.nl) by Stephan van Ruth, downloaded from its publisher at runtime
- Web installer: [ESP Web Tools](https://github.com/esphome/esp-web-tools) (Apache-2.0)

Not affiliated with Pi-hole or OISD. Questions, ideas or something you built with it? Join the [Discord](https://discord.gg/crHrDhnBtG) or open an issue.

MIT License, see [LICENSE](LICENSE).
