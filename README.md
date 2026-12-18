<p align="center">
  <img src="assets/banner.png" alt="PacketLens — Browser PCAP, PCAPNG & HAR Network Traffic Analyzer" width="100%" />
</p>

# PacketLens

**Zero-Install Browser PCAP, PCAPNG & HAR Network Traffic Analyzer**

PacketLens is a 100% client-side, zero-dependency web alternative to desktop packet monitors when you want to inspect `.pcap`, `.pcapng`, or browser `.har` captures instantly without installing Wireshark, Npcap, or granting admin privileges. Every byte is parsed locally inside your browser memory and never leaves your device.

- **Live Web App:** [https://imtiazcyou.github.io/packet-lens/](https://imtiazcyou.github.io/packet-lens/)
- **Languages:** English + বাংলা (Bangla) UI toggle
- **License:** MIT

---

## Why PacketLens?

Desktop network monitors like Sniffnet and Wireshark are great for live NIC capture, but they require local installation and elevated permissions. PacketLens fills the zero-install gap: drag and drop any `.pcap`, `.pcapng`, or DevTools `.har` file in your browser to get instant protocol telemetry, DNS/TLS SNI extraction, traffic timelines, hex dumps, and defensive security alerts.

## Key Features

- **Real Binary PCAP & PCAPNG Dissection (`src/pcap.mjs`):**
  - Classic `.pcap` (microsecond & nanosecond, little-endian & big-endian) and `.pcapng` (SHB, IDB, EPB, SPB).
  - Link layers: Ethernet II (including 802.1Q / 802.1ad VLAN tags), Raw IP, Linux SLL, BSD Loopback.
  - Network & Transport: IPv4, IPv6, ARP, TCP (flags, seq/ack), UDP, ICMP, ICMPv6.
  - Application dissection: **DNS** query/response decoder (with pointer compression), **TLS ClientHello SNI** extractor, and **HTTP/1.x** request/response parser.
- **Browser HAR 1.2 Inspector (`src/har.mjs`):**
  - Parses methods, status codes, MIME breakdown, transfer sizes, latency/TTFB timings, third-party & tracker domains, cleartext HTTP, and exposed query tokens.
- **Defensive Security Anomaly Engine (`src/analyzer.mjs`):**
  - Suspicious / commonly abused ports (23 Telnet, 445 SMB, 3389 RDP, 4444, 1337, 5555, 6667 IRC, 31337).
  - Periodic beaconing heuristic (low-jitter repeated intervals to the same destination).
  - High-entropy / long-label DNS queries (potential DNS tunneling or DGA heuristic).
  - Cleartext HTTP credentials (`Authorization: Basic`) and sensitive URL query tokens.
  - TCP SYN port-scan heuristic, HTTP 5xx error spikes, and slow API endpoints.
- **Interactive Telemetry UI & Exports (`docs/`):**
  - SVG Traffic Timeline, Protocol Breakdown bar, clickable Security Alerts that filter packets, Top Talkers & Ports, DNS & TLS/HTTP Hosts, Packet Inspector with Hex/ASCII dump, and 1-click **JSON** & **CSV** export.
- **Built-In Downloadable Samples (`docs/samples/`):**
  - `suspicious-c2-beacon.pcap` (synthetic defensive-training capture)
  - `web-dns-normal.pcap` (healthy browsing, DNS, TLS SNI, ICMP)
  - `api-trace.har` (realistic web app HAR trace)

---

## Use as a Zero-Dependency Node / Browser ES Module

```js
import { readFileSync } from "node:fs";
import { parsePcap, analyzeCapture } from "./src/index.mjs";

const raw = readFileSync("docs/samples/suspicious-c2-beacon.pcap");
const parsed = parsePcap(raw);
const report = analyzeCapture(parsed);

console.log(report.summary);
console.log(report.alerts.map((a) => `[${a.severity.toUpperCase()}] ${a.title}`));
```

## Local Development & Tests

```bash
npm run build   # Generates binary samples in docs/samples/ and syncs src/ to docs/src/
npm test        # Runs the full node --test suite
```

---

## Ethical & Defensive-Use Notice

PacketLens is built strictly for **defensive security analysis, network troubleshooting, and education**. All files are processed locally in your browser. Only capture or analyze network traffic from systems and networks you own or have explicit authorization to inspect.

---

**MD IMTIAZ** — *Build Smart. Stay Secure. Think Ahead. Keep Innovating.*
