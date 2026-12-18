/**
 * PacketLens — Built-In Binary PCAP & HAR Sample Capture Generator
 * Generates standards-compliant Ethernet/IPv4/TCP/UDP/DNS/HTTP/TLS-SNI .pcap binaries
 * (openable in Wireshark & tcpdump) and a realistic HAR 1.2 JSON capture.
 */

const textEncoder = new TextEncoder();

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function ipToBytes(ip) {
  return new Uint8Array(ip.split(".").map((n) => parseInt(n, 10) & 0xff));
}

function ipv4Checksum(header) {
  let sum = 0;
  for (let i = 0; i < header.length; i += 2) {
    sum += (header[i] << 8) | header[i + 1];
  }
  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return ~sum & 0xffff;
}

function buildEthernetIPv4Frame({ srcIp, dstIp, proto, payload, srcMac, dstMac, ttl = 64, id = 1 }) {
  const eth = new Uint8Array(14);
  eth.set(dstMac || [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e], 0);
  eth.set(srcMac || [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 6);
  eth[12] = 0x08;
  eth[13] = 0x00;

  const ip = new Uint8Array(20);
  const totalLen = 20 + payload.length;
  ip[0] = 0x45; // IPv4, IHL=5
  ip[1] = 0x00;
  ip[2] = (totalLen >> 8) & 0xff;
  ip[3] = totalLen & 0xff;
  ip[4] = (id >> 8) & 0xff;
  ip[5] = id & 0xff;
  ip[6] = 0x40; // Don't Fragment
  ip[7] = 0x00;
  ip[8] = ttl;
  ip[9] = proto;
  ip.set(ipToBytes(srcIp), 12);
  ip.set(ipToBytes(dstIp), 16);
  const csum = ipv4Checksum(ip);
  ip[10] = (csum >> 8) & 0xff;
  ip[11] = csum & 0xff;

  return concatBytes(eth, ip, payload);
}

function buildUdpSegment(srcPort, dstPort, appPayload) {
  const hdr = new Uint8Array(8);
  const len = 8 + appPayload.length;
  hdr[0] = (srcPort >> 8) & 0xff;
  hdr[1] = srcPort & 0xff;
  hdr[2] = (dstPort >> 8) & 0xff;
  hdr[3] = dstPort & 0xff;
  hdr[4] = (len >> 8) & 0xff;
  hdr[5] = len & 0xff;
  // UDP checksum 0 is valid in IPv4
  return concatBytes(hdr, appPayload);
}

function buildTcpSegment(srcPort, dstPort, flags, appPayload = new Uint8Array(0), seq = 1000, ack = 0) {
  const hdr = new Uint8Array(20);
  const view = new DataView(hdr.buffer);
  view.setUint16(0, srcPort, false);
  view.setUint16(2, dstPort, false);
  view.setUint32(4, seq >>> 0, false);
  view.setUint32(8, ack >>> 0, false);
  hdr[12] = 0x50; // data offset = 5 (20 bytes)
  hdr[13] = flags;
  view.setUint16(14, 65535, false);
  return concatBytes(hdr, appPayload);
}

function buildIcmpEcho(isReply = false, seq = 1) {
  const p = new Uint8Array(16);
  p[0] = isReply ? 0 : 8;
  p[1] = 0;
  p[4] = 0x12;
  p[5] = 0x34;
  p[6] = (seq >> 8) & 0xff;
  p[7] = seq & 0xff;
  p.set(textEncoder.encode("PKTLENS!"), 8);
  return p;
}

function encodeDnsName(domain) {
  const parts = domain.split(".").filter(Boolean);
  const chunks = [];
  for (const label of parts) {
    const b = textEncoder.encode(label);
    chunks.push(new Uint8Array([b.length]), b);
  }
  chunks.push(new Uint8Array([0]));
  return concatBytes(...chunks);
}

function buildDnsPacket(domain, qtype = 1, isResponse = false, txId = 0x4201) {
  const hdr = new Uint8Array(12);
  const view = new DataView(hdr.buffer);
  view.setUint16(0, txId, false);
  view.setUint16(2, isResponse ? 0x8180 : 0x0100, false);
  view.setUint16(4, 1, false); // QDCOUNT
  view.setUint16(6, isResponse ? 1 : 0, false); // ANCOUNT

  const qname = encodeDnsName(domain);
  const qtail = new Uint8Array(4);
  qtail[0] = (qtype >> 8) & 0xff;
  qtail[1] = qtype & 0xff;
  qtail[2] = 0x00;
  qtail[3] = 0x01; // IN

  if (!isResponse) {
    return concatBytes(hdr, qname, qtail);
  }

  // Minimal A answer pointing to 0xc00c
  const ans = new Uint8Array([
    0xc0, 0x0c, // name pointer
    0x00, 0x01, // A
    0x00, 0x01, // IN
    0x00, 0x00, 0x01, 0x2c, // TTL 300
    0x00, 0x04, // RDLEN 4
    93, 184, 216, 34,
  ]);
  return concatBytes(hdr, qname, qtail, ans);
}

function buildTlsClientHello(sni) {
  const sniBytes = textEncoder.encode(sni);
  // SNI extension (type 0x0000)
  const sniExtDataLen = 2 + 1 + 2 + sniBytes.length;
  const sniExt = new Uint8Array(4 + sniExtDataLen);
  const sniView = new DataView(sniExt.buffer);
  sniView.setUint16(0, 0x0000, false);
  sniView.setUint16(2, sniExtDataLen, false);
  sniView.setUint16(4, sniExtDataLen - 2, false);
  sniExt[6] = 0x00; // host_name
  sniView.setUint16(7, sniBytes.length, false);
  sniExt.set(sniBytes, 9);

  // ClientHello body
  const version = new Uint8Array([0x03, 0x03]); // TLS 1.2
  const random = new Uint8Array(32);
  for (let i = 0; i < 32; i++) random[i] = (i * 17 + 5) & 0xff;
  const sessionId = new Uint8Array([0x00]);
  const cipherSuites = new Uint8Array([0x00, 0x04, 0x13, 0x01, 0xc0, 0x2f]);
  const compMethods = new Uint8Array([0x01, 0x00]);
  const extLen = new Uint8Array([(sniExt.length >> 8) & 0xff, sniExt.length & 0xff]);

  const chBody = concatBytes(version, random, sessionId, cipherSuites, compMethods, extLen, sniExt);
  const hsHdr = new Uint8Array([
    0x01,
    (chBody.length >> 16) & 0xff,
    (chBody.length >> 8) & 0xff,
    chBody.length & 0xff,
  ]);
  const hs = concatBytes(hsHdr, chBody);
  const recHdr = new Uint8Array([
    0x16, // Handshake
    0x03,
    0x01, // Record TLS 1.0 compat
    (hs.length >> 8) & 0xff,
    hs.length & 0xff,
  ]);
  return concatBytes(recHdr, hs);
}

/**
 * Wrap Ethernet frames with timestamps into a valid little-endian classic PCAP binary.
 */
export function buildPcapBuffer(frames) {
  const globalHdr = new Uint8Array(24);
  const gv = new DataView(globalHdr.buffer);
  gv.setUint32(0, 0xa1b2c3d4, true); // little-endian microsecond magic
  gv.setUint16(4, 2, true);
  gv.setUint16(6, 4, true);
  gv.setInt32(8, 0, true);
  gv.setUint32(12, 0, true);
  gv.setUint32(16, 65535, true);
  gv.setUint32(20, 1, true); // Ethernet

  const parts = [globalHdr];
  for (const { timestamp, frame } of frames) {
    const tsSec = Math.floor(timestamp);
    const tsUsec = Math.round((timestamp - tsSec) * 1e6);
    const pktHdr = new Uint8Array(16);
    const pv = new DataView(pktHdr.buffer);
    pv.setUint32(0, tsSec >>> 0, true);
    pv.setUint32(4, tsUsec >>> 0, true);
    pv.setUint32(8, frame.length, true);
    pv.setUint32(12, frame.length, true);
    parts.push(pktHdr, frame);
  }
  return concatBytes(...parts);
}

/**
 * Sample 1: Healthy web browsing & DNS capture.
 */
export function generateNormalWebPcap() {
  const baseTs = 1766080000;
  const frames = [];
  let pktId = 1;
  const client = "192.168.1.25";
  const dnsServer = "1.1.1.1";

  const add = (dt, spec) => {
    frames.push({
      timestamp: baseTs + dt,
      frame: buildEthernetIPv4Frame({ ...spec, id: pktId++ }),
    });
  };

  const sessions = [
    { host: "imtiaz.cyou", ip: "104.21.48.12", port: 51204, start: 0.0 },
    { host: "github.com", ip: "140.82.121.4", port: 51218, start: 1.8 },
    { host: "api.github.com", ip: "140.82.121.6", port: 51242, start: 4.1 },
    { host: "cdn.cloudflare.net", ip: "104.16.132.229", port: 51289, start: 6.4 },
  ];

  sessions.forEach((s, idx) => {
    // DNS Query & Response
    add(s.start, {
      srcIp: client,
      dstIp: dnsServer,
      proto: 17,
      payload: buildUdpSegment(53000 + idx, 53, buildDnsPacket(s.host, 1, false, 0x1001 + idx)),
    });
    add(s.start + 0.04, {
      srcIp: dnsServer,
      dstIp: client,
      proto: 17,
      payload: buildUdpSegment(53, 53000 + idx, buildDnsPacket(s.host, 1, true, 0x1001 + idx)),
    });

    // TCP 3-way handshake
    add(s.start + 0.08, {
      srcIp: client,
      dstIp: s.ip,
      proto: 6,
      payload: buildTcpSegment(s.port, 443, 0x02, new Uint8Array(0), 1000),
    });
    add(s.start + 0.12, {
      srcIp: s.ip,
      dstIp: client,
      proto: 6,
      payload: buildTcpSegment(443, s.port, 0x12, new Uint8Array(0), 5000, 1001),
    });
    add(s.start + 0.14, {
      srcIp: client,
      dstIp: s.ip,
      proto: 6,
      payload: buildTcpSegment(s.port, 443, 0x10, new Uint8Array(0), 1001, 5001),
    });

    // TLS ClientHello with real SNI
    add(s.start + 0.17, {
      srcIp: client,
      dstIp: s.ip,
      proto: 6,
      payload: buildTcpSegment(s.port, 443, 0x18, buildTlsClientHello(s.host), 1001, 5001),
    });

    // Encrypted HTTPS data exchange
    const encData = new Uint8Array(320 + idx * 90);
    encData.fill(0x17);
    add(s.start + 0.28, {
      srcIp: s.ip,
      dstIp: client,
      proto: 6,
      payload: buildTcpSegment(443, s.port, 0x18, encData, 5001, 1120),
    });
    add(s.start + 0.45, {
      srcIp: s.ip,
      dstIp: client,
      proto: 6,
      payload: buildTcpSegment(443, s.port, 0x18, new Uint8Array(480), 5321, 1120),
    });
  });

  // ICMP ping check
  add(8.2, { srcIp: client, dstIp: "1.1.1.1", proto: 1, payload: buildIcmpEcho(false, 1) });
  add(8.23, { srcIp: "1.1.1.1", dstIp: client, proto: 1, payload: buildIcmpEcho(true, 1) });

  return buildPcapBuffer(frames);
}

/**
 * Sample 2: Synthetic defensive-training capture demonstrating:
 * - Periodic C2-style beaconing to port 4444
 * - High-entropy DNS TXT tunneling queries
 * - Cleartext HTTP Basic Auth & API key exposure
 */
export function generateSuspiciousBeaconPcap() {
  const baseTs = 1766083600;
  const frames = [];
  let pktId = 1;
  const victim = "192.168.10.42";
  const c2Ip = "198.51.100.77";
  const dnsServer = "8.8.8.8";

  const add = (dt, spec) => {
    frames.push({
      timestamp: baseTs + dt,
      frame: buildEthernetIPv4Frame({ ...spec, id: pktId++ }),
    });
  };

  // Baseline normal HTTPS traffic
  add(0.2, {
    srcIp: victim,
    dstIp: dnsServer,
    proto: 17,
    payload: buildUdpSegment(54100, 53, buildDnsPacket("updates.ubuntu.com", 1, false, 0x2001)),
  });
  add(0.25, {
    srcIp: dnsServer,
    dstIp: victim,
    proto: 17,
    payload: buildUdpSegment(53, 54100, buildDnsPacket("updates.ubuntu.com", 1, true, 0x2001)),
  });
  add(0.4, {
    srcIp: victim,
    dstIp: "185.125.190.36",
    proto: 6,
    payload: buildTcpSegment(54120, 443, 0x18, buildTlsClientHello("updates.ubuntu.com"), 100, 200),
  });

  // Cleartext HTTP Basic Auth + API key in query
  const httpReq = textEncoder.encode(
    "GET /admin/export?api_key=demo_98234_exposed HTTP/1.1\r\n" +
      "Host: legacy-portal.example\r\n" +
      "User-Agent: Mozilla/5.0\r\n" +
      "Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=\r\n" +
      "\r\n"
  );
  add(2.1, {
    srcIp: victim,
    dstIp: "203.0.113.15",
    proto: 6,
    payload: buildTcpSegment(54155, 80, 0x18, httpReq, 500, 1),
  });
  const httpRes = textEncoder.encode(
    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"status\":\"exported\"}"
  );
  add(2.22, {
    srcIp: "203.0.113.15",
    dstIp: victim,
    proto: 6,
    payload: buildTcpSegment(80, 54155, 0x18, httpRes, 1, 680),
  });

  // High-entropy DNS tunneling queries (TXT)
  const tunnelDomains = [
    "a9f4c2e8b1d7039a5f6c8e2d4b7a1f9c.exfil-lab.example",
    "7e3b9d1f4a8c206e5b1d9f3a7c4e8201.exfil-lab.example",
    "c4d8e2f6a1b937502c8e4a6f1d9b3752.exfil-lab.example",
  ];
  tunnelDomains.forEach((dom, i) => {
    add(4.0 + i * 7.5, {
      srcIp: victim,
      dstIp: dnsServer,
      proto: 17,
      payload: buildUdpSegment(54200 + i, 53, buildDnsPacket(dom, 16, false, 0x3001 + i)),
    });
    add(4.06 + i * 7.5, {
      srcIp: dnsServer,
      dstIp: victim,
      proto: 17,
      payload: buildUdpSegment(53, 54200 + i, buildDnsPacket(dom, 16, true, 0x3001 + i)),
    });
  });

  // 8 periodic C2-style beacon pulses every ~5.0 seconds on suspicious port 4444
  const jitterOffsets = [0.0, 0.08, -0.05, 0.06, -0.04, 0.05, -0.03, 0.04];
  jitterOffsets.forEach((jit, i) => {
    const t = 5.0 + i * 5.0 + jit;
    const beaconPayload = textEncoder.encode(`BEACON_ID=LAB01;SEQ=${i + 1};STATUS=IDLE`);
    add(t, {
      srcIp: victim,
      dstIp: c2Ip,
      proto: 6,
      payload: buildTcpSegment(55000 + i, 4444, 0x18, beaconPayload, 2000 + i * 100, 9000),
    });
    add(t + 0.09, {
      srcIp: c2Ip,
      dstIp: victim,
      proto: 6,
      payload: buildTcpSegment(4444, 55000 + i, 0x18, textEncoder.encode("ACK:SLEEP=5"), 9000, 2040 + i * 100),
    });
  });

  return buildPcapBuffer(frames);
}

/**
 * Sample 3: Realistic Browser DevTools HAR 1.2 JSON trace.
 */
export function generateSampleHar() {
  const baseMs = Date.parse("2026-12-18T14:00:00.000Z");
  const makeEntry = (offsetMs, method, url, status, statusText, mime, size, timeMs, reqHeaders = [], serverIp = "104.21.48.12") => ({
    startedDateTime: new Date(baseMs + offsetMs).toISOString(),
    time: timeMs,
    serverIPAddress: serverIp,
    request: {
      method,
      url,
      httpVersion: "HTTP/2.0",
      headers: reqHeaders,
    },
    response: {
      status,
      statusText,
      httpVersion: "HTTP/2.0",
      headers: [{ name: "content-type", value: mime }],
      content: { size, mimeType: mime },
      bodySize: size,
      headersSize: 280,
    },
    timings: {
      dns: 12,
      connect: 22,
      ssl: 30,
      wait: Math.max(10, Math.round(timeMs * 0.7)),
      receive: Math.max(5, Math.round(timeMs * 0.15)),
    },
  });

  return {
    log: {
      version: "1.2",
      creator: { name: "PacketLens Sample Generator", version: "1.0" },
      pages: [{ startedDateTime: new Date(baseMs).toISOString(), id: "page_1", title: "https://shop.imtiaz.cyou/dashboard" }],
      entries: [
        makeEntry(0, "GET", "https://shop.imtiaz.cyou/dashboard", 200, "OK", "text/html; charset=utf-8", 18420, 145),
        makeEntry(160, "GET", "https://shop.imtiaz.cyou/assets/app.js", 200, "OK", "application/javascript", 94210, 210),
        makeEntry(220, "GET", "https://shop.imtiaz.cyou/assets/theme.css", 200, "OK", "text/css", 14800, 88),
        makeEntry(340, "GET", "https://api.imtiaz.cyou/v2/profile", 200, "OK", "application/json", 1240, 132, [
          { name: "Authorization", value: "Bearer eyJhbGciOi...redacted" },
        ]),
        makeEntry(520, "GET", "https://api.imtiaz.cyou/v2/orders?limit=20", 200, "OK", "application/json", 8640, 195),
        makeEntry(850, "POST", "https://api.imtiaz.cyou/v2/checkout", 500, "Internal Server Error", "application/json", 412, 640),
        makeEntry(1600, "GET", "https://api.imtiaz.cyou/v2/reports/export?range=90d", 200, "OK", "application/json", 142500, 1850),
        makeEntry(
          2100,
          "GET",
          "http://legacy-cdn.example/widget.js?token=demo_tok_4421",
          200,
          "OK",
          "application/javascript",
          11200,
          310,
          [{ name: "Cookie", value: "session_id=demo_cleartext" }],
          "203.0.113.40"
        ),
        makeEntry(2550, "POST", "https://analytics.example-tracker.net/collect", 204, "No Content", "text/plain", 0, 95, [], "198.51.100.22"),
        makeEntry(3100, "GET", "https://shop.imtiaz.cyou/assets/hero.webp", 200, "OK", "image/webp", 46300, 160),
      ],
    },
  };
}
