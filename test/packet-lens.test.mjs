import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  parsePcap,
  parseHar,
  analyzeCapture,
  formatHexDump,
  exportRecordsCsv,
  exportReportJson,
  shannonEntropy,
  generateNormalWebPcap,
  generateSuspiciousBeaconPcap,
  generateSampleHar,
  buildPcapBuffer,
} from "../src/index.mjs";

test("1. Parses normal web PCAP sample: DNS, TLS SNI, TCP, ICMP", () => {
  const buf = generateNormalWebPcap();
  const parsed = parsePcap(buf);
  assert.equal(parsed.format, "pcap");
  assert.equal(parsed.linkType, 1);
  assert.ok(parsed.packets.length >= 30);

  const dnsPkts = parsed.packets.filter((p) => p.protocol === "DNS");
  assert.equal(dnsPkts.length, 8);
  assert.ok(dnsPkts.some((p) => p.dns?.queryName === "imtiaz.cyou" && !p.dns.isResponse));
  assert.ok(dnsPkts.some((p) => p.dns?.queryName === "github.com" && p.dns.isResponse));

  const sniPkts = parsed.packets.filter((p) => p.tls?.sni);
  assert.equal(sniPkts.length, 4);
  assert.deepEqual(
    sniPkts.map((p) => p.tls.sni),
    ["imtiaz.cyou", "github.com", "api.github.com", "cdn.cloudflare.net"]
  );

  const analysis = analyzeCapture(parsed);
  assert.equal(analysis.summary.highAlerts, 0);
  assert.equal(analysis.summary.mediumAlerts, 0);
  assert.ok(analysis.timeline.length === 24);
  assert.ok(analysis.topTalkers.some((t) => t.address === "192.168.1.25"));
});

test("2. Detects suspicious port 4444, periodic beaconing, high-entropy DNS & cleartext HTTP auth", () => {
  const buf = generateSuspiciousBeaconPcap();
  const parsed = parsePcap(buf);
  const analysis = analyzeCapture(parsed);

  const alertIds = analysis.alerts.map((a) => a.id);
  assert.ok(alertIds.includes("suspicious-port-4444"), `Missing port 4444 alert: ${alertIds}`);
  assert.ok(alertIds.includes("beacon-198.51.100.77-4444"), `Missing beacon alert: ${alertIds}`);
  assert.ok(alertIds.includes("high-entropy-dns"), `Missing high-entropy DNS alert: ${alertIds}`);
  assert.ok(alertIds.includes("cleartext-credentials"), `Missing cleartext creds alert: ${alertIds}`);
  assert.ok(analysis.summary.highAlerts >= 4);

  const httpReq = parsed.packets.find((p) => p.http?.kind === "request");
  assert.ok(httpReq);
  assert.equal(httpReq.http.hasBasicAuth, true);
  assert.equal(httpReq.http.hasSensitiveQuery, true);
  assert.equal(httpReq.http.host, "legacy-portal.example");
});

test("3. Parses PCAPNG format (SHB + IDB + EPB) accurately", () => {
  // Take one real Ethernet frame from normal sample
  const normalBuf = generateNormalWebPcap();
  const firstFrameLen = new DataView(normalBuf.buffer).getUint32(24 + 8, true);
  const frame = normalBuf.subarray(24 + 16, 24 + 16 + firstFrameLen);

  // Build minimal valid little-endian PCAPNG: SHB (28B) + IDB (20B) + EPB
  const shb = new Uint8Array(28);
  const sv = new DataView(shb.buffer);
  sv.setUint32(0, 0x0a0d0d0a, true);
  sv.setUint32(4, 28, true);
  sv.setUint32(8, 0x1a2b3c4d, true);
  sv.setUint16(12, 1, true);
  sv.setUint16(14, 0, true);
  sv.setUint32(24, 28, true);

  const idb = new Uint8Array(20);
  const iv = new DataView(idb.buffer);
  iv.setUint32(0, 0x00000001, true);
  iv.setUint32(4, 20, true);
  iv.setUint16(8, 1, true); // Ethernet
  iv.setUint32(12, 65535, true);
  iv.setUint32(16, 20, true);

  const paddedFrameLen = Math.ceil(frame.length / 4) * 4;
  const epbLen = 28 + paddedFrameLen + 4;
  const epb = new Uint8Array(epbLen);
  const ev = new DataView(epb.buffer);
  ev.setUint32(0, 0x00000006, true);
  ev.setUint32(4, epbLen, true);
  ev.setUint32(8, 0, true); // iface 0
  const tsMicros = BigInt(1766080000) * 1000000n + 123456n;
  ev.setUint32(12, Number(tsMicros >> 32n), true);
  ev.setUint32(16, Number(tsMicros & 0xffffffffn), true);
  ev.setUint32(20, frame.length, true);
  ev.setUint32(24, frame.length, true);
  epb.set(frame, 28);
  ev.setUint32(epbLen - 4, epbLen, true);

  const ngBuf = new Uint8Array(shb.length + idb.length + epb.length);
  ngBuf.set(shb, 0);
  ngBuf.set(idb, shb.length);
  ngBuf.set(epb, shb.length + idb.length);

  const parsed = parsePcap(ngBuf);
  assert.equal(parsed.format, "pcapng");
  assert.equal(parsed.packets.length, 1);
  assert.equal(parsed.packets[0].protocol, "DNS");
  assert.equal(parsed.packets[0].dns.queryName, "imtiaz.cyou");
});

test("4. Parses Ethernet 802.1Q VLAN + IPv6 TCP packet", () => {
  const ethVlan = new Uint8Array(18);
  ethVlan[12] = 0x81;
  ethVlan[13] = 0x00; // 802.1Q
  ethVlan[14] = 0x00;
  ethVlan[15] = 0x64; // VLAN 100
  ethVlan[16] = 0x86;
  ethVlan[17] = 0xdd; // IPv6

  const ipv6 = new Uint8Array(40);
  ipv6[0] = 0x60;
  ipv6[4] = 0x00;
  ipv6[5] = 20; // payload length
  ipv6[6] = 6; // TCP
  ipv6[7] = 64;
  ipv6[8] = 0x20;
  ipv6[9] = 0x01;
  ipv6[23] = 0x01; // 2001::1
  ipv6[24] = 0x26;
  ipv6[25] = 0x06;
  ipv6[39] = 0x02; // 2606::2

  const tcp = new Uint8Array(20);
  const tv = new DataView(tcp.buffer);
  tv.setUint16(0, 52000, false);
  tv.setUint16(2, 443, false);
  tcp[12] = 0x50;
  tcp[13] = 0x02; // SYN

  const frame = new Uint8Array(18 + 40 + 20);
  frame.set(ethVlan, 0);
  frame.set(ipv6, 18);
  frame.set(tcp, 58);

  const pcap = buildPcapBuffer([{ timestamp: 1766080100.5, frame }]);
  const parsed = parsePcap(pcap);
  assert.equal(parsed.packets.length, 1);
  const pkt = parsed.packets[0];
  assert.equal(pkt.vlanId, 100);
  assert.equal(pkt.ipVersion, 6);
  assert.equal(pkt.srcIp, "2001::1");
  assert.equal(pkt.dstIp, "2606::2");
  assert.equal(pkt.dstPort, 443);
  assert.deepEqual(pkt.tcpFlags, ["SYN"]);
});

test("5. Detects TCP SYN Port Scan heuristic", () => {
  const frames = [];
  for (let i = 0; i < 10; i++) {
    const eth = new Uint8Array(14);
    eth[12] = 0x08;
    eth[13] = 0x00;
    const ip = new Uint8Array(20);
    ip[0] = 0x45;
    ip[3] = 40;
    ip[9] = 6;
    ip.set([10, 0, 0, 99], 12);
    ip.set([10, 0, 0, 1], 16);
    const tcp = new Uint8Array(20);
    const tv = new DataView(tcp.buffer);
    tv.setUint16(0, 40000 + i, false);
    tv.setUint16(2, 20 + i, false);
    tcp[12] = 0x50;
    tcp[13] = 0x02; // SYN
    const frame = new Uint8Array(54);
    frame.set(eth, 0);
    frame.set(ip, 14);
    frame.set(tcp, 34);
    frames.push({ timestamp: 1766080200 + i * 0.1, frame });
  }
  const analysis = analyzeCapture(parsePcap(buildPcapBuffer(frames)));
  assert.ok(analysis.alerts.some((a) => a.category === "Port Scan"));
});

test("6. Parses HAR 1.2 sample and flags token exposure, HTTP, 500 error, slow endpoint & tracker", () => {
  const harObj = generateSampleHar();
  const parsed = parseHar(harObj);
  assert.equal(parsed.format, "har");
  assert.equal(parsed.entries.length, 10);

  const analysis = analyzeCapture(parsed);
  const ids = analysis.alerts.map((a) => a.id);
  assert.ok(ids.includes("har-sensitive-token"));
  assert.ok(ids.includes("har-cleartext-http"));
  assert.ok(ids.includes("har-http-errors"));
  assert.ok(ids.includes("har-slow-endpoints"));
  assert.ok(ids.includes("har-third-party-trackers"));
});

test("7. Validates on-disk generated sample files, Hex dump, CSV & JSON exports", () => {
  const normalDisk = readFileSync(resolve("docs/samples/web-dns-normal.pcap"));
  const beaconDisk = readFileSync(resolve("docs/samples/suspicious-c2-beacon.pcap"));
  const harDisk = readFileSync(resolve("docs/samples/api-trace.har"), "utf8");

  const normalAnalysis = analyzeCapture(parsePcap(normalDisk));
  const beaconAnalysis = analyzeCapture(parsePcap(beaconDisk));
  const harAnalysis = analyzeCapture(parseHar(harDisk));

  assert.ok(normalAnalysis.summary.totalRecords >= 30);
  assert.ok(beaconAnalysis.summary.highAlerts >= 4);
  assert.equal(harAnalysis.summary.totalRecords, 10);

  const hex = formatHexDump(normalAnalysis.records[0].rawPreview);
  assert.ok(hex.startsWith("0000  "));

  const csv = exportRecordsCsv(beaconAnalysis);
  assert.ok(csv.startsWith("ID,Timestamp,Source_IP"));
  assert.ok(csv.includes("198.51.100.77"));

  const jsonReport = JSON.parse(exportReportJson(harAnalysis, "api-trace.har"));
  assert.equal(jsonReport.tool, "PacketLens");
  assert.equal(jsonReport.summary.totalRecords, 10);
  assert.ok(shannonEntropy("a9f4c2e8b1d7039a5f6c8e2d4b7a1f9c") > 3.5);
});

test("8. Rejects invalid binary and malformed HAR gracefully", () => {
  assert.throws(() => parsePcap(new Uint8Array(10)), /too small/i);
  assert.throws(() => parsePcap(new Uint8Array(32)), /Unsupported capture format/i);
  assert.throws(() => parseHar("not-json"), /Invalid HAR JSON/i);
  assert.throws(() => parseHar({}), /missing log.entries/i);
});
