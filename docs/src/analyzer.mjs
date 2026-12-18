/**
 * PacketLens — Defensive Network Traffic Analytics & Anomaly Engine
 * Computes summary telemetry, protocol breakdown, top talkers/ports,
 * DNS & HTTP/TLS host tables, time-bucketed timeline, and defensive security alerts.
 */

const WELL_KNOWN_PORTS = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  123: "NTP",
  143: "IMAP",
  443: "HTTPS/TLS",
  445: "SMB",
  587: "SMTP-Sub",
  993: "IMAPS",
  1337: "Custom/C2",
  1433: "MSSQL",
  3306: "MySQL",
  3389: "RDP",
  4444: "Reverse-Shell/C2",
  5353: "mDNS",
  5432: "PostgreSQL",
  5555: "ADB/Custom",
  6379: "Redis",
  6667: "IRC",
  8080: "HTTP-Alt",
  8443: "HTTPS-Alt",
  9001: "Tor/Custom",
  31337: "Legacy-Backdoor",
};

const SUSPICIOUS_PORTS = {
  23: { name: "Telnet (Unencrypted Remote Shell)", severity: "high" },
  445: { name: "SMB (Lateral Movement / Ransomware Target)", severity: "medium" },
  1337: { name: "Port 1337 (Commonly Abused C2/Shell Port)", severity: "high" },
  3389: { name: "RDP (Remote Desktop Exposure)", severity: "medium" },
  4444: { name: "Port 4444 (Common Reverse-Shell / Metasploit Default)", severity: "high" },
  5555: { name: "Port 5555 (ADB / Unsecured Debug Port)", severity: "medium" },
  6667: { name: "IRC (Legacy Botnet / C2 Channel)", severity: "medium" },
  31337: { name: "Port 31337 (Classic Backdoor Port)", severity: "high" },
};

export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function buildTimeline(records, bucketCount = 24) {
  if (!records.length) return [];
  let minTs = Infinity;
  let maxTs = -Infinity;
  for (const r of records) {
    if (r.timestamp < minTs) minTs = r.timestamp;
    if (r.timestamp > maxTs) maxTs = r.timestamp;
  }
  const span = Math.max(maxTs - minTs, 1);
  const buckets = Array.from({ length: bucketCount }, (_, i) => ({
    bucketIndex: i,
    startOffsetSec: Number(((span * i) / bucketCount).toFixed(2)),
    endOffsetSec: Number(((span * (i + 1)) / bucketCount).toFixed(2)),
    packets: 0,
    bytes: 0,
  }));

  for (const r of records) {
    const ratio = (r.timestamp - minTs) / span;
    const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor(ratio * bucketCount)));
    buckets[idx].packets += 1;
    buckets[idx].bytes += r.length || 0;
  }
  return buckets;
}

function analyzePcapRecords(parsed) {
  const packets = parsed.packets || [];
  let totalBytes = 0;
  let minTs = Infinity;
  let maxTs = -Infinity;

  const protoMap = new Map();
  const talkerMap = new Map();
  const portMap = new Map();
  const dnsMap = new Map();
  const hostMap = new Map();

  // For anomaly detection
  const suspiciousPortHits = new Map(); // port -> { info, count, ips: Set, ids: [] }
  const cleartextCredHits = [];
  const cleartextHttpIds = [];
  const highEntropyDns = new Map(); // domain -> { entropy, len, ids: [] }
  const flowTimestamps = new Map(); // srcIp|dstIp|dstPort -> { timestamps: [], ids: [] }
  const synScanMap = new Map(); // srcIp|dstIp -> { ports: Set, ids: [] }

  for (const p of packets) {
    const len = p.length || 0;
    totalBytes += len;
    if (p.timestamp < minTs) minTs = p.timestamp;
    if (p.timestamp > maxTs) maxTs = p.timestamp;

    // Protocol distribution
    const proto = p.protocol || "OTHER";
    const pEntry = protoMap.get(proto) || { name: proto, count: 0, bytes: 0 };
    pEntry.count += 1;
    pEntry.bytes += len;
    protoMap.set(proto, pEntry);

    // Talkers
    if (p.srcIp) {
      const t = talkerMap.get(p.srcIp) || {
        address: p.srcIp,
        packets: 0,
        bytes: 0,
        sentBytes: 0,
        recvBytes: 0,
      };
      t.packets += 1;
      t.bytes += len;
      t.sentBytes += len;
      talkerMap.set(p.srcIp, t);
    }
    if (p.dstIp) {
      const t = talkerMap.get(p.dstIp) || {
        address: p.dstIp,
        packets: 0,
        bytes: 0,
        sentBytes: 0,
        recvBytes: 0,
      };
      t.packets += 1;
      t.bytes += len;
      t.recvBytes += len;
      talkerMap.set(p.dstIp, t);
    }

    // Destination ports
    if (p.dstPort != null) {
      const pe = portMap.get(p.dstPort) || {
        port: p.dstPort,
        service: WELL_KNOWN_PORTS[p.dstPort] || "Unassigned",
        count: 0,
        bytes: 0,
      };
      pe.count += 1;
      pe.bytes += len;
      portMap.set(p.dstPort, pe);

      // Suspicious port check
      if (SUSPICIOUS_PORTS[p.dstPort]) {
        const hit = suspiciousPortHits.get(p.dstPort) || {
          port: p.dstPort,
          meta: SUSPICIOUS_PORTS[p.dstPort],
          count: 0,
          endpoints: new Set(),
          ids: [],
        };
        hit.count += 1;
        if (p.srcIp && p.dstIp) hit.endpoints.add(`${p.srcIp} -> ${p.dstIp}:${p.dstPort}`);
        hit.ids.push(p.id);
        suspiciousPortHits.set(p.dstPort, hit);
      }
    }

    // DNS table & tunneling heuristic
    if (p.dns) {
      const key = `${p.dns.queryName}|${p.dns.queryType}`;
      const d = dnsMap.get(key) || {
        domain: p.dns.queryName,
        qtype: p.dns.queryType,
        count: 0,
        responses: 0,
        maxEntropy: 0,
        suspicious: false,
      };
      d.count += 1;
      if (p.dns.isResponse) d.responses += 1;
      const labels = p.dns.queryName.split(".");
      const leftmost = labels[0] || "";
      const ent = shannonEntropy(leftmost);
      if (ent > d.maxEntropy) d.maxEntropy = Number(ent.toFixed(2));
      const isSuspiciousDns =
        (leftmost.length >= 22 && ent >= 3.5) ||
        (p.dns.queryName.length >= 55 && labels.length >= 3 && ent >= 3.2);
      if (isSuspiciousDns) {
        d.suspicious = true;
        const h = highEntropyDns.get(p.dns.queryName) || {
          domain: p.dns.queryName,
          entropy: Number(ent.toFixed(2)),
          labelLen: leftmost.length,
          ids: [],
        };
        h.ids.push(p.id);
        highEntropyDns.set(p.dns.queryName, h);
      }
      dnsMap.set(key, d);
    }

    // TLS / HTTP hosts
    if (p.host && (p.protocol === "TLS" || p.protocol === "HTTP")) {
      const hKey = `${p.host}|${p.protocol}`;
      const h = hostMap.get(hKey) || {
        host: p.host,
        protocol: p.protocol,
        count: 0,
        bytes: 0,
        errors: 0,
      };
      h.count += 1;
      h.bytes += len;
      if (p.http?.kind === "response" && p.http.status >= 400) h.errors += 1;
      hostMap.set(hKey, h);
    }

    // HTTP cleartext & credential checks
    if (p.http && p.http.kind === "request") {
      cleartextHttpIds.push(p.id);
      if (p.http.hasBasicAuth || p.http.hasSensitiveQuery) {
        cleartextCredHits.push({
          id: p.id,
          host: p.http.host || p.dstIp,
          path: p.http.path,
          reason: p.http.hasBasicAuth ? "Authorization: Basic header" : "Sensitive token/key in URL query",
        });
      }
    }

    // Beaconing flow tracking (outbound client -> server flows: dstPort <= 10000 or suspicious port)
    if (p.srcIp && p.dstIp && p.dstPort != null && (p.transport === "TCP" || p.transport === "UDP")) {
      const isSynOnly = p.tcpFlags.includes("SYN") && !p.tcpFlags.includes("ACK");
      const isPshData = p.tcpFlags.includes("PSH");
      if (isSynOnly || isPshData || p.transport === "UDP") {
        // Group client-initiated packets (ephemeral srcPort >= 1024 or well-known/suspicious dstPort)
        if (p.srcPort >= 1024 && (p.dstPort < 49152 || SUSPICIOUS_PORTS[p.dstPort])) {
          const flowKey = `${p.srcIp}|${p.dstIp}|${p.dstPort}`;
          const f = flowTimestamps.get(flowKey) || {
            srcIp: p.srcIp,
            dstIp: p.dstIp,
            dstPort: p.dstPort,
            timestamps: [],
            ids: [],
          };
          f.timestamps.push(p.timestamp);
          f.ids.push(p.id);
          flowTimestamps.set(flowKey, f);
        }
      }

      // SYN Port scan tracking
      if (isSynOnly) {
        const scanKey = `${p.srcIp}|${p.dstIp}`;
        const s = synScanMap.get(scanKey) || {
          srcIp: p.srcIp,
          dstIp: p.dstIp,
          ports: new Set(),
          ids: [],
        };
        s.ports.add(p.dstPort);
        s.ids.push(p.id);
        synScanMap.set(scanKey, s);
      }
    }
  }

  const alerts = [];

  // 1. Suspicious port alerts
  for (const hit of suspiciousPortHits.values()) {
    alerts.push({
      id: `suspicious-port-${hit.port}`,
      severity: hit.meta.severity,
      category: "Suspicious Port",
      title: `Traffic on ${hit.meta.name} (port ${hit.port})`,
      titleBn: `সন্দেহজনক পোর্ট ${hit.port}-এ ট্রাফিক (${hit.meta.name})`,
      description: `Observed ${hit.count} packet(s) targeting port ${hit.port}. Verify whether this service is authorized.`,
      descriptionBn: `পোর্ট ${hit.port}-এ মোট ${hit.count}টি প্যাকেট দেখা গেছে। এই সার্ভিসটি অনুমোদিত কিনা যাচাই করুন।`,
      evidence: Array.from(hit.endpoints).slice(0, 4).join(", "),
      recordIds: hit.ids.slice(0, 20),
    });
  }

  // 2. Cleartext credentials / sensitive query alerts
  if (cleartextCredHits.length > 0) {
    alerts.push({
      id: "cleartext-credentials",
      severity: "high",
      category: "Credential Exposure",
      title: `Cleartext credentials or tokens in HTTP (${cleartextCredHits.length} request(s))`,
      titleBn: `অসুরক্ষিত HTTP-তে পাসওয়ার্ড বা টোকেন (${cleartextCredHits.length}টি রিকোয়েস্ট)`,
      description:
        "HTTP Basic Auth headers or sensitive query parameters were transmitted without TLS encryption.",
      descriptionBn:
        "TLS এনক্রিপশন ছাড়াই HTTP Basic Auth হেডার বা সংবেদনশীল টোকেন পাঠানো হয়েছে।",
      evidence: cleartextCredHits
        .slice(0, 3)
        .map((c) => `#${c.id} ${c.host}${c.path} (${c.reason})`)
        .join(" | "),
      recordIds: cleartextCredHits.map((c) => c.id),
    });
  }

  // 3. High-entropy DNS (tunneling / DGA heuristic)
  if (highEntropyDns.size > 0) {
    const items = Array.from(highEntropyDns.values());
    alerts.push({
      id: "high-entropy-dns",
      severity: "high",
      category: "DNS Anomaly",
      title: `High-entropy / long subdomain DNS queries (${items.length} domain(s))`,
      titleBn: `উচ্চ-এনট্রপি বা অস্বাভাবিক দীর্ঘ DNS কুয়েরি (${items.length}টি ডোমেইন)`,
      description:
        "Subdomains with high Shannon entropy and long labels can indicate DNS tunneling or DGA activity.",
      descriptionBn:
        "অস্বাভাবিক দীর্ঘ ও উচ্চ-এনট্রপি সাবডোমেইন DNS tunneling বা DGA কার্যকলাপের লক্ষণ হতে পারে।",
      evidence: items
        .slice(0, 3)
        .map((i) => `${i.domain} (H=${i.entropy}, len=${i.labelLen})`)
        .join(" | "),
      recordIds: items.flatMap((i) => i.ids).slice(0, 20),
    });
  }

  // 4. Periodic Beaconing heuristic
  for (const flow of flowTimestamps.values()) {
    if (flow.timestamps.length < 5) continue;
    const sorted = [...flow.timestamps].sort((a, b) => a - b);
    const deltas = [];
    for (let i = 1; i < sorted.length; i++) {
      const d = sorted[i] - sorted[i - 1];
      if (d > 0.2) deltas.push(d);
    }
    if (deltas.length < 4) continue;
    const mean = deltas.reduce((a, b) => a + b, 0) / deltas.length;
    if (mean < 1.5) continue;
    const variance = deltas.reduce((a, b) => a + (b - mean) ** 2, 0) / deltas.length;
    const stdDev = Math.sqrt(variance);
    const cv = stdDev / mean;
    if (cv <= 0.18) {
      alerts.push({
        id: `beacon-${flow.dstIp}-${flow.dstPort}`,
        severity: "high",
        category: "Beaconing",
        title: `Periodic beaconing pattern to ${flow.dstIp}:${flow.dstPort}`,
        titleBn: `${flow.dstIp}:${flow.dstPort}-এ নিয়মিত বিরতিতে Beaconing প্যাটার্ন`,
        description: `${flow.srcIp} contacted ${flow.dstIp}:${flow.dstPort} ${flow.timestamps.length} times at a regular ~${mean.toFixed(1)}s interval (jitter CV=${(cv * 100).toFixed(1)}%).`,
        descriptionBn: `${flow.srcIp} থেকে ${flow.dstIp}:${flow.dstPort}-এ প্রতি ~${mean.toFixed(1)} সেকেন্ড পরপর ${flow.timestamps.length} বার সংযোগ হয়েছে (jitter ${(cv * 100).toFixed(1)}%)।`,
        evidence: `${flow.srcIp} -> ${flow.dstIp}:${flow.dstPort} (${flow.timestamps.length} pulses, avg ${mean.toFixed(2)}s)`,
        recordIds: flow.ids.slice(0, 20),
      });
    }
  }

  // 5. Port scan heuristic
  for (const scan of synScanMap.values()) {
    if (scan.ports.size >= 8) {
      alerts.push({
        id: `port-scan-${scan.srcIp}-${scan.dstIp}`,
        severity: "medium",
        category: "Port Scan",
        title: `Possible TCP SYN port scan from ${scan.srcIp}`,
        titleBn: `${scan.srcIp} থেকে সম্ভাব্য TCP SYN পোর্ট স্ক্যান`,
        description: `Single source sent SYN probes to ${scan.ports.size} distinct destination ports on ${scan.dstIp}.`,
        descriptionBn: `একটি সোর্স আইপি থেকে ${scan.dstIp}-এর ${scan.ports.size}টি ভিন্ন পোর্টে SYN প্রোব পাঠানো হয়েছে।`,
        evidence: `Ports: ${Array.from(scan.ports).slice(0, 10).join(", ")}`,
        recordIds: scan.ids.slice(0, 20),
      });
    }
  }

  // 6. Cleartext HTTP warning
  if (cleartextHttpIds.length > 0) {
    alerts.push({
      id: "cleartext-http",
      severity: "low",
      category: "Encryption",
      title: `Unencrypted HTTP traffic detected (${cleartextHttpIds.length} request(s))`,
      titleBn: `এনক্রিপশনবিহীন HTTP ট্রাফিক শনাক্ত হয়েছে (${cleartextHttpIds.length}টি রিকোয়েস্ট)`,
      description: "Plaintext HTTP requests can be read or modified on untrusted networks. Prefer HTTPS/TLS.",
      descriptionBn: "Plaintext HTTP ট্রাফিক নেটওয়ার্কে অন্যরা দেখতে বা বদলাতে পারে। HTTPS/TLS ব্যবহার করুন।",
      evidence: `Packet IDs: #${cleartextHttpIds.slice(0, 8).join(", #")}`,
      recordIds: cleartextHttpIds.slice(0, 20),
    });
  }

  const durationSec = packets.length > 1 ? Math.max(0, maxTs - minTs) : 0;
  const protocols = Array.from(protoMap.values())
    .sort((a, b) => b.count - a.count)
    .map((p) => ({
      ...p,
      percent: packets.length ? Number(((p.count / packets.length) * 100).toFixed(1)) : 0,
    }));

  const topTalkers = Array.from(talkerMap.values())
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, 12);

  const topPorts = Array.from(portMap.values())
    .sort((a, b) => b.count - a.count)
    .slice(0, 12);

  const dnsQueries = Array.from(dnsMap.values()).sort((a, b) => b.count - a.count);
  const hosts = Array.from(hostMap.values()).sort((a, b) => b.bytes - a.bytes);

  const severityOrder = { high: 0, medium: 1, low: 2 };
  alerts.sort((a, b) => (severityOrder[a.severity] ?? 3) - (severityOrder[b.severity] ?? 3));

  return {
    format: parsed.format,
    meta: {
      version: parsed.version,
      linkType: parsed.linkType,
      snaplen: parsed.snaplen,
    },
    summary: {
      totalRecords: packets.length,
      totalBytes,
      durationSec: Number(durationSec.toFixed(2)),
      avgBytesPerSec: durationSec > 0 ? Math.round(totalBytes / durationSec) : totalBytes,
      uniqueIps: talkerMap.size,
      uniqueHosts: new Set([...hosts.map((h) => h.host), ...dnsQueries.map((d) => d.domain)]).size,
      highAlerts: alerts.filter((a) => a.severity === "high").length,
      mediumAlerts: alerts.filter((a) => a.severity === "medium").length,
      lowAlerts: alerts.filter((a) => a.severity === "low").length,
    },
    protocols,
    topTalkers,
    topPorts,
    dnsQueries,
    hosts,
    timeline: buildTimeline(packets, 24),
    alerts,
    records: packets,
  };
}

function analyzeHarRecords(parsed) {
  const entries = parsed.entries || [];
  let totalBytes = 0;
  let minTs = Infinity;
  let maxTs = -Infinity;

  const mimeMap = new Map();
  const hostMap = new Map();
  const portMap = new Map();

  const cleartextIds = [];
  const credHits = [];
  const errorEntries = [];
  const slowEntries = [];
  const trackerHosts = new Set();
  const trackerIds = [];

  for (const e of entries) {
    totalBytes += e.length || 0;
    if (e.timestamp < minTs) minTs = e.timestamp;
    if (e.timestamp > maxTs) maxTs = e.timestamp;

    // Group protocol/MIME breakdown
    const bucket = e.mimeType.includes("json")
      ? "JSON API"
      : e.mimeType.includes("javascript")
      ? "JavaScript"
      : e.mimeType.includes("html")
      ? "HTML"
      : e.mimeType.includes("css")
      ? "CSS"
      : e.mimeType.startsWith("image/")
      ? "Image"
      : e.protocol;

    const m = mimeMap.get(bucket) || { name: bucket, count: 0, bytes: 0 };
    m.count += 1;
    m.bytes += e.length || 0;
    mimeMap.set(bucket, m);

    const h = hostMap.get(e.host) || {
      host: e.host,
      protocol: e.protocol,
      count: 0,
      bytes: 0,
      totalTimeMs: 0,
      errors: 0,
      isThirdParty: e.isThirdParty,
    };
    h.count += 1;
    h.bytes += e.length || 0;
    h.totalTimeMs += e.timeMs || 0;
    if (e.status >= 400 || e.status === 0) h.errors += 1;
    hostMap.set(e.host, h);

    const pe = portMap.get(e.port) || {
      port: e.port,
      service: WELL_KNOWN_PORTS[e.port] || e.protocol,
      count: 0,
      bytes: 0,
    };
    pe.count += 1;
    pe.bytes += e.length || 0;
    portMap.set(e.port, pe);

    if (e.isCleartext) cleartextIds.push(e.id);
    if (e.hasBasicAuth || e.hasSensitiveQuery || (e.isCleartext && e.hasSensitiveHeader)) {
      credHits.push(e);
    }
    if (e.status >= 400 || e.status === 0) errorEntries.push(e);
    if (e.timeMs >= 1200) slowEntries.push(e);
    if (e.isTracker) {
      trackerHosts.add(e.host);
      trackerIds.push(e.id);
    }
  }

  const alerts = [];

  if (credHits.length > 0) {
    alerts.push({
      id: "har-sensitive-token",
      severity: "high",
      category: "Token / Auth Exposure",
      title: `Sensitive token or cleartext auth in ${credHits.length} request(s)`,
      titleBn: `${credHits.length}টি রিকোয়েস্টে সংবেদনশীল টোকেন বা অসুরক্ষিত Auth`,
      description:
        "URL query parameters or cleartext HTTP requests contained tokens, API keys, or Basic Auth headers.",
      descriptionBn:
        "URL query বা অসুরক্ষিত HTTP রিকোয়েস্টে টোকেন, API key বা Basic Auth হেডার পাওয়া গেছে।",
      evidence: credHits
        .slice(0, 3)
        .map((c) => `#${c.id} ${c.method} ${c.host}${c.path}`)
        .join(" | "),
      recordIds: credHits.map((c) => c.id),
    });
  }

  if (cleartextIds.length > 0) {
    alerts.push({
      id: "har-cleartext-http",
      severity: "medium",
      category: "Mixed / Cleartext HTTP",
      title: `Unencrypted HTTP requests (${cleartextIds.length})`,
      titleBn: `এনক্রিপশনবিহীন HTTP রিকোয়েস্ট (${cleartextIds.length}টি)`,
      description: "Requests were sent over plain HTTP instead of HTTPS, risking interception or tampering.",
      descriptionBn: "HTTPS-এর বদলে plain HTTP ব্যবহার করা হয়েছে, যা ম্যান-ইন-দ্য-মিডল ঝুঁকি তৈরি করে।",
      evidence: `Request IDs: #${cleartextIds.slice(0, 8).join(", #")}`,
      recordIds: cleartextIds,
    });
  }

  if (errorEntries.length > 0) {
    const serverErrors = errorEntries.filter((e) => e.status >= 500).length;
    alerts.push({
      id: "har-http-errors",
      severity: serverErrors > 0 ? "medium" : "low",
      category: "HTTP Errors",
      title: `Failed HTTP responses: ${errorEntries.length} (${serverErrors} 5xx server error(s))`,
      titleBn: `ব্যর্থ HTTP রেসপন্স: ${errorEntries.length}টি (${serverErrors}টি 5xx সার্ভার ত্রুটি)`,
      description: "Client or server errors occurred during the recorded browser session.",
      descriptionBn: "রেকর্ড করা ব্রাউজার সেশনে 4xx/5xx এরর দেখা গেছে।",
      evidence: errorEntries
        .slice(0, 3)
        .map((e) => `#${e.id} ${e.status} ${e.host}${e.path}`)
        .join(" | "),
      recordIds: errorEntries.map((e) => e.id),
    });
  }

  if (slowEntries.length > 0) {
    alerts.push({
      id: "har-slow-endpoints",
      severity: "low",
      category: "Latency",
      title: `Slow endpoints >= 1.2s (${slowEntries.length} request(s))`,
      titleBn: `ধীরগতির এন্ডপয়েন্ট >= ১.২ সেকেন্ড (${slowEntries.length}টি)`,
      description: "High response latency can degrade user experience or indicate backend bottlenecks.",
      descriptionBn: "অতিরিক্ত লেটেন্সি ব্যাকএন্ডের ধীরগতি বা পারফরম্যান্স সমস্যার ইঙ্গিত দেয়।",
      evidence: slowEntries
        .slice(0, 3)
        .map((e) => `#${e.id} ${Math.round(e.timeMs)}ms ${e.host}${e.path}`)
        .join(" | "),
      recordIds: slowEntries.map((e) => e.id),
    });
  }

  if (trackerHosts.size > 0) {
    alerts.push({
      id: "har-third-party-trackers",
      severity: "low",
      category: "Privacy",
      title: `Third-party analytics/tracking hosts (${trackerHosts.size})`,
      titleBn: `থার্ড-পার্টি অ্যানালিটিক্স বা ট্র্যাকার হোস্ট (${trackerHosts.size}টি)`,
      description: "Observed requests to known analytics or telemetry endpoints.",
      descriptionBn: "পরিচিত অ্যানালিটিক্স বা টেলিমেট্রি হোস্টে রিকোয়েস্ট পাঠানো হয়েছে।",
      evidence: Array.from(trackerHosts).join(", "),
      recordIds: trackerIds,
    });
  }

  const durationSec = entries.length > 1 ? Math.max(0, maxTs - minTs) : 0;
  const protocols = Array.from(mimeMap.values())
    .sort((a, b) => b.count - a.count)
    .map((p) => ({
      ...p,
      percent: entries.length ? Number(((p.count / entries.length) * 100).toFixed(1)) : 0,
    }));

  const hosts = Array.from(hostMap.values())
    .map((h) => ({
      ...h,
      avgTimeMs: h.count ? Math.round(h.totalTimeMs / h.count) : 0,
    }))
    .sort((a, b) => b.bytes - a.bytes);

  const topTalkers = hosts.slice(0, 12).map((h) => ({
    address: h.host,
    packets: h.count,
    bytes: h.bytes,
    sentBytes: 0,
    recvBytes: h.bytes,
  }));

  const topPorts = Array.from(portMap.values()).sort((a, b) => b.count - a.count);

  const severityOrder = { high: 0, medium: 1, low: 2 };
  alerts.sort((a, b) => (severityOrder[a.severity] ?? 3) - (severityOrder[b.severity] ?? 3));

  return {
    format: "har",
    meta: {
      version: parsed.version,
      creator: parsed.creator,
      primaryDomain: parsed.primaryDomain,
    },
    summary: {
      totalRecords: entries.length,
      totalBytes,
      durationSec: Number(durationSec.toFixed(2)),
      avgBytesPerSec: durationSec > 0 ? Math.round(totalBytes / durationSec) : totalBytes,
      uniqueIps: new Set(entries.map((e) => e.serverIp).filter(Boolean)).size,
      uniqueHosts: hostMap.size,
      highAlerts: alerts.filter((a) => a.severity === "high").length,
      mediumAlerts: alerts.filter((a) => a.severity === "medium").length,
      lowAlerts: alerts.filter((a) => a.severity === "low").length,
    },
    protocols,
    topTalkers,
    topPorts,
    dnsQueries: [],
    hosts,
    timeline: buildTimeline(entries, 24),
    alerts,
    records: entries,
  };
}

/**
 * Analyze a parsed PCAP/PCAPNG or HAR capture object.
 */
export function analyzeCapture(parsed) {
  if (!parsed || !parsed.format) {
    throw new Error("Invalid parsed capture object.");
  }
  if (parsed.format === "har") {
    return analyzeHarRecords(parsed);
  }
  return analyzePcapRecords(parsed);
}

function csvEscape(value) {
  const str = String(value ?? "");
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportRecordsCsv(analysis) {
  if (analysis.format === "har") {
    const header = ["ID", "Timestamp", "Method", "Status", "Host", "Path", "MIME", "Bytes", "Time_ms"];
    const rows = analysis.records.map((r) =>
      [r.id, r.startedDateTime || r.timestamp, r.method, r.status, r.host, r.path, r.mimeType, r.length, r.timeMs]
        .map(csvEscape)
        .join(",")
    );
    return [header.join(","), ...rows].join("\n");
  }

  const header = ["ID", "Timestamp", "Source_IP", "Source_Port", "Dest_IP", "Dest_Port", "Protocol", "Length", "Host", "Info"];
  const rows = analysis.records.map((r) =>
    [r.id, r.timestamp.toFixed(6), r.srcIp || "", r.srcPort ?? "", r.dstIp || "", r.dstPort ?? "", r.protocol, r.length, r.host || "", r.info]
      .map(csvEscape)
      .join(",")
  );
  return [header.join(","), ...rows].join("\n");
}

export function exportReportJson(analysis, fileName = "capture") {
  const sanitized = {
    tool: "PacketLens",
    generatedAt: new Date().toISOString(),
    fileName,
    format: analysis.format,
    meta: analysis.meta,
    summary: analysis.summary,
    alerts: analysis.alerts,
    protocols: analysis.protocols,
    topTalkers: analysis.topTalkers,
    topPorts: analysis.topPorts,
    dnsQueries: analysis.dnsQueries,
    hosts: analysis.hosts,
    timeline: analysis.timeline,
  };
  return JSON.stringify(sanitized, null, 2);
}
