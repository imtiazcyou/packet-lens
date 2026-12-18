import {
  parsePcap,
  parseHar,
  analyzeCapture,
  formatHexDump,
  exportRecordsCsv,
  exportReportJson,
  generateNormalWebPcap,
  generateSuspiciousBeaconPcap,
  generateSampleHar,
} from "./src/index.mjs";

const PROTO_COLORS = [
  "#14B8A6", // teal
  "#C5A059", // brass gold
  "#D97706", // warm amber
  "#DC2626", // crimson
  "#0F766E", // deep forest teal
  "#64748B", // slate
  "#84CC16", // olive green
  "#EA580C", // burnt orange
];

const I18N = {
  en: {
    brandSub: "Zero-Install Browser PCAP & HAR Analyzer",
    localOnly: "100% Local · No Upload",
    ethicsTitle: "Defensive & Educational Use Only:",
    ethicsBody:
      "All .pcap, .pcapng, and .har files are parsed strictly inside your browser memory and never leave your device. Analyze only captures from networks or systems you own or are explicitly authorized to inspect.",
    dropTitle: "Drop a .pcap, .pcapng, or .har file here",
    dropSub: "Or click to browse from your computer — processed offline in milliseconds",
    samplesKicker: "INSTANT 1-CLICK SAMPLES",
    samplesDesc: "Try PacketLens immediately with genuine Wireshark-compatible binary captures and a browser HAR trace:",
    sampleBeacon: "Suspicious C2 Beacon (.pcap)",
    sampleNormal: "Normal Web & DNS (.pcap)",
    sampleHar: "Browser API Trace (.har)",
    downloadSamples: "Download raw files:",
    exportJson: "Export JSON Report",
    exportCsv: "Export CSV Table",
    timelineTitle: "Traffic Timeline",
    protocolTitle: "Protocol Breakdown",
    alertsTitle: "Defensive Security Alerts",
    clearFilter: "Clear alert filter",
    talkersTitle: "Top Talkers & Destination Ports",
    tabTalkers: "Talkers",
    tabPorts: "Ports",
    hostsTitle: "DNS Queries & TLS / HTTP Hosts",
    tabHosts: "Hosts / SNI",
    tabDns: "DNS Queries",
    recordsTitle: "Packet & Request Explorer",
    inspectorTitle: "Packet / Request Inspector",
    kpiPackets: "Records",
    kpiBytes: "Total Volume",
    kpiDuration: "Duration",
    kpiThroughput: "Avg Rate",
    kpiHosts: "Unique Hosts",
    kpiAlerts: "High Alerts",
    noAlerts: "No defensive security anomalies triggered for this capture.",
    syntheticNote: "Synthetic defensive-training sample",
  },
  bn: {
    brandSub: "ইনস্টল ছাড়াই ব্রাউজার PCAP ও HAR ট্রাফিক অ্যানালাইজার",
    localOnly: "১০০% লোকাল · কোনো আপলোড নেই",
    ethicsTitle: "শুধু প্রতিরক্ষামূলক ও শিক্ষামূলক ব্যবহারের জন্য:",
    ethicsBody:
      "সব .pcap, .pcapng ও .har ফাইল সম্পূর্ণভাবে আপনার ব্রাউজারের ভেতরেই বিশ্লেষণ হয়, কোনো সার্ভারে পাঠানো হয় না। শুধুমাত্র নিজের বা অনুমোদিত নেটওয়ার্কের ক্যাপচার বিশ্লেষণ করুন।",
    dropTitle: "এখানে .pcap, .pcapng অথবা .har ফাইল ড্রপ করুন",
    dropSub: "অথবা ক্লিক করে কম্পিউটার থেকে ফাইল বেছে নিন — সম্পূর্ণ অফলাইনে বিশ্লেষণ হবে",
    samplesKicker: "১-ক্লিকে রেডি স্যাম্পল টেস্ট করুন",
    samplesDesc: "কোনো ফাইল ছাড়াই নিচের আসল Wireshark-সমর্থিত .pcap বা .har স্যাম্পল দিয়ে পরীক্ষা করুন:",
    sampleBeacon: "সন্দেহজনক C2 Beacon (.pcap)",
    sampleNormal: "স্বাভাবিক ওয়েব ও DNS (.pcap)",
    sampleHar: "ব্রাউজার API ট্রেস (.har)",
    downloadSamples: "স্যাম্পল ফাইল ডাউনলোড:",
    exportJson: "JSON রিপোর্ট ডাউনলোড",
    exportCsv: "CSV টেবিল ডাউনলোড",
    timelineTitle: "ট্রাফিক টাইমলাইন",
    protocolTitle: "প্রোটোকল বিশ্লেষণ",
    alertsTitle: "প্রতিরক্ষামূলক সিকিউরিটি অ্যালার্ট",
    clearFilter: "অ্যালার্ট ফিল্টার সরান",
    talkersTitle: "শীর্ষ টকার্স ও ডেস্টিনেশন পোর্ট",
    tabTalkers: "টকার্স",
    tabPorts: "পোর্ট",
    hostsTitle: "DNS কুয়েরি এবং TLS / HTTP হোস্ট",
    tabHosts: "হোস্ট / SNI",
    tabDns: "DNS কুয়েরি",
    recordsTitle: "প্যাকেট ও রিকোয়েস্ট এক্সপ্লোরার",
    inspectorTitle: "প্যাকেট / রিকোয়েস্ট ইনস্পেক্টর",
    kpiPackets: "মোট রেকর্ড",
    kpiBytes: "মোট ডেটা",
    kpiDuration: "সময়কাল",
    kpiThroughput: "গড় গতি",
    kpiHosts: "মোট হোস্ট",
    kpiAlerts: "উচ্চ অ্যালার্ট",
    noAlerts: "এই ক্যাপচারে কোনো সন্দেহজনক সিকিউরিটি অ্যালার্ট পাওয়া যায়নি।",
    syntheticNote: "শিক্ষামূলক সিনথেটিক ট্রেনিং স্যাম্পল",
  },
};

const state = {
  lang: "en",
  fileName: "",
  note: "",
  analysis: null,
  leftTab: "talkers",
  rightTab: "hosts",
  selectedRecordId: null,
  alertRecordFilter: null,
  activeAlertId: null,
  activeSampleKey: "beacon",
};

const $ = (id) => document.getElementById(id);

function formatBytes(bytes) {
  if (!bytes || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function applyLang() {
  const dict = I18N[state.lang];
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
  $("btnLangEn").classList.toggle("active", state.lang === "en");
  $("btnLangBn").classList.toggle("active", state.lang === "bn");
  if (state.analysis) renderAll();
}

function showError(msg) {
  const box = $("errorBox");
  if (!msg) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  box.hidden = false;
  box.textContent = msg;
}

function loadAnalysis(analysis, fileName, note = "") {
  showError("");
  state.analysis = analysis;
  state.fileName = fileName;
  state.note = note;
  state.alertRecordFilter = null;
  state.activeAlertId = null;
  state.selectedRecordId = analysis.records[0]?.id ?? null;

  $("workspace").hidden = false;
  $("searchInput").value = "";

  // Populate protocol filter
  const sel = $("protoFilter");
  const protos = Array.from(new Set(analysis.records.map((r) => r.protocol))).sort();
  sel.innerHTML =
    '<option value="ALL">All Protocols</option>' +
    protos.map((p) => `<option value="${escapeHtml(p)}">${escapeHtml(p)}</option>`).join("");

  renderAll();
}

function renderAll() {
  const a = state.analysis;
  if (!a) return;
  const dict = I18N[state.lang];

  $("captureFormatBadge").textContent = a.format.toUpperCase();
  $("captureFileName").textContent = state.fileName;
  $("captureNote").textContent = state.note ? `· ${state.note}` : "";

  // KPIs
  const kpis = [
    { label: dict.kpiPackets, value: a.summary.totalRecords.toLocaleString(), cls: "accent-teal" },
    { label: dict.kpiBytes, value: formatBytes(a.summary.totalBytes), cls: "" },
    { label: dict.kpiDuration, value: `${a.summary.durationSec}s`, cls: "" },
    { label: dict.kpiThroughput, value: `${formatBytes(a.summary.avgBytesPerSec)}/s`, cls: "accent-gold" },
    { label: dict.kpiHosts, value: String(a.summary.uniqueHosts), cls: "" },
    {
      label: dict.kpiAlerts,
      value: String(a.summary.highAlerts),
      cls: a.summary.highAlerts > 0 ? "accent-crimson" : "accent-teal",
    },
  ];
  $("kpiGrid").innerHTML = kpis
    .map(
      (k) => `<div class="kpi-card"><div class="kpi-label">${escapeHtml(k.label)}</div><div class="kpi-value ${k.cls}">${escapeHtml(k.value)}</div></div>`
    )
    .join("");

  renderTimeline(a);
  renderProtocols(a);
  renderAlerts(a);
  renderLeftTable(a);
  renderRightTable(a);
  renderRecordsTable(a);
  renderInspector(a);
}

function renderTimeline(a) {
  const buckets = a.timeline || [];
  const maxPkts = Math.max(1, ...buckets.map((b) => b.packets));
  $("timelineMeta").textContent = `${buckets.length} buckets · peak ${maxPkts} rec/bucket`;

  const W = 620;
  const H = 156;
  const padL = 12;
  const padR = 12;
  const padT = 16;
  const padB = 24;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const barSlot = plotW / Math.max(1, buckets.length);

  let barsSvg = "";
  const pts = [];
  buckets.forEach((b, i) => {
    const h = (b.packets / maxPkts) * plotH;
    const x = padL + i * barSlot + 2;
    const w = Math.max(4, barSlot - 5);
    const y = padT + plotH - h;
    const isPeak = b.packets >= maxPkts * 0.78 && b.packets > 1;
    const fill = isPeak ? "#D97706" : "#0F766E";
    barsSvg += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${Math.max(2, h).toFixed(1)}" rx="2" fill="${fill}"><title>${b.startOffsetSec}s-${b.endOffsetSec}s: ${b.packets} records (${formatBytes(b.bytes)})</title></rect>`;
    pts.push(`${(x + w / 2).toFixed(1)},${y.toFixed(1)}`);
  });

  const gridLines = [0.25, 0.5, 0.75, 1]
    .map((f) => {
      const y = (padT + plotH * (1 - f)).toFixed(1);
      return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#1E2927" stroke-width="1" />`;
    })
    .join("");

  const totalDur = a.summary.durationSec;
  $("timelineChart").innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" width="100%" height="156" role="img" aria-label="Traffic timeline chart">
      ${gridLines}
      ${barsSvg}
      <polyline fill="none" stroke="#14B8A6" stroke-width="2" points="${pts.join(" ")}" />
      <text x="${padL}" y="${H - 6}" fill="#8C9A96" font-size="10" font-family="monospace">0s</text>
      <text x="${W / 2}" y="${H - 6}" fill="#8C9A96" font-size="10" font-family="monospace" text-anchor="middle">${(totalDur / 2).toFixed(1)}s</text>
      <text x="${W - padR}" y="${H - 6}" fill="#8C9A96" font-size="10" font-family="monospace" text-anchor="end">${totalDur}s</text>
    </svg>
  `;
}

function renderProtocols(a) {
  const protos = a.protocols || [];
  $("protocolMeta").textContent = `${protos.length} protocol(s)`;
  $("protocolBar").innerHTML = protos
    .map((p, i) => {
      const col = PROTO_COLORS[i % PROTO_COLORS.length];
      return `<div style="width:${Math.max(2, p.percent)}%;background:${col}" title="${escapeHtml(p.name)}: ${p.percent}%"></div>`;
    })
    .join("");

  $("protocolList").innerHTML = protos
    .slice(0, 8)
    .map((p, i) => {
      const col = PROTO_COLORS[i % PROTO_COLORS.length];
      return `
        <div class="proto-row">
          <span class="proto-name"><span class="proto-dot" style="background:${col}"></span>${escapeHtml(p.name)}</span>
          <span class="panel-meta">${p.count} (${p.percent}%) · ${formatBytes(p.bytes)}</span>
        </div>
      `;
    })
    .join("");
}

function renderAlerts(a) {
  const dict = I18N[state.lang];
  const alerts = a.alerts || [];
  $("alertsSummary").textContent = `${alerts.length} total (${a.summary.highAlerts} high, ${a.summary.mediumAlerts} med, ${a.summary.lowAlerts} low)`;
  $("btnClearAlertFilter").hidden = !state.alertRecordFilter;

  if (alerts.length === 0) {
    $("alertsContainer").innerHTML = `<div class="clean-state">${escapeHtml(dict.noAlerts)}</div>`;
    return;
  }

  $("alertsContainer").innerHTML = alerts
    .map((al) => {
      const title = state.lang === "bn" ? al.titleBn || al.title : al.title;
      const desc = state.lang === "bn" ? al.descriptionBn || al.description : al.description;
      const activeCls = state.activeAlertId === al.id ? "active-filter" : "";
      return `
        <div class="alert-card sev-${al.severity} ${activeCls}" data-alert-id="${escapeHtml(al.id)}">
          <div class="alert-top">
            <span class="sev-pill ${al.severity}">${al.severity}</span>
            <span class="alert-title">${escapeHtml(title)}</span>
          </div>
          <div class="alert-desc">${escapeHtml(desc)}</div>
          <div class="alert-ev">${escapeHtml(al.evidence)}</div>
        </div>
      `;
    })
    .join("");

  $("alertsContainer").querySelectorAll(".alert-card").forEach((card) => {
    card.addEventListener("click", () => {
      const id = card.getAttribute("data-alert-id");
      if (state.activeAlertId === id) {
        state.activeAlertId = null;
        state.alertRecordFilter = null;
      } else {
        const al = alerts.find((x) => x.id === id);
        state.activeAlertId = id;
        state.alertRecordFilter = new Set(al?.recordIds || []);
      }
      renderAlerts(a);
      renderRecordsTable(a);
    });
  });
}

function renderLeftTable(a) {
  document.querySelectorAll("[data-left-tab]").forEach((b) => {
    b.classList.toggle("active", b.getAttribute("data-left-tab") === state.leftTab);
  });

  if (state.leftTab === "talkers") {
    const rows = (a.topTalkers || [])
      .map(
        (t) =>
          `<tr><td>${escapeHtml(t.address)}</td><td>${t.packets}</td><td>${formatBytes(t.bytes)}</td></tr>`
      )
      .join("");
    $("leftTableContainer").innerHTML = `
      <table>
        <thead><tr><th>Endpoint / IP</th><th>Records</th><th>Volume</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="3">No endpoints</td></tr>'}</tbody>
      </table>
    `;
  } else {
    const rows = (a.topPorts || [])
      .map(
        (p) =>
          `<tr><td>${p.port}</td><td>${escapeHtml(p.service)}</td><td>${p.count}</td><td>${formatBytes(p.bytes)}</td></tr>`
      )
      .join("");
    $("leftTableContainer").innerHTML = `
      <table>
        <thead><tr><th>Port</th><th>Service</th><th>Hits</th><th>Volume</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4">No port data</td></tr>'}</tbody>
      </table>
    `;
  }
}

function renderRightTable(a) {
  document.querySelectorAll("[data-right-tab]").forEach((b) => {
    b.classList.toggle("active", b.getAttribute("data-right-tab") === state.rightTab);
  });

  if (state.rightTab === "hosts") {
    const rows = (a.hosts || [])
      .map(
        (h) =>
          `<tr><td>${escapeHtml(h.host)}</td><td>${escapeHtml(h.protocol)}</td><td>${h.count}</td><td>${formatBytes(h.bytes)}</td></tr>`
      )
      .join("");
    $("rightTableContainer").innerHTML = `
      <table>
        <thead><tr><th>Host / SNI</th><th>Proto</th><th>Hits</th><th>Volume</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4">No TLS/HTTP hosts extracted</td></tr>'}</tbody>
      </table>
    `;
  } else {
    const rows = (a.dnsQueries || [])
      .map(
        (d) =>
          `<tr><td style="${d.suspicious ? "color:#F87171" : ""}">${escapeHtml(d.domain)}</td><td>${escapeHtml(d.qtype)}</td><td>${d.count}</td><td>${d.maxEntropy}</td></tr>`
      )
      .join("");
    $("rightTableContainer").innerHTML = `
      <table>
        <thead><tr><th>Domain</th><th>Type</th><th>Count</th><th>Entropy</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4">No DNS queries in this capture</td></tr>'}</tbody>
      </table>
    `;
  }
}

function renderRecordsTable(a) {
  const query = $("searchInput").value.trim().toLowerCase();
  const proto = $("protoFilter").value;

  const filtered = a.records.filter((r) => {
    if (state.alertRecordFilter && !state.alertRecordFilter.has(r.id)) return false;
    if (proto !== "ALL" && r.protocol !== proto) return false;
    if (query) {
      const hay =
        a.format === "har"
          ? `${r.id} ${r.method} ${r.status} ${r.host} ${r.path} ${r.mimeType}`.toLowerCase()
          : `${r.id} ${r.srcIp} ${r.dstIp} ${r.srcPort} ${r.dstPort} ${r.protocol} ${r.host} ${r.info}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (a.format === "har") {
    $("recordsHead").innerHTML =
      "<tr><th>#</th><th>Method</th><th>Status</th><th>Host</th><th>Time</th><th>Size</th></tr>";
  } else {
    $("recordsHead").innerHTML =
      "<tr><th>#</th><th>Source</th><th>Destination</th><th>Proto</th><th>Len</th><th>Info</th></tr>";
  }

  const displayLimit = 250;
  const shown = filtered.slice(0, displayLimit);

  $("recordsBody").innerHTML = shown
    .map((r) => {
      const sel = r.id === state.selectedRecordId ? "selected" : "";
      if (a.format === "har") {
        const statusColor = r.status >= 500 ? "#F87171" : r.status >= 400 ? "#FCD34D" : "#14B8A6";
        return `
          <tr class="${sel}" data-rec-id="${r.id}">
            <td>${r.id}</td>
            <td>${escapeHtml(r.method)}</td>
            <td style="color:${statusColor}">${r.status}</td>
            <td>${escapeHtml(r.host)}</td>
            <td>${Math.round(r.timeMs)}ms</td>
            <td>${formatBytes(r.length)}</td>
          </tr>
        `;
      }
      const src = r.srcIp ? `${r.srcIp}${r.srcPort != null ? ":" + r.srcPort : ""}` : r.srcMac || "-";
      const dst = r.dstIp ? `${r.dstIp}${r.dstPort != null ? ":" + r.dstPort : ""}` : r.dstMac || "-";
      return `
        <tr class="${sel}" data-rec-id="${r.id}">
          <td>${r.id}</td>
          <td>${escapeHtml(src)}</td>
          <td>${escapeHtml(dst)}</td>
          <td>${escapeHtml(r.protocol)}</td>
          <td>${r.length}</td>
          <td>${escapeHtml(r.info.slice(0, 64))}</td>
        </tr>
      `;
    })
    .join("");

  $("recordsFooter").textContent = `Showing ${shown.length} of ${filtered.length} matching records (${a.records.length} total)`;

  $("recordsBody").querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.selectedRecordId = Number(tr.getAttribute("data-rec-id"));
      renderRecordsTable(a);
      renderInspector(a);
    });
  });
}

function kvGroup(title, pairs) {
  const rows = pairs
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => `<div class="kv-row"><span class="kv-k">${escapeHtml(k)}</span><span class="kv-v">${escapeHtml(v)}</span></div>`)
    .join("");
  if (!rows) return "";
  return `<div class="kv-group"><div class="kv-title">${escapeHtml(title)}</div>${rows}</div>`;
}

function renderInspector(a) {
  const rec = a.records.find((r) => r.id === state.selectedRecordId) || a.records[0];
  if (!rec) {
    $("inspectorId").textContent = "";
    $("inspectorContent").innerHTML = '<div class="panel-meta">Select a record to inspect.</div>';
    return;
  }
  $("inspectorId").textContent = `Record #${rec.id}`;

  if (a.format === "har") {
    const headerEntries = Object.entries(rec.reqHeaders || {}).slice(0, 10);
    $("inspectorContent").innerHTML =
      kvGroup("HTTP Request", [
        ["Method", rec.method],
        ["URL", rec.url],
        ["Status", `${rec.status} ${rec.statusText}`],
        ["MIME", rec.mimeType],
        ["Transfer", formatBytes(rec.length)],
        ["Cleartext HTTP", rec.isCleartext ? "YES (Insecure)" : "No (HTTPS)"],
        ["Third-Party", rec.isThirdParty ? "Yes" : "First-party"],
      ]) +
      kvGroup("Timing Breakdown", [
        ["Total", `${Math.round(rec.timeMs)} ms`],
        ["DNS", `${Math.round(rec.timings.dns)} ms`],
        ["Connect", `${Math.round(rec.timings.connect)} ms`],
        ["TLS / SSL", `${Math.round(rec.timings.ssl)} ms`],
        ["Wait (TTFB)", `${Math.round(rec.timings.wait)} ms`],
        ["Receive", `${Math.round(rec.timings.receive)} ms`],
      ]) +
      (headerEntries.length ? kvGroup("Request Headers", headerEntries) : "");
    return;
  }

  let html =
    kvGroup("Frame & Network Layer", [
      ["Timestamp", new Date(rec.timestamp * 1000).toISOString()],
      ["Length", `${rec.length} bytes (captured ${rec.capturedLength})`],
      ["MAC", rec.srcMac && rec.dstMac ? `${rec.srcMac} -> ${rec.dstMac}` : null],
      ["VLAN ID", rec.vlanId],
      ["IP Version", rec.ipVersion ? `IPv${rec.ipVersion}` : null],
      ["Source IP", rec.srcIp],
      ["Dest IP", rec.dstIp],
      ["TTL / Hop", rec.ttl],
    ]) +
    kvGroup("Transport & Application", [
      ["Protocol", rec.protocol],
      ["Transport", rec.transport],
      ["Ports", rec.srcPort != null ? `${rec.srcPort} -> ${rec.dstPort}` : null],
      ["TCP Flags", rec.tcpFlags?.length ? rec.tcpFlags.join(", ") : null],
      ["Host / SNI", rec.host],
      ["Summary", rec.info],
    ]);

  if (rec.dns) {
    html += kvGroup("DNS Dissection", [
      ["Type", rec.dns.isResponse ? "Response" : "Query"],
      ["QNAME", rec.dns.queryName],
      ["QTYPE", rec.dns.queryType],
      ["RCODE", rec.dns.rcode],
      ["Answers", rec.dns.anCount],
    ]);
  }
  if (rec.tls) {
    html += kvGroup("TLS Handshake", [
      ["Message", rec.tls.handshake],
      ["Version", rec.tls.tlsVersion],
      ["SNI", rec.tls.sni || "(none)"],
    ]);
  }
  if (rec.http) {
    html += kvGroup("HTTP/1.x Dissection", [
      ["Kind", rec.http.kind],
      ["Method / Status", rec.http.method || rec.http.status],
      ["Host", rec.http.host],
      ["Path", rec.http.path],
      ["Basic Auth", rec.http.hasBasicAuth ? "YES (Cleartext!)" : "No"],
    ]);
  }

  html += `<div class="kv-group"><div class="kv-title">Hex / ASCII Preview (first 256B)</div><pre class="hex-dump">${escapeHtml(formatHexDump(rec.rawPreview))}</pre></div>`;
  $("inspectorContent").innerHTML = html;
}

function downloadBlob(content, mime, filename) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function handleFile(file) {
  if (!file) return;
  try {
    const lower = file.name.toLowerCase();
    if (lower.endsWith(".har") || lower.endsWith(".json")) {
      const text = await file.text();
      const parsed = parseHar(text);
      loadAnalysis(analyzeCapture(parsed), file.name);
    } else {
      const buf = await file.arrayBuffer();
      const parsed = parsePcap(buf);
      loadAnalysis(analyzeCapture(parsed), file.name);
    }
    state.activeSampleKey = null;
    updateSampleButtons();
  } catch (err) {
    showError(err?.message || "Failed to parse file.");
  }
}

function updateSampleButtons() {
  document.querySelectorAll(".sample-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-sample") === state.activeSampleKey);
  });
}

function loadSample(key) {
  state.activeSampleKey = key;
  updateSampleButtons();
  const dict = I18N[state.lang];
  if (key === "beacon") {
    const parsed = parsePcap(generateSuspiciousBeaconPcap());
    loadAnalysis(analyzeCapture(parsed), "suspicious-c2-beacon.pcap", dict.syntheticNote);
  } else if (key === "normal") {
    const parsed = parsePcap(generateNormalWebPcap());
    loadAnalysis(analyzeCapture(parsed), "web-dns-normal.pcap");
  } else if (key === "har") {
    const parsed = parseHar(generateSampleHar());
    loadAnalysis(analyzeCapture(parsed), "api-trace.har");
  }
}

// Event bindings
$("btnLangEn").addEventListener("click", () => {
  state.lang = "en";
  applyLang();
});
$("btnLangBn").addEventListener("click", () => {
  state.lang = "bn";
  applyLang();
});

const dropZone = $("dropZone");
const fileInput = $("fileInput");
dropZone.addEventListener("click", () => fileInput.click());
dropZone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fileInput.click();
  }
});
fileInput.addEventListener("change", () => handleFile(fileInput.files?.[0]));

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("drag-over");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("drag-over");
  handleFile(e.dataTransfer?.files?.[0]);
});

document.querySelectorAll(".sample-btn").forEach((btn) => {
  btn.addEventListener("click", () => loadSample(btn.getAttribute("data-sample")));
});

document.querySelectorAll("[data-left-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.leftTab = btn.getAttribute("data-left-tab");
    if (state.analysis) renderLeftTable(state.analysis);
  });
});

document.querySelectorAll("[data-right-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.rightTab = btn.getAttribute("data-right-tab");
    if (state.analysis) renderRightTable(state.analysis);
  });
});

$("searchInput").addEventListener("input", () => {
  if (state.analysis) renderRecordsTable(state.analysis);
});
$("protoFilter").addEventListener("change", () => {
  if (state.analysis) renderRecordsTable(state.analysis);
});
$("btnClearAlertFilter").addEventListener("click", () => {
  state.activeAlertId = null;
  state.alertRecordFilter = null;
  if (state.analysis) {
    renderAlerts(state.analysis);
    renderRecordsTable(state.analysis);
  }
});

$("btnExportJson").addEventListener("click", () => {
  if (!state.analysis) return;
  downloadBlob(
    exportReportJson(state.analysis, state.fileName),
    "application/json",
    `packetlens-${state.fileName}.json`
  );
});

$("btnExportCsv").addEventListener("click", () => {
  if (!state.analysis) return;
  downloadBlob(exportRecordsCsv(state.analysis), "text/csv", `packetlens-${state.fileName}.csv`);
});

// Boot with the defensive alert demo so visitors see live telemetry immediately
applyLang();
loadSample("beacon");
