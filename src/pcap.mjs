/**
 * PacketLens — Zero-Dependency Binary PCAP & PCAPNG Parser
 * Supports classic PCAP (microsecond/nanosecond, LE/BE) and PCAPNG (SHB/IDB/EPB/SPB),
 * with Ethernet/VLAN/RawIP/Linux SLL, IPv4/IPv6/ARP, TCP/UDP/ICMP, DNS, HTTP/1.x, and TLS SNI dissection.
 */

const textDecoder = new TextDecoder("utf-8", { fatal: false });

const DNS_QTYPES = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  12: "PTR",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  65: "HTTPS",
  255: "ANY",
};

const DNS_RCODES = {
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  4: "NOTIMP",
  5: "REFUSED",
};

const HTTP_METHODS = ["GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "CONNECT "];

function formatMac(bytes, offset) {
  const parts = [];
  for (let i = 0; i < 6; i++) {
    parts.push(bytes[offset + i].toString(16).padStart(2, "0"));
  }
  return parts.join(":");
}

function formatIPv4(bytes, offset) {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function formatIPv6(bytes, offset) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(((bytes[offset + i] << 8) | bytes[offset + i + 1]).toString(16));
  }
  // Compress longest run of zeros
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === "0") {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen > 1) {
    const left = groups.slice(0, bestStart).join(":");
    const right = groups.slice(bestStart + bestLen).join(":");
    return `${left}::${right}`;
  }
  return groups.join(":");
}

function decodeDnsName(bytes, baseOffset, startOffset, maxLen) {
  const labels = [];
  let pos = startOffset;
  let jumped = false;
  let nextOffset = startOffset;
  let hops = 0;
  const limit = baseOffset + maxLen;

  while (pos < limit && hops < 32) {
    const len = bytes[pos];
    if (len === 0) {
      if (!jumped) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= limit) break;
      const ptr = ((len & 0x3f) << 8) | bytes[pos + 1];
      if (!jumped) nextOffset = pos + 2;
      pos = baseOffset + ptr;
      jumped = true;
      hops++;
      continue;
    }
    pos++;
    if (pos + len > limit) break;
    labels.push(textDecoder.decode(bytes.subarray(pos, pos + len)));
    pos += len;
    if (!jumped) nextOffset = pos;
  }

  return { name: labels.join("."), nextOffset };
}

export function parseDnsPayload(bytes, offset, length) {
  if (length < 12 || offset + length > bytes.length) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, length);
  const id = view.getUint16(0, false);
  const flags = view.getUint16(2, false);
  const qdCount = view.getUint16(4, false);
  const anCount = view.getUint16(6, false);

  if (qdCount === 0 && anCount === 0) return null;
  if (qdCount > 32) return null;

  const isResponse = (flags & 0x8000) !== 0;
  const rcodeNum = flags & 0x000f;
  const rcode = DNS_RCODES[rcodeNum] || `RCODE_${rcodeNum}`;

  const questions = [];
  let cursor = offset + 12;
  const end = offset + length;

  for (let i = 0; i < qdCount && cursor < end; i++) {
    const { name, nextOffset } = decodeDnsName(bytes, offset, cursor, length);
    cursor = nextOffset;
    if (cursor + 4 > end) break;
    const qtypeNum = (bytes[cursor] << 8) | bytes[cursor + 1];
    const qclass = (bytes[cursor + 2] << 8) | bytes[cursor + 3];
    cursor += 4;
    if (name) {
      questions.push({
        name: name.toLowerCase(),
        qtype: DNS_QTYPES[qtypeNum] || `TYPE${qtypeNum}`,
        qtypeNum,
        qclass,
      });
    }
  }

  if (questions.length === 0) return null;
  return {
    id,
    isResponse,
    rcode,
    qdCount,
    anCount,
    queryName: questions[0].name,
    queryType: questions[0].qtype,
    questions,
  };
}

export function parseTlsClientHello(bytes, offset, length) {
  if (length < 43 || offset + length > bytes.length) return null;
  // TLS Record: ContentType = 0x16 (Handshake), Version 0x0300 - 0x0304
  if (bytes[offset] !== 0x16) return null;
  if (bytes[offset + 1] !== 0x03 || bytes[offset + 2] > 0x04) return null;

  const recordLen = (bytes[offset + 3] << 8) | bytes[offset + 4];
  const recordEnd = Math.min(offset + length, offset + 5 + recordLen);
  let pos = offset + 5;
  if (pos + 4 > recordEnd) return null;

  // Handshake Type = 0x01 (ClientHello)
  if (bytes[pos] !== 0x01) return null;
  const hsLen = (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3];
  pos += 4;
  const hsEnd = Math.min(recordEnd, pos + hsLen);
  if (pos + 34 > hsEnd) return null;

  const clientVerMajor = bytes[pos];
  const clientVerMinor = bytes[pos + 1];
  const tlsVersion =
    clientVerMajor === 3 && clientVerMinor === 3
      ? "TLS 1.2+"
      : clientVerMajor === 3 && clientVerMinor === 2
      ? "TLS 1.1"
      : clientVerMajor === 3 && clientVerMinor === 1
      ? "TLS 1.0"
      : `TLS ${clientVerMajor}.${clientVerMinor}`;

  // Skip version (2) + random (32)
  pos += 34;
  if (pos >= hsEnd) return null;

  // Session ID
  const sessionIdLen = bytes[pos];
  pos += 1 + sessionIdLen;
  if (pos + 2 > hsEnd) return null;

  // Cipher Suites
  const cipherSuitesLen = (bytes[pos] << 8) | bytes[pos + 1];
  pos += 2 + cipherSuitesLen;
  if (pos + 1 > hsEnd) return null;

  // Compression Methods
  const compMethodsLen = bytes[pos];
  pos += 1 + compMethodsLen;
  if (pos + 2 > hsEnd) return null;

  // Extensions
  const extTotalLen = (bytes[pos] << 8) | bytes[pos + 1];
  pos += 2;
  const extEnd = Math.min(hsEnd, pos + extTotalLen);

  let sni = null;
  while (pos + 4 <= extEnd) {
    const extType = (bytes[pos] << 8) | bytes[pos + 1];
    const extLen = (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    if (pos + extLen > extEnd) break;

    if (extType === 0x0000 && extLen >= 5) {
      // Server Name Indication list
      let sniPos = pos + 2; // skip list length
      const sniEnd = pos + extLen;
      while (sniPos + 3 <= sniEnd) {
        const nameType = bytes[sniPos];
        const nameLen = (bytes[sniPos + 1] << 8) | bytes[sniPos + 2];
        sniPos += 3;
        if (sniPos + nameLen > sniEnd) break;
        if (nameType === 0x00) {
          sni = textDecoder.decode(bytes.subarray(sniPos, sniPos + nameLen)).toLowerCase();
          break;
        }
        sniPos += nameLen;
      }
    }
    pos += extLen;
  }

  return { handshake: "ClientHello", tlsVersion, sni };
}

export function parseHttpPayload(bytes, offset, length) {
  if (length < 12 || offset + length > bytes.length) return null;
  const sliceLen = Math.min(length, 2048);
  const text = textDecoder.decode(bytes.subarray(offset, offset + sliceLen));

  const isResponse = text.startsWith("HTTP/1.");
  const isRequest = !isResponse && HTTP_METHODS.some((m) => text.startsWith(m));
  if (!isRequest && !isResponse) return null;

  const headerEndIdx = text.indexOf("\r\n\r\n");
  const headerBlock = headerEndIdx >= 0 ? text.slice(0, headerEndIdx) : text;
  const lines = headerBlock.split(/\r?\n/);
  if (lines.length === 0) return null;

  const firstLine = lines[0].trim();
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(":");
    if (colon > 0) {
      const key = lines[i].slice(0, colon).trim().toLowerCase();
      const val = lines[i].slice(colon + 1).trim();
      headers[key] = val;
    }
  }

  const authHeader = headers["authorization"] || "";
  const hasBasicAuth = /^basic\s+/i.test(authHeader);
  const hasSensitiveHeader =
    Boolean(authHeader) ||
    Boolean(headers["x-api-key"]) ||
    Boolean(headers["cookie"]);

  if (isRequest) {
    const parts = firstLine.split(" ");
    const method = parts[0] || "GET";
    const path = parts[1] || "/";
    const version = parts[2] || "HTTP/1.1";
    const host = (headers["host"] || "").toLowerCase();
    const hasSensitiveQuery = /[?&](api[_-]?key|token|password|passwd|secret|auth)=/i.test(path);
    return {
      kind: "request",
      method,
      path,
      version,
      host,
      userAgent: headers["user-agent"] || "",
      headers,
      hasBasicAuth,
      hasSensitiveHeader,
      hasSensitiveQuery,
    };
  }

  const parts = firstLine.split(" ");
  const version = parts[0] || "HTTP/1.1";
  const status = parseInt(parts[1], 10) || 0;
  const statusText = parts.slice(2).join(" ");
  return {
    kind: "response",
    version,
    status,
    statusText,
    contentType: headers["content-type"] || "",
    headers,
    hasBasicAuth: false,
    hasSensitiveHeader: false,
    hasSensitiveQuery: false,
  };
}

function dissectPacket(rawBytes, linkType, index, timestampSec, origLen) {
  const len = rawBytes.length;
  const pkt = {
    id: index + 1,
    timestamp: timestampSec,
    length: origLen,
    capturedLength: len,
    linkType,
    srcMac: null,
    dstMac: null,
    vlanId: null,
    ethertype: null,
    ipVersion: null,
    srcIp: null,
    dstIp: null,
    ttl: null,
    transport: null,
    srcPort: null,
    dstPort: null,
    tcpFlags: [],
    tcpSeq: null,
    tcpAck: null,
    protocol: "OTHER",
    host: null,
    info: "",
    dns: null,
    tls: null,
    http: null,
    rawPreview: rawBytes.subarray(0, Math.min(len, 256)),
  };

  let offset = 0;
  let etherType = null;

  if (linkType === 1) {
    // Ethernet II
    if (len < 14) {
      pkt.info = "Truncated Ethernet frame";
      return pkt;
    }
    pkt.dstMac = formatMac(rawBytes, 0);
    pkt.srcMac = formatMac(rawBytes, 6);
    etherType = (rawBytes[12] << 8) | rawBytes[13];
    offset = 14;
    // 802.1Q / 802.1ad VLAN tags
    while ((etherType === 0x8100 || etherType === 0x88a8) && offset + 4 <= len) {
      pkt.vlanId = ((rawBytes[offset] & 0x0f) << 8) | rawBytes[offset + 1];
      etherType = (rawBytes[offset + 2] << 8) | rawBytes[offset + 3];
      offset += 4;
    }
    pkt.ethertype = `0x${etherType.toString(16).padStart(4, "0")}`;
  } else if (linkType === 101) {
    // Raw IP
    if (len < 1) return pkt;
    const ver = rawBytes[0] >> 4;
    etherType = ver === 4 ? 0x0800 : ver === 6 ? 0x86dd : null;
    offset = 0;
  } else if (linkType === 113) {
    // Linux SLL cooked capture
    if (len < 16) return pkt;
    etherType = (rawBytes[14] << 8) | rawBytes[15];
    offset = 16;
  } else if (linkType === 0) {
    // BSD Loopback
    if (len < 4) return pkt;
    const fam = rawBytes[0] | (rawBytes[1] << 8) | (rawBytes[2] << 16) | (rawBytes[3] << 24);
    etherType = fam === 2 ? 0x0800 : fam === 24 || fam === 28 || fam === 30 ? 0x86dd : null;
    offset = 4;
  }

  // ARP
  if (etherType === 0x0806 && offset + 28 <= len) {
    pkt.protocol = "ARP";
    const op = (rawBytes[offset + 6] << 8) | rawBytes[offset + 7];
    pkt.srcIp = formatIPv4(rawBytes, offset + 14);
    pkt.dstIp = formatIPv4(rawBytes, offset + 24);
    pkt.info = op === 1 ? `Who has ${pkt.dstIp}? Tell ${pkt.srcIp}` : `${pkt.srcIp} is at ${pkt.srcMac || "MAC"}`;
    return pkt;
  }

  let ipProto = null;
  let ipPayloadEnd = len;

  if (etherType === 0x0800 && offset + 20 <= len) {
    // IPv4
    pkt.ipVersion = 4;
    const ihl = (rawBytes[offset] & 0x0f) * 4;
    const totalLen = (rawBytes[offset + 2] << 8) | rawBytes[offset + 3];
    pkt.ttl = rawBytes[offset + 8];
    ipProto = rawBytes[offset + 9];
    pkt.srcIp = formatIPv4(rawBytes, offset + 12);
    pkt.dstIp = formatIPv4(rawBytes, offset + 16);
    if (totalLen >= ihl && offset + totalLen <= len) {
      ipPayloadEnd = offset + totalLen;
    }
    offset += ihl;
  } else if (etherType === 0x86dd && offset + 40 <= len) {
    // IPv6
    pkt.ipVersion = 6;
    const payloadLen = (rawBytes[offset + 4] << 8) | rawBytes[offset + 5];
    ipProto = rawBytes[offset + 6];
    pkt.ttl = rawBytes[offset + 7];
    pkt.srcIp = formatIPv6(rawBytes, offset + 8);
    pkt.dstIp = formatIPv6(rawBytes, offset + 24);
    offset += 40;
    if (offset + payloadLen <= len) {
      ipPayloadEnd = offset + payloadLen;
    }
  } else {
    pkt.info = `Link-layer frame (type ${pkt.ethertype || linkType})`;
    return pkt;
  }

  let appOffset = offset;
  let appLen = Math.max(0, ipPayloadEnd - offset);

  if (ipProto === 6 && offset + 20 <= len) {
    // TCP
    pkt.transport = "TCP";
    pkt.protocol = "TCP";
    pkt.srcPort = (rawBytes[offset] << 8) | rawBytes[offset + 1];
    pkt.dstPort = (rawBytes[offset + 2] << 8) | rawBytes[offset + 3];
    const view = new DataView(rawBytes.buffer, rawBytes.byteOffset + offset, 20);
    pkt.tcpSeq = view.getUint32(4, false);
    pkt.tcpAck = view.getUint32(8, false);
    const dataOffset = ((rawBytes[offset + 12] >> 4) & 0x0f) * 4;
    const flagsByte = rawBytes[offset + 13];
    const flagNames = [
      [0x01, "FIN"],
      [0x02, "SYN"],
      [0x04, "RST"],
      [0x08, "PSH"],
      [0x10, "ACK"],
      [0x20, "URG"],
    ];
    for (const [mask, name] of flagNames) {
      if (flagsByte & mask) pkt.tcpFlags.push(name);
    }
    appOffset = offset + Math.max(20, dataOffset);
    appLen = Math.max(0, ipPayloadEnd - appOffset);
    pkt.info = `${pkt.srcPort} -> ${pkt.dstPort} [${pkt.tcpFlags.join(",") || "NONE"}] Len=${appLen}`;
  } else if (ipProto === 17 && offset + 8 <= len) {
    // UDP
    pkt.transport = "UDP";
    pkt.protocol = "UDP";
    pkt.srcPort = (rawBytes[offset] << 8) | rawBytes[offset + 1];
    pkt.dstPort = (rawBytes[offset + 2] << 8) | rawBytes[offset + 3];
    const udpLen = (rawBytes[offset + 4] << 8) | rawBytes[offset + 5];
    appOffset = offset + 8;
    appLen = Math.max(0, Math.min(ipPayloadEnd - appOffset, udpLen >= 8 ? udpLen - 8 : ipPayloadEnd - appOffset));
    pkt.info = `${pkt.srcPort} -> ${pkt.dstPort} Len=${appLen}`;
  } else if (ipProto === 1 && offset + 4 <= len) {
    pkt.transport = "ICMP";
    pkt.protocol = "ICMP";
    const type = rawBytes[offset];
    const code = rawBytes[offset + 1];
    pkt.info = type === 8 ? "Echo (ping) request" : type === 0 ? "Echo (ping) reply" : `ICMP type=${type} code=${code}`;
    return pkt;
  } else if (ipProto === 58 && offset + 4 <= len) {
    pkt.transport = "ICMPv6";
    pkt.protocol = "ICMPv6";
    pkt.info = `ICMPv6 type=${rawBytes[offset]} code=${rawBytes[offset + 1]}`;
    return pkt;
  } else {
    pkt.protocol = `IP/${ipProto}`;
    pkt.info = `IPv${pkt.ipVersion} protocol ${ipProto}`;
    return pkt;
  }

  // Application-layer dissection
  if (appLen > 0 && appOffset < len) {
    // DNS
    if (pkt.srcPort === 53 || pkt.dstPort === 53 || pkt.srcPort === 5353 || pkt.dstPort === 5353) {
      let dnsOff = appOffset;
      let dnsLen = appLen;
      if (pkt.transport === "TCP" && appLen > 2) {
        dnsOff += 2;
        dnsLen -= 2;
      }
      const dns = parseDnsPayload(rawBytes, dnsOff, dnsLen);
      if (dns) {
        pkt.protocol = "DNS";
        pkt.dns = dns;
        pkt.host = dns.queryName;
        pkt.info = dns.isResponse
          ? `Response ${dns.rcode}: ${dns.queryType} ${dns.queryName} (${dns.anCount} ans)`
          : `Query: ${dns.queryType} ${dns.queryName}`;
        return pkt;
      }
    }

    // TLS ClientHello SNI
    if (pkt.transport === "TCP") {
      const tls = parseTlsClientHello(rawBytes, appOffset, appLen);
      if (tls) {
        pkt.protocol = "TLS";
        pkt.tls = tls;
        pkt.host = tls.sni;
        pkt.info = tls.sni ? `${tls.tlsVersion} ClientHello SNI=${tls.sni}` : `${tls.tlsVersion} ClientHello`;
        return pkt;
      }

      // HTTP/1.x
      const http = parseHttpPayload(rawBytes, appOffset, appLen);
      if (http) {
        pkt.protocol = "HTTP";
        pkt.http = http;
        pkt.host = http.host || null;
        pkt.info =
          http.kind === "request"
            ? `${http.method} ${http.host ? http.host : ""}${http.path}`
            : `${http.version} ${http.status} ${http.statusText}`.trim();
        return pkt;
      }
    }
  }

  // Fallback protocol label for encrypted HTTPS / common ports
  if (pkt.transport === "TCP" && (pkt.dstPort === 443 || pkt.srcPort === 443) && appLen > 0) {
    pkt.protocol = "TLS";
  } else if (pkt.transport === "UDP" && (pkt.dstPort === 443 || pkt.srcPort === 443) && appLen > 0) {
    pkt.protocol = "QUIC";
  } else if (pkt.transport === "TCP" && (pkt.dstPort === 22 || pkt.srcPort === 22)) {
    pkt.protocol = "SSH";
  }

  return pkt;
}

function parseClassicPcap(bytes, view) {
  const magic = view.getUint32(0, false);
  let littleEndian = false;
  let nano = false;

  if (magic === 0xa1b2c3d4) {
    littleEndian = false;
    nano = false;
  } else if (magic === 0xd4c3b2a1) {
    littleEndian = true;
    nano = false;
  } else if (magic === 0xa1b23c4d) {
    littleEndian = false;
    nano = true;
  } else if (magic === 0x4d3cb2a1) {
    littleEndian = true;
    nano = true;
  } else {
    throw new Error("Unrecognized PCAP magic header");
  }

  const versionMajor = view.getUint16(4, littleEndian);
  const versionMinor = view.getUint16(6, littleEndian);
  const snaplen = view.getUint32(16, littleEndian);
  const linkType = view.getUint32(20, littleEndian) & 0x0fffffff;

  const packets = [];
  let offset = 24;

  while (offset + 16 <= bytes.length) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsSub = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    const origLen = view.getUint32(offset + 12, littleEndian);
    offset += 16;

    if (offset + inclLen > bytes.length) break;
    const timestamp = tsSec + tsSub / (nano ? 1e9 : 1e6);
    const raw = bytes.subarray(offset, offset + inclLen);
    packets.push(dissectPacket(raw, linkType, packets.length, timestamp, origLen));
    offset += inclLen;
  }

  return {
    format: "pcap",
    version: `${versionMajor}.${versionMinor}`,
    snaplen,
    linkType,
    packets,
  };
}

function parsePcapng(bytes, view) {
  let offset = 0;
  let littleEndian = true;
  const interfaces = [];
  const packets = [];

  while (offset + 12 <= bytes.length) {
    const blockType = view.getUint32(offset, littleEndian);

    if (blockType === 0x0a0d0d0a) {
      // Section Header Block: determine endianness from byte-order magic at offset + 8
      if (offset + 28 > bytes.length) break;
      const bomLE = view.getUint32(offset + 8, true);
      littleEndian = bomLE === 0x1a2b3c4d;
      const blockLen = view.getUint32(offset + 4, littleEndian);
      if (blockLen < 28 || offset + blockLen > bytes.length) break;
      offset += blockLen;
      continue;
    }

    const blockLen = view.getUint32(offset + 4, littleEndian);
    if (blockLen < 12 || offset + blockLen > bytes.length) break;

    if (blockType === 0x00000001) {
      // Interface Description Block
      const linkType = view.getUint16(offset + 8, littleEndian);
      const snaplen = view.getUint32(offset + 12, littleEndian);
      let tsResol = 1e6; // default 10^-6
      // Parse options for if_tsresol (code 9)
      let optOff = offset + 16;
      const optEnd = offset + blockLen - 4;
      while (optOff + 4 <= optEnd) {
        const optCode = view.getUint16(optOff, littleEndian);
        const optLen = view.getUint16(optOff + 2, littleEndian);
        optOff += 4;
        if (optCode === 0) break;
        if (optCode === 9 && optLen >= 1 && optOff < optEnd) {
          const val = bytes[optOff];
          if ((val & 0x80) === 0) {
            tsResol = Math.pow(10, val);
          } else {
            tsResol = Math.pow(2, val & 0x7f);
          }
        }
        optOff += Math.ceil(optLen / 4) * 4;
      }
      interfaces.push({ linkType, snaplen, tsResol });
    } else if (blockType === 0x00000006) {
      // Enhanced Packet Block
      if (blockLen >= 32) {
        const ifaceId = view.getUint32(offset + 8, littleEndian);
        const tsHigh = view.getUint32(offset + 12, littleEndian);
        const tsLow = view.getUint32(offset + 16, littleEndian);
        const capLen = view.getUint32(offset + 20, littleEndian);
        const origLen = view.getUint32(offset + 24, littleEndian);
        const iface = interfaces[ifaceId] || { linkType: 1, tsResol: 1e6 };
        const tsTicks = tsHigh * 4294967296 + tsLow;
        const timestamp = tsTicks / iface.tsResol;
        const dataStart = offset + 28;
        if (dataStart + capLen <= offset + blockLen - 4) {
          const raw = bytes.subarray(dataStart, dataStart + capLen);
          packets.push(dissectPacket(raw, iface.linkType, packets.length, timestamp, origLen));
        }
      }
    } else if (blockType === 0x00000003) {
      // Simple Packet Block
      if (blockLen >= 16) {
        const origLen = view.getUint32(offset + 8, littleEndian);
        const capLen = Math.min(origLen, blockLen - 16);
        const iface = interfaces[0] || { linkType: 1, tsResol: 1e6 };
        const raw = bytes.subarray(offset + 12, offset + 12 + capLen);
        packets.push(dissectPacket(raw, iface.linkType, packets.length, 0, origLen));
      }
    }

    offset += blockLen;
  }

  return {
    format: "pcapng",
    version: "1.0",
    snaplen: interfaces[0]?.snaplen || 65535,
    linkType: interfaces[0]?.linkType ?? 1,
    packets,
  };
}

/**
 * Parse a PCAP or PCAPNG ArrayBuffer / Uint8Array.
 * @param {ArrayBuffer | Uint8Array} input
 */
export function parsePcap(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.length < 24) {
    throw new Error("File is too small to be a valid PCAP or PCAPNG capture.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magicBE = view.getUint32(0, false);

  if (magicBE === 0x0a0d0d0a) {
    return parsePcapng(bytes, view);
  }
  if (
    magicBE === 0xa1b2c3d4 ||
    magicBE === 0xd4c3b2a1 ||
    magicBE === 0xa1b23c4d ||
    magicBE === 0x4d3cb2a1
  ) {
    return parseClassicPcap(bytes, view);
  }

  throw new Error(
    `Unsupported capture format (magic 0x${magicBE.toString(16).padStart(8, "0")}). Expected .pcap or .pcapng.`
  );
}

/**
 * Render a Hex + ASCII dump of a Uint8Array for the packet detail inspector.
 */
export function formatHexDump(bytes, maxBytes = 256) {
  if (!bytes || bytes.length === 0) return "";
  const limit = Math.min(bytes.length, maxBytes);
  const lines = [];
  for (let i = 0; i < limit; i += 16) {
    const addr = i.toString(16).padStart(4, "0");
    const hexParts = [];
    let ascii = "";
    for (let j = 0; j < 16; j++) {
      if (i + j < limit) {
        const b = bytes[i + j];
        hexParts.push(b.toString(16).padStart(2, "0"));
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
      } else {
        hexParts.push("  ");
        ascii += " ";
      }
    }
    const leftHex = hexParts.slice(0, 8).join(" ");
    const rightHex = hexParts.slice(8).join(" ");
    lines.push(`${addr}  ${leftHex}  ${rightHex}  |${ascii}|`);
  }
  if (bytes.length > maxBytes) {
    lines.push(`... (${bytes.length - maxBytes} more bytes truncated in preview)`);
  }
  return lines.join("\n");
}
