/**
 * PacketLens — Zero-Dependency HAR (HTTP Archive 1.2) Parser
 * Extracts requests, responses, timings, MIME types, third-party domains,
 * cleartext HTTP usage, and sensitive header/query-token indicators.
 */

const SENSITIVE_QUERY_RE = /[?&](api[_-]?key|token|access_token|password|passwd|secret|auth|session)=/i;
const TRACKER_DOMAINS = [
  "google-analytics.com",
  "googletagmanager.com",
  "doubleclick.net",
  "connect.facebook.net",
  "analytics.",
  "telemetry.",
  "hotjar.com",
  "mixpanel.com",
  "segment.io",
  "adservice.",
];

function getRootDomain(hostname) {
  if (!hostname) return "";
  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  return parts.slice(-2).join(".");
}

function normalizeHeaders(headerList) {
  const map = {};
  if (!Array.isArray(headerList)) return map;
  for (const h of headerList) {
    if (h && typeof h.name === "string") {
      map[h.name.toLowerCase()] = String(h.value ?? "");
    }
  }
  return map;
}

/**
 * Parse a HAR JSON string or object.
 * @param {string | object} input
 */
export function parseHar(input) {
  let data;
  if (typeof input === "string") {
    try {
      data = JSON.parse(input);
    } catch (err) {
      throw new Error(`Invalid HAR JSON: ${err.message}`);
    }
  } else if (input && typeof input === "object") {
    data = input;
  } else {
    throw new Error("Expected HAR JSON string or object.");
  }

  const log = data.log;
  if (!log || !Array.isArray(log.entries)) {
    throw new Error("Invalid HAR structure: missing log.entries array.");
  }

  // Determine primary page domain if available
  let primaryRoot = "";
  if (Array.isArray(log.pages) && log.pages.length > 0 && log.pages[0].title) {
    try {
      primaryRoot = getRootDomain(new URL(log.pages[0].title).hostname);
    } catch {
      // ignore non-URL page title
    }
  }

  const entries = log.entries.map((entry, idx) => {
    const req = entry.request || {};
    const res = entry.response || {};
    const rawUrl = String(req.url || "");
    let scheme = "https";
    let host = "unknown";
    let path = "/";
    let port = 443;

    try {
      const u = new URL(rawUrl);
      scheme = u.protocol.replace(":", "").toLowerCase();
      host = u.hostname.toLowerCase();
      path = u.pathname + u.search;
      port = u.port ? parseInt(u.port, 10) : scheme === "http" ? 80 : 443;
    } catch {
      // fallback for relative URLs
      path = rawUrl;
    }

    if (!primaryRoot && idx === 0 && host !== "unknown") {
      primaryRoot = getRootDomain(host);
    }

    const rootDomain = getRootDomain(host);
    const isThirdParty = Boolean(primaryRoot && rootDomain && rootDomain !== primaryRoot);
    const isTracker = TRACKER_DOMAINS.some((t) => host.includes(t));

    const reqHeaders = normalizeHeaders(req.headers);
    const resHeaders = normalizeHeaders(res.headers);
    const authHeader = reqHeaders["authorization"] || "";
    const hasBasicAuth = /^basic\s+/i.test(authHeader);
    const hasSensitiveHeader =
      Boolean(authHeader) || Boolean(reqHeaders["x-api-key"]) || Boolean(reqHeaders["cookie"]);
    const hasSensitiveQuery = SENSITIVE_QUERY_RE.test(rawUrl);

    const startedMs = entry.startedDateTime ? Date.parse(entry.startedDateTime) : idx * 100;
    const timestamp = Number.isFinite(startedMs) ? startedMs / 1000 : idx * 0.1;

    const status = Number(res.status) || 0;
    const mimeRaw = String(res.content?.mimeType || resHeaders["content-type"] || "unknown");
    const mimeType = mimeRaw.split(";")[0].trim().toLowerCase() || "unknown";

    const transferBytes =
      Number(res._transferSize) > 0
        ? Number(res._transferSize)
        : Math.max(0, Number(res.bodySize) || 0) + Math.max(0, Number(res.headersSize) || 0) ||
          Math.max(0, Number(res.content?.size) || 0);

    const timeMs = Math.max(0, Number(entry.time) || 0);
    const timings = entry.timings || {};

    return {
      id: idx + 1,
      timestamp,
      startedDateTime: entry.startedDateTime || null,
      method: String(req.method || "GET").toUpperCase(),
      url: rawUrl,
      scheme,
      host,
      path,
      port,
      serverIp: entry.serverIPAddress || null,
      status,
      statusText: String(res.statusText || ""),
      mimeType,
      length: transferBytes,
      timeMs,
      timings: {
        dns: Math.max(0, Number(timings.dns) || 0),
        connect: Math.max(0, Number(timings.connect) || 0),
        ssl: Math.max(0, Number(timings.ssl) || 0),
        wait: Math.max(0, Number(timings.wait) || 0),
        receive: Math.max(0, Number(timings.receive) || 0),
      },
      protocol: scheme === "http" ? "HTTP" : "HTTPS",
      isCleartext: scheme === "http",
      isThirdParty,
      isTracker,
      hasBasicAuth,
      hasSensitiveHeader,
      hasSensitiveQuery,
      reqHeaders,
      resHeaders,
      info: `${String(req.method || "GET").toUpperCase()} ${status || "ERR"} ${host}${path.length > 72 ? path.slice(0, 69) + "..." : path}`,
    };
  });

  return {
    format: "har",
    version: log.version || "1.2",
    creator: log.creator?.name || "Browser DevTools",
    primaryDomain: primaryRoot || null,
    entries,
  };
}
