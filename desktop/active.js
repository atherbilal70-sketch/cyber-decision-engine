// AUTHORIZED active checks (desktop app only). Runs only for targets the user marked as
// "active scan" after confirming written permission from the owner.
// What it does — all non-destructive, low-rate, like `nmap -sT` + banner reads + a few GET requests:
//   • TCP connect check of ~30 common service ports (no SYN/UDP tricks, no brute force, no exploits)
//   • reads the greeting banner that FTP/SSH/SMTP/POP/IMAP servers send on connect
//   • tests whether the HTTPS server still accepts TLS 1.0 / 1.1
//   • a handful of GET requests for well-known accidentally-exposed files, validated by content
//     (file contents are never stored or returned — only "exposed: yes/no")
const net = require("net");
const tls = require("tls");
const https = require("https");
const http = require("http");

const PORTS = [
  [21, "FTP"], [22, "SSH"], [23, "Telnet"], [25, "SMTP"], [53, "DNS"], [80, "HTTP"], [110, "POP3"], [135, "MS-RPC"], [139, "NetBIOS"],
  [143, "IMAP"], [443, "HTTPS"], [445, "SMB"], [465, "SMTPS"], [587, "SMTP-Submission"], [993, "IMAPS"], [995, "POP3S"],
  [1433, "MS-SQL"], [1521, "Oracle DB"], [2375, "Docker API"], [3306, "MySQL"], [3389, "RDP"], [5432, "PostgreSQL"],
  [5900, "VNC"], [5985, "WinRM"], [6379, "Redis"], [8080, "HTTP-Alt"], [8443, "HTTPS-Alt"], [9200, "Elasticsearch"],
  [11211, "Memcached"], [27017, "MongoDB"]
];
const BANNER_PORTS = new Set([21, 22, 25, 110, 143, 587]);
const UA = "CyberDecisionEngine/5.0 (authorized security check)";

function probe(host, port, wantBanner) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port });
    let banner = "", done = false;
    const fin = (open) => { if (done) return; done = true; s.destroy(); resolve({ port, open, banner: banner.replace(/[^\x20-\x7e]/g, " ").trim().slice(0, 160) }); };
    s.setTimeout(2500, () => fin(!!banner || s.readyState === "open"));
    s.on("connect", () => { if (!wantBanner) fin(true); else setTimeout(() => fin(true), 2500); });
    s.on("data", (d) => { banner += d.toString("latin1"); if (banner.includes("\n")) fin(true); });
    s.on("error", () => fin(false));
  });
}

async function scanPorts(host) {
  const out = [], q = [...PORTS];
  const worker = async () => { while (q.length) { const [p, name] = q.shift(); const r = await probe(host, p, BANNER_PORTS.has(p)); if (r.open) out.push({ ...r, name }); } };
  await Promise.all(Array.from({ length: 6 }, worker));
  return out.sort((a, b) => a.port - b.port);
}

function legacyTLS(host) {
  // Electron ships BoringSSL (no "@SECLEVEL" syntax); Node ships OpenSSL — try both, never let this test break the scan
  const attempt = (v, ciphers) => new Promise((resolve) => {
    let s;
    try {
      s = tls.connect({ host, port: 443, servername: net.isIP(host) ? undefined : host, minVersion: v, maxVersion: v, ...(ciphers ? { ciphers } : {}), rejectUnauthorized: false, timeout: 6000 },
        () => { const p = s.getProtocol(); s.end(); resolve(p === v); });
    } catch (e) { resolve(undefined); return; }
    s.on("timeout", () => { s.destroy(); resolve(null); });
    s.on("error", (e) => resolve(/NO_PROTOCOLS_AVAILABLE|unsupported|INVALID_COMMAND/i.test(e.code + e.message) ? undefined : /ECONNREFUSED|EHOSTUNREACH|ENOTFOUND/.test(e.code) ? null : false));
  });
  const tryV = async (v) => { let r = await attempt(v, "DEFAULT:@SECLEVEL=0"); if (r === undefined) r = await attempt(v, null); return r === undefined ? null : r; };
  return Promise.all([tryV("TLSv1"), tryV("TLSv1.1")]).then(([a, b]) => ({ tls10: a, tls11: b }));
}

function getBody(url, max = 65536) {
  return new Promise((resolve) => {
    const lib = url.startsWith("https:") ? https : http;
    const req = lib.get(url, { headers: { "user-agent": UA }, rejectUnauthorized: false, timeout: 8000 }, (res) => {
      let b = Buffer.alloc(0);
      res.on("data", (c) => { if (b.length < max) b = Buffer.concat([b, c]); });
      res.on("end", () => resolve({ status: res.statusCode, type: String(res.headers["content-type"] || ""), body: b }));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", () => resolve({ status: 0, type: "", body: Buffer.alloc(0) }));
  });
}

// Content checks avoid "soft 404" false positives. Contents are discarded after the check.
const EXPOSURES = [
  ["git", "/.git/HEAD", (r) => r.status === 200 && /^ref: refs\//.test(r.body.toString("utf8"))],
  ["env", "/.env", (r) => r.status === 200 && !/html/i.test(r.type) && /^[A-Z][A-Z0-9_]{2,}=/m.test(r.body.toString("utf8")) && /(DB_|APP_|SECRET|PASSWORD|API_?KEY|TOKEN)/.test(r.body.toString("utf8"))],
  ["status", "/server-status", (r) => r.status === 200 && /Apache Server Status/i.test(r.body.toString("utf8"))],
  ["phpinfo", "/phpinfo.php", (r) => r.status === 200 && /phpinfo\(\)|<title>PHP \d/i.test(r.body.toString("utf8"))],
  ["dsstore", "/.DS_Store", (r) => r.status === 200 && r.body.slice(4, 8).toString("latin1") === "Bud1"],
  ["wpusers", "/wp-json/wp/v2/users", (r) => r.status === 200 && /json/i.test(r.type) && /"slug"\s*:/.test(r.body.toString("utf8"))]
];
async function exposures(base) {
  const out = [];
  for (const [k, path, test] of EXPOSURES) { const r = await getBody(base + path); if (test(r)) out.push(k); }
  return out;
}

// Extract product + version from banners and HTTP headers
const VER = [
  [/OpenSSH[_-](\d+\.\d+(?:\.\d+)?)(p\d+)?/i, "openssh"], [/Apache\/(\d+\.\d+\.\d+)/i, "apache"], [/nginx\/(\d+\.\d+\.\d+)/i, "nginx"],
  [/Microsoft-IIS\/(\d+\.\d+)/i, "iis"], [/PHP\/(\d+\.\d+\.\d+)/i, "php"], [/vsFTPd (\d+\.\d+\.\d+)/i, "vsftpd"],
  [/ProFTPD (\d+\.\d+\.\d+[a-z]?)/i, "proftpd"], [/Exim (\d+\.\d+)/i, "exim"], [/OpenSSL\/(\d+\.\d+\.\d+[a-z]?)/i, "openssl"]
];
function versions(texts) {
  const out = new Map();
  for (const t of texts) for (const [re, prod] of VER) { const m = String(t || "").match(re); if (m && !out.has(prod)) out.set(prod, { product: prod, version: m[1], update: m[2] || null, seen: m[0] }); }
  return [...out.values()];
}

async function activeScan(domain, httpsHeaders, baseUrl, httpHeaders) {
  const [ports, legacy] = await Promise.all([scanPorts(domain), legacyTLS(domain)]);
  const exp = baseUrl ? await exposures(baseUrl.replace(/\/$/, "")) : [];
  const H = [httpsHeaders || {}, httpHeaders || {}];
  const texts = ports.map((p) => p.banner).concat(H.flatMap((h) => [h.server, h["x-powered-by"]]));
  return { ports, legacy, exposures: exp, software: versions(texts) };
}

module.exports = { activeScan, versions };
