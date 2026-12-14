// Threat-intelligence lookups (desktop app). Only public identifiers are sent out:
// CVE IDs (FIRST EPSS), product+version (NIST NVD) and a domain name (crt.sh certificate logs).
// Nothing about the company's hosts, IPs or findings is sent anywhere.
const fs = require("fs");
const path = require("path");
const dns = require("dns").promises;

const UA = { "user-agent": "CyberDecisionEngine/5.0 (+https://github.com/atherbilal70-sketch/cyber-decision-engine)" };
let DIR = null;
const setDir = (d) => { DIR = d; try { fs.mkdirSync(d, { recursive: true }); } catch {} };
const cacheGet = (n, maxAgeMs) => { try { const f = path.join(DIR, n); const st = fs.statSync(f); if (Date.now() - st.mtimeMs < maxAgeMs) return JSON.parse(fs.readFileSync(f, "utf8")); } catch {} return null; };
const cachePut = (n, v) => { try { fs.writeFileSync(path.join(DIR, n), JSON.stringify(v)); } catch {} };
const getJSON = async (url, ms = 25000) => { const r = await fetch(url, { headers: UA, signal: AbortSignal.timeout(ms) }); if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); };

// ---- CISA Known Exploited Vulnerabilities (cached 24h) ----
let KEV = null;
async function kev() {
  if (KEV) return KEV;
  let raw = cacheGet("kev.json", 864e5);
  if (!raw) {
    try { raw = await getJSON("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 40000); cachePut("kev.json", raw); }
    catch (e) { raw = cacheGet("kev.json", 3650 * 864e5); if (!raw) throw e; }
  }
  KEV = { at: raw.dateReleased || null, count: raw.vulnerabilities.length, map: new Map(raw.vulnerabilities.map((v) => [v.cveID, v])) };
  return KEV;
}

// ---- FIRST EPSS (batched, cached 24h per CVE) ----
async function epss(cves) {
  const cache = cacheGet("epss.json", 3650 * 864e5) || {};
  const day = new Date().toISOString().slice(0, 10), out = {}, need = [];
  for (const c of cves) { const h = cache[c]; if (h && h.d === day) out[c] = h; else need.push(c); }
  for (let i = 0; i < need.length; i += 80) {
    const batch = need.slice(i, i + 80);
    try {
      const j = await getJSON("https://api.first.org/data/v1/epss?cve=" + batch.join(","));
      for (const r of j.data || []) { const v = { p: +r.epss, pct: +r.percentile, d: day }; out[r.cve] = v; cache[r.cve] = v; }
    } catch {}
  }
  cachePut("epss.json", cache);
  return out;
}

async function enrich(cves) {
  const list = [...new Set((cves || []).filter((c) => /^CVE-\d{4}-\d{4,7}$/.test(c)))].slice(0, 3000);
  const k = await kev().catch(() => null), e = await epss(list);
  const kv = {};
  if (k) for (const c of list) { const v = k.map.get(c); if (v) kv[c] = { name: v.vulnerabilityName, ransom: v.knownRansomwareCampaignUse === "Known", due: v.dueDate, added: v.dateAdded, action: v.requiredAction }; }
  return { ok: true, kev: kv, epss: e, kevCount: k ? k.count : 0, kevDate: k ? k.at : null, at: new Date().toISOString() };
}

// ---- NVD: known CVEs for a detected product version (rate-limited, cached 7 days) ----
const CPE = { openssh: "openbsd:openssh", apache: "apache:http_server", nginx: "f5:nginx", iis: "microsoft:internet_information_services",
  php: "php:php", vsftpd: "beasts:vsftpd", proftpd: "proftpd:proftpd", exim: "exim:exim", openssl: "openssl:openssl" };
let nvdLast = 0;
async function nvd(product, version, update) {
  const vp = CPE[product]; if (!vp || !/^[\w.\-]+$/.test(version)) return { ok: false, error: "unsupported" };
  const cpe = `cpe:2.3:a:${vp}:${version}${update ? ":" + update.toLowerCase() : ""}`;
  const key = "nvd-" + cpe.replace(/[^\w.\-]/g, "_") + ".json";
  const hit = cacheGet(key, 7 * 864e5); if (hit) return hit;
  const wait = 6500 - (Date.now() - nvdLast); if (wait > 0) await new Promise((r) => setTimeout(r, wait)); // NVD public limit: 5 requests / 30 s
  nvdLast = Date.now();
  const j = await getJSON("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=200&virtualMatchString=" + encodeURIComponent(cpe), 40000);
  const k = await kev().catch(() => null);
  const list = (j.vulnerabilities || []).map(({ cve }) => {
    const m = cve.metrics || {}, s = (m.cvssMetricV31 || m.cvssMetricV30 || m.cvssMetricV2 || [])[0];
    return { id: cve.id, cvss: s ? s.cvssData.baseScore : null, kev: !!(k && k.map.has(cve.id)), d: ((cve.descriptions || []).find((x) => x.lang === "en") || {}).value?.slice(0, 220) || "" };
  }).sort((a, b) => (b.kev - a.kev) || ((b.cvss || 0) - (a.cvss || 0)));
  const out = { ok: true, cpe, total: j.totalResults || list.length, top: list.slice(0, 12), kevCount: list.filter((x) => x.kev).length, maxCvss: list.reduce((a, x) => Math.max(a, x.cvss || 0), 0) };
  cachePut(key, out);
  return out;
}

// ---- Attack surface: subdomains from public Certificate Transparency logs ----
async function subdomains(domain) {
  const d = String(domain || "").toLowerCase().replace(/^www\./, "");
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d)) return { ok: false, error: "invalid_domain" };
  const url = `https://crt.sh/?q=${encodeURIComponent("%." + d)}&output=json&exclude=expired`;
  let j; try { j = await getJSON(url, 45000); } catch { await new Promise((r) => setTimeout(r, 3000)); j = await getJSON(url, 60000); } // crt.sh is often busy
  const names = new Set();
  for (const r of j) for (const n of String(r.name_value || "").split(/\s+/)) { const x = n.toLowerCase().replace(/^\*\./, ""); if (x.endsWith("." + d) || x === d) names.add(x); }
  const list = [...names].sort().slice(0, 300), out = [];
  const q = [...list];
  await Promise.all(Array.from({ length: 10 }, async () => { while (q.length) { const n = q.shift(); let ips = []; try { ips = await dns.resolve4(n); } catch {} out.push({ name: n, ips: ips.slice(0, 4), live: ips.length > 0 }); } }));
  return { ok: true, domain: d, total: out.length, list: out.sort((a, b) => (b.live - a.live) || a.name.localeCompare(b.name)) };
}

// ---- v6.1 SOAR: recent CISA KEV entries as a threat-intel feed (only the public catalogue is downloaded) ----
async function feed(days) {
  const k = await kev(), d = Math.max(1, Math.min(365, +days || 30));
  const cut = new Date(Date.now() - d * 864e5).toISOString().slice(0, 10);
  const items = [...k.map.values()].filter((v) => String(v.dateAdded || "") >= cut).slice(0, 400);
  const e = await epss(items.map((v) => v.cveID)).catch(() => ({}));
  return { ok: true, at: k.at, items, epss: e };
}

module.exports = { setDir, enrich, nvd, subdomains, kev, feed };
