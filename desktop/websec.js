// Deep web/DNS/TLS security checks (desktop app). All PASSIVE except the authorized active parts
// that already require the written-authorization flag. Only public identifiers leave the device.
const https = require("https");
const dns = require("dns").promises;
const tls = require("tls");
const net = require("net");
const fs = require("fs");
const path = require("path");

const UA = { "user-agent": "CyberDecisionEngine/6.0 (+https://github.com/atherbilal70-sketch/cyber-decision-engine)" };
let DIR = null;
const setDir = (d) => { DIR = d; };
const cacheGet = (n, maxAge) => { try { const f = path.join(DIR, n); if (Date.now() - fs.statSync(f).mtimeMs < maxAge) return JSON.parse(fs.readFileSync(f, "utf8")); } catch {} return null; };
const cachePut = (n, v) => { try { fs.writeFileSync(path.join(DIR, n), JSON.stringify(v)); } catch {} };

function get(url, { max = 400000, timeout = 10000 } = {}) {
  return new Promise((resolve) => {
    const req = https.get(url, { headers: { ...UA, accept: "text/html,*/*" }, rejectUnauthorized: false, timeout }, (res) => {
      let b = ""; res.setEncoding("utf8");
      res.on("data", (c) => { if (b.length < max) b += c; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: b, url }));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", (e) => resolve({ status: 0, error: e.code || e.message, headers: {}, body: "" }));
  });
}
const doh = async (name, type) => { try { const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(12000) }); return r.json(); } catch { return null; } };

/* ---------- Vulnerable JavaScript libraries (retire.js database, cached 7 days) ---------- */
let RETIRE = null;
async function retireDB() {
  if (RETIRE) return RETIRE;
  let raw = cacheGet("retire.json", 7 * 864e5);
  if (!raw) {
    try { const r = await fetch("https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-master.json", { headers: UA, signal: AbortSignal.timeout(25000) }); raw = await r.json(); cachePut("retire.json", raw); }
    catch { raw = cacheGet("retire.json", 3650 * 864e5) || require("./retire-fallback.json"); }
  }
  RETIRE = raw; return raw;
}
const cmpVer = (a, b) => { const pa = String(a).split(/[.\-]/).map(Number), pb = String(b).split(/[.\-]/).map(Number); for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x < y ? -1 : 1; } return 0; };
function detectLibs(html, scriptUrls) {
  const found = new Map(), hay = [html, ...scriptUrls.map(u => u + "\n")].join("\n");
  const pats = [
    [/jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/ig, "jquery"], [/jquery\.fn\.jquery\s*=\s*["'](\d+\.\d+(?:\.\d+)?)/ig, "jquery"],
    [/bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)/ig, "bootstrap"], [/angular[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/ig, "angularjs"],
    [/react(?:-dom)?[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/ig, "react"], [/vue[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/ig, "vue"],
    [/lodash[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/ig, "lodash"], [/moment[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/ig, "moment.js"],
    [/dojo[.-]?(\d+\.\d+(?:\.\d+)?)/ig, "dojo"], [/handlebars[.-]?(\d+\.\d+(?:\.\d+)?)/ig, "handlebars"],
    [/d3[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/ig, "d3"], [/ember[.-]?(\d+\.\d+(?:\.\d+)?)/ig, "ember"]
  ];
  for (const [re, lib] of pats) { let m; while ((m = re.exec(hay))) { const v = m[1]; const k = lib + "@" + v; if (!found.has(k)) found.set(k, { lib, version: v }); } }
  return [...found.values()];
}
async function vulnLibs(html, scriptUrls) {
  const db = await retireDB().catch(() => null); if (!db) return [];
  const libs = detectLibs(html || "", scriptUrls || []), out = [];
  for (const { lib, version } of libs) {
    const entry = db[lib]; if (!entry || !entry.vulnerabilities) { out.push({ lib, version, vulns: [] }); continue; }
    const hits = [];
    for (const v of entry.vulnerabilities) {
      const r = v.ranges || v.below ? v : null;
      const ranges = v.ranges || [{ below: v.below, atOrAbove: v.atOrAbove }];
      for (const rg of ranges) {
        const okBelow = !rg.below || cmpVer(version, rg.below) < 0;
        const okAbove = !rg.atOrAbove || cmpVer(version, rg.atOrAbove) >= 0;
        if (okBelow && okAbove) { hits.push({ severity: v.severity || "medium", summary: (v.identifiers && v.identifiers.summary) || v.summary || "", cve: (v.identifiers && v.identifiers.CVE) || [], cwe: v.cwe || [] }); break; }
      }
    }
    out.push({ lib, version, vulns: hits });
  }
  return out;
}

/* ---------- Deep DNS & email security ---------- */
async function dnsEmailDeep(domain) {
  const mail = domain.replace(/^www\./, "");
  const [a, dmarc, dnskey, caa] = await Promise.all([doh(mail, "A"), doh("_dmarc." + mail, "TXT"), doh(mail, "DNSKEY"), doh(mail, "CAA")]);
  const dnssec = !!(a && a.AD);
  const dnskeyN = (dnskey && (dnskey.Answer || []).length) || 0;
  // SPF lookup count (SPF permerror if > 10 DNS-querying mechanisms)
  let spfLookups = 0, spf = "";
  const txt = await doh(mail, "TXT");
  if (txt && txt.Answer) { const r = txt.Answer.map(x => x.data.replace(/^"|"$/g, "")).find(d => /^"?v=spf1/i.test(d) || /v=spf1/i.test(d)); if (r) { spf = r; spfLookups = (r.match(/include:|[ ]a[ :]|[ ]mx[ :]|ptr:|exists:|redirect=/gi) || []).length; } }
  // DKIM: probe common selectors
  const selectors = ["google", "selector1", "selector2", "k1", "k2", "default", "mail", "dkim", "s1", "s2", "mandrill", "sendgrid"];
  let dkim = null;
  for (const s of selectors) { try { const t = await dns.resolveTxt(`${s}._domainkey.${mail}`); if (t && t.flat().join("").includes("DKIM1")) { dkim = s; break; } } catch {} }
  return { dnssec, dnskeyN, spf, spfLookups, dkim, caaN: (caa && (caa.Answer || []).length) || 0, mail };
}

/* ---------- Subdomain takeover fingerprints ---------- */
// If a subdomain's CNAME points to a known hosting service but that service returns a
// "not claimed" page, an attacker can register it and serve content on your domain.
const TAKEOVER = [
  { svc: "GitHub Pages", cname: /\.github\.io$/i, body: /There isn't a GitHub Pages site here|For root URLs/i },
  { svc: "AWS S3", cname: /\.s3[.-].*amazonaws\.com$/i, body: /NoSuchBucket|The specified bucket does not exist/i },
  { svc: "Heroku", cname: /\.herokudns\.com$|\.herokuapp\.com$/i, body: /No such app|herokucdn\.com\/error-pages\/no-such-app/i },
  { svc: "Azure", cname: /\.azurewebsites\.net$|\.cloudapp\.net$|\.trafficmanager\.net$/i, body: /404 Web Site not found|Error 404/i },
  { svc: "Shopify", cname: /\.myshopify\.com$/i, body: /Sorry, this shop is currently unavailable/i },
  { svc: "Fastly", cname: /\.fastly\.net$/i, body: /Fastly error: unknown domain/i },
  { svc: "Zendesk", cname: /\.zendesk\.com$/i, body: /Help Center Closed|this help center no longer exists/i },
  { svc: "Readthedocs", cname: /\.readthedocs\.io$/i, body: /Maze found|unknown to Read the Docs/i },
  { svc: "Surge.sh", cname: /\.surge\.sh$/i, body: /project not found/i },
  { svc: "Netlify", cname: /\.netlify\.(app|com)$/i, body: /Not Found - Request ID|Not found<\/h1>/i }
];
async function takeover(name) {
  const c = await doh(name, "CNAME"); const cn = (c && c.Answer ? c.Answer.map(x => x.data.replace(/\.$/, "")) : []);
  const target = cn.find(x => TAKEOVER.some(t => t.cname.test(x)));
  if (!target) return null;
  const fp = TAKEOVER.find(t => t.cname.test(target));
  const r = await get("https://" + name + "/", { timeout: 8000 }).catch(() => ({ status: 0, body: "" }));
  const r2 = r.status === 0 ? await get("http://" + name + "/", { timeout: 8000 }).catch(() => ({ status: 0, body: "" })) : r;
  const vulnerable = fp.body.test(r2.body || "");
  return vulnerable ? { name, service: fp.svc, cname: target } : null;
}

module.exports = { setDir, vulnLibs, detectLibs, dnsEmailDeep, takeover, get, retireDB };
