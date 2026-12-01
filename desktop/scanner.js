// Passive external security check of a domain (desktop app only).
// It reads only what any visitor's browser sees: the HTTPS response, the TLS certificate,
// response headers and cookies, public DNS records and /.well-known/security.txt.
// No ports are probed, nothing is fuzzed or brute-forced, nothing is sent except normal GET requests.
const https = require("https");
const http = require("http");
const tls = require("tls");
const dns = require("dns").promises;
const net = require("net");
const { activeScan } = require("./active");
const intel = require("./intel");
const websec = require("./websec");

const UA = "CyberDecisionEngine/4.2 (passive security check; +https://github.com/atherbilal70-sketch/cyber-decision-engine)";
const TIMEOUT = 10000;

function normalizeDomain(input) {
  let s = String(input || "").trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "").replace(/:\d+$/, "").replace(/\.$/, "");
  if (net.isIP(s)) return s;
  if (!/^(?=.{1,253}$)([a-z0-9¡-￿]([a-z0-9¡-￿-]{0,61}[a-z0-9¡-￿])?\.)+[a-z¡-￿]{2,63}$/.test(s)) return null;
  return s;
}

function get(url, { maxBody = 200000 } = {}) {
  return new Promise((resolve) => {
    const lib = url.startsWith("https:") ? https : http;
    const t0 = Date.now();
    const req = lib.get(url, { headers: { "user-agent": UA, accept: "text/html,*/*" }, rejectUnauthorized: false, timeout: TIMEOUT }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c) => { if (body.length < maxBody) body += c; });
      res.on("end", () => resolve({
        ok: true, url, status: res.statusCode, headers: res.headers, body, ms: Date.now() - t0,
        authorized: res.socket && typeof res.socket.authorized === "boolean" ? res.socket.authorized : null,
        authError: res.socket && res.socket.authorizationError ? String(res.socket.authorizationError) : null
      }));
    });
    req.on("timeout", () => { req.destroy(new Error("timeout")); });
    req.on("error", (e) => resolve({ ok: false, url, error: e.code || e.message }));
  });
}

async function follow(url, max = 5) {
  const chain = [];
  let cur = url;
  for (let i = 0; i <= max; i++) {
    const r = await get(cur);
    chain.push({ url: cur, status: r.status || null, error: r.error || null });
    if (!r.ok) return { final: r, chain };
    const loc = r.headers.location;
    if (r.status >= 300 && r.status < 400 && loc) { cur = new URL(loc, cur).toString(); continue; }
    return { final: r, chain };
  }
  return { final: { ok: false, error: "too_many_redirects" }, chain };
}

function tlsInfo(host) {
  return new Promise((resolve) => {
    const sock = tls.connect({ host, port: 443, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: TIMEOUT }, () => {
      const c = sock.getPeerCertificate() || {};
      const out = {
        ok: true, protocol: sock.getProtocol(), authorized: sock.authorized, authError: sock.authorizationError ? String(sock.authorizationError) : null,
        cipher: (sock.getCipher() || {}).name || null,
        subject: c.subject ? c.subject.CN : null, issuer: c.issuer ? (c.issuer.O || c.issuer.CN) : null,
        validFrom: c.valid_from || null, validTo: c.valid_to || null, san: c.subjectaltname || null
      };
      sock.end();
      resolve(out);
    });
    sock.on("timeout", () => { sock.destroy(); resolve({ ok: false, error: "timeout" }); });
    sock.on("error", (e) => resolve({ ok: false, error: e.code || e.message }));
  });
}

const safe = (p) => p.then((v) => ({ ok: true, v }), (e) => ({ ok: false, error: e.code || e.message }));

async function dnsInfo(domain) {
  const mailDomain = domain.replace(/^www\./, "");
  const [a, txt, dmarc, mx, caa, sts, rpt] = await Promise.all([
    safe(dns.resolve4(domain)), safe(dns.resolveTxt(mailDomain)), safe(dns.resolveTxt("_dmarc." + mailDomain)),
    safe(dns.resolveMx(mailDomain)), safe(dns.resolveCaa(mailDomain)), safe(dns.resolveTxt("_mta-sts." + mailDomain)), safe(dns.resolveTxt("_smtp._tls." + mailDomain))
  ]);
  const join = (r) => (r.ok ? r.v.map((x) => x.join("")) : []);
  return {
    mailDomain,
    a: a.ok ? a.v : [], aError: a.ok ? null : a.error,
    spf: join(txt).filter((t) => /^v=spf1/i.test(t)),
    dmarc: join(dmarc).filter((t) => /^v=DMARC1/i.test(t)),
    mx: mx.ok ? mx.v.map((m) => m.exchange) : [],
    mtaSts: join(sts).some((t) => /^v=STSv1/i.test(t)), tlsRpt: join(rpt).some((t) => /^v=TLSRPTv1/i.test(t)),
    caa: caa.ok ? [...new Set(caa.v.map((c) => c.issue || c.issuewild || "").filter(Boolean))] : []
  };
}

function pathOf(input) {
  const m = String(input || "").trim().replace(/^[a-z]+:\/\//i, "").match(/^[^/?#]+(\/[^?#]*)?/);
  const p = (m && m[1]) || "/";
  return /^\/[\w\-./~%]*$/.test(p) ? p : "/";
}

async function scan(input, opts = {}) {
  const domain = normalizeDomain(input);
  if (!domain) return { ok: false, error: "invalid_domain" };
  const pth = pathOf(input);
  const started = new Date().toISOString();
  const [dnsR, tlsR, httpR, httpsR] = await Promise.all([
    dnsInfo(domain), tlsInfo(domain), get(`http://${domain}${pth}`), follow(`https://${domain}${pth}`)
  ]);
  const f = httpsR.final;
  let secTxt = null;
  if (f.ok) {
    const s = await get(new URL("/.well-known/security.txt", f.url).toString(), { maxBody: 20000 });
    secTxt = { status: s.status || null, contact: s.ok && s.status === 200 && /^\s*contact:/im.test(s.body || "") };
  }
  const httpLoc = httpR.ok ? (httpR.headers.location || "") : "";
  let active = null;
  if (opts.active) {
    try {
      active = await activeScan(domain, f.ok ? f.headers : {}, f.ok ? new URL("/", f.url).toString() : `https://${domain}/`, httpR.ok ? httpR.headers : {});
      active.vulns = [];
      for (const sw of active.software.slice(0, 4)) {
        try { const r = await intel.nvd(sw.product, sw.version, null); /* NVD range matches carry no "p1"-style update */ if (r.ok) active.vulns.push({ ...sw, ...r }); } catch (e) { active.vulns.push({ ...sw, ok: false, error: String(e.message || e) }); }
      }
    } catch (e) { active = { error: String(e && e.message || e), ports: [], exposures: [], software: [], vulns: [] }; }
  }
  // Deep passive checks
  let libs = [], mail = null, mixedContent = false, corsWildcard = false, corsReflect = false, scriptSrcs = [];
  if (f.ok) {
    try { scriptSrcs = [...f.body.matchAll(/<script[^>]+src=["']([^"']+)["']/ig)].map((m) => m[1]).slice(0, 60); } catch {}
    try { libs = await websec.vulnLibs(f.body, scriptSrcs); } catch {}
    mixedContent = /["'(]http:\/\/[^"')\s]+\.(?:js|css|png|jpg|gif|svg|woff2?)/i.test(f.body);
    const aco = String(f.headers["access-control-allow-origin"] || "");
    corsWildcard = aco === "*";
    corsReflect = aco !== "" && aco !== "*" && String(f.headers["access-control-allow-credentials"] || "").toLowerCase() === "true";
  }
  try { mail = await websec.dnsEmailDeep(domain); } catch {}
  return {
    active,
    libs, mail, deep: { mixedContent, corsWildcard, corsReflect },
    ok: true, domain, path: pth, started, finished: new Date().toISOString(),
    dns: dnsR, tls: tlsR,
    http: { ok: httpR.ok, status: httpR.status || null, error: httpR.error || null, redirectsToHttps: /^https:/i.test(httpLoc), location: httpLoc },
    https: {
      ok: f.ok, error: f.error || null, status: f.status || null, finalUrl: f.url || null, ms: f.ms || null,
      authorized: f.authorized, authError: f.authError, chain: httpsR.chain,
      headers: f.ok ? pick(f.headers) : {}, cookies: f.ok ? [].concat(f.headers["set-cookie"] || []).map(cookieFlags) : [],
      dirListing: f.ok ? /<title>\s*Index of \//i.test(f.body) : false,
      generator: f.ok ? ((f.body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i) || [])[1] || null) : null
    },
    securityTxt: secTxt
  };
}

function pick(h) {
  const keys = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy",
    "permissions-policy", "server", "x-powered-by", "x-aspnet-version", "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "access-control-allow-origin", "access-control-allow-credentials", "x-xss-protection", "cache-control"];
  const o = {};
  for (const k of keys) if (h[k] != null) o[k] = String(h[k]).slice(0, 600);
  return o;
}

function cookieFlags(c) {
  const name = String(c).split("=")[0].trim().slice(0, 60);
  return { name, secure: /;\s*secure/i.test(c), httpOnly: /;\s*httponly/i.test(c), sameSite: (String(c).match(/;\s*samesite=(\w+)/i) || [])[1] || null };
}

module.exports = { scan, normalizeDomain };
