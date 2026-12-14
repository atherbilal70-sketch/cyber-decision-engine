// v6.1 Agentic SOAR: matching, classification, IOC hunt, risk, playbooks, approvals, safeguards, reports.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { loadApp, sleep } from "./lib/app.mjs";

let app;
before(async () => { app = await loadApp(); });
after(() => app.close());
const fresh = () => app.js(`S.soar=cleanSoar({});ensureSoar();true`);

test("version ranges: operators, ranges, lists, unknown and 'all'", () => {
  const cases = [
    ["7.2.5", ">=7.2.0 <7.2.8", true], ["7.2.8", ">=7.2.0 <7.2.8", false], ["7.1.9", ">=7.2.0 <7.2.8", false],
    ["8.5.3", "8.0.0 - 8.5.3", true], ["8.5.4", "8.0.0 - 8.5.3", false], ["2.4.57", "<2.4.59", true], ["2.4.10", "<2.4.9", false],
    ["1.2.4", "1.2.3, 1.2.4", true], ["15.4", "<15.2", false], ["3.0", "*", true], ["", "<1.0", null], ["1.0", "", null],
  ];
  for (const [v, spec, want] of cases) assert.equal(app.js(`vin(${JSON.stringify(v)},${JSON.stringify(spec)})`), want, `${v} in "${spec}"`);
});

test("classification keeps potential exposure, verified vulnerability and not-affected apart", () => {
  const cl = (a, i) => app.js(`classify(${JSON.stringify(a)},${JSON.stringify(i)})`);
  const i = { vendor: "Fortinet", product: "FortiOS", ver: ">=7.2.0 <7.2.8" };
  assert.equal(cl({ vendor: "Fortinet", product: "FortiOS", version: "7.2.5" }, i), "vulnerable");
  assert.equal(cl({ vendor: "Fortinet", product: "FortiOS", version: "7.4.1" }, i), "clear");
  assert.equal(cl({ vendor: "Fortinet", product: "FortiOS", version: "" }, i), "potential");
  assert.equal(cl({ vendor: "Fortinet", product: "FortiOS", version: "7.2.5" }, { ...i, ver: "" }), "potential", "advisory without versions is never 'verified'");
  assert.equal(cl({ vendor: "Cisco", product: "FortiOS", version: "7.2.5" }, i), null, "vendor mismatch");
  assert.equal(cl({ vendor: "Apache", product: "Tomcat", version: "9" }, i), null);
});

test("risk uses exploitation, exposure and criticality — not CVSS alone", () => {
  const a = { crit: 3, impact: 3, internet: true };
  const exploited = app.js(`soarScore({status:"vulnerable"},{expl:true,cvss:5,conf:"high"},${JSON.stringify(a)})`);
  const cvssOnly = app.js(`soarScore({status:"vulnerable"},{expl:false,epss:.01,cvss:10,conf:"high"},${JSON.stringify(a)})`);
  assert.ok(exploited > cvssOnly, `${exploited} should beat ${cvssOnly}`);
  const internal = app.js(`soarScore({status:"vulnerable"},{expl:true,conf:"high"},{crit:1,impact:1,internet:false})`);
  assert.ok(exploited > internal);
  const low = app.js(`soarScore({status:"vulnerable"},{expl:true,conf:"low"},${JSON.stringify(a)})`);
  assert.ok(low < exploited, "lower confidence lowers the score");
});

test("log parsers read Suricata, Wazuh, Zeek, CSV and plain text", () => {
  const n = s => app.js(`parseLogs(${JSON.stringify(s)})`).length;
  const sur = JSON.stringify({ timestamp: "t", event_type: "dns", src_ip: "10.0.0.5", dest_ip: "10.0.0.2", dns: { rrname: "bad.example.org" } });
  const ev = app.get(`parseLogs(${JSON.stringify(sur)})`)[0];
  assert.equal(ev.k, "suricata"); assert.equal(ev.q, "bad.example.org"); assert.equal(ev.s, "10.0.0.5");
  const waz = JSON.stringify({ agent: { name: "WEB-01", ip: "10.0.0.9" }, rule: { description: "x" }, data: { srcip: "198.51.100.7" } });
  assert.equal(app.get(`parseLogs(${JSON.stringify(waz)})`)[0].h, "WEB-01");
  const zeek = "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tquery\n1.0\t10.0.0.5\t10.0.0.2\tbad.example.org\n";
  assert.equal(app.get(`parseLogs(${JSON.stringify(zeek)})`)[0].q, "bad.example.org");
  assert.equal(n("time,host,src,dst,domain,message\n1,PC1,10.0.0.5,1.2.3.4,a.example,hello\n"), 1);
  assert.equal(n("line one 203.0.113.9\nline two\n"), 2);
});

test("intel import reads CISA KEV and MISP; KEV entries have no versions so they stay 'potential'", () => {
  const kev = JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2099-0001", vendorProject: "Acme", product: "Gateway", vulnerabilityName: "Acme Gateway RCE", dateAdded: "2099-01-01", knownRansomwareCampaignUse: "Known", requiredAction: "Patch" }] });
  const k = app.get(`parseIntel(${JSON.stringify(kev)},"kev.json")`);
  assert.equal(k.length, 1); assert.equal(k[0].src, "CISA KEV"); assert.equal(k[0].conf, "high"); assert.equal(k[0].expl, true); assert.equal(k[0].ver, "");
  const misp = JSON.stringify({ Event: { info: "Campaign", uuid: "u1", Attribute: [{ type: "ip-dst", value: "203.0.113.7" }, { type: "domain", value: "evil.example" }, { type: "comment", value: "x" }] } });
  const m = app.get(`parseIntel(${JSON.stringify(misp)},"misp.json")`);
  assert.equal(m.length, 1); assert.deepEqual(m[0].iocs.map(x => x.t), ["ip", "domain"]);
});

test("end to end: simulated intel → inventory match → IOC hunt → risk → playbooks → approvals → reports", async () => {
  fresh();
  await app.js(`soarDemo()`);
  const S = app.get(`S.soar`);
  const by = name => { const a = S.assets.find(x => x.name === name); return S.cases.filter(c => c.asset === a.id); };
  // FortiOS: vulnerable version AND its IOC in the logs → confirmed compromise
  assert.equal(by("VPN-GW-01")[0].status, "compromised");
  // Apache: vulnerable version, no exploitation evidence → verified vulnerability (not compromise)
  assert.equal(by("WEB-01")[0].status, "vulnerable");
  // Synology without a version → potential exposure, flagged uncertain
  const nas = by("NAS-01")[0]; assert.equal(nas.status, "potential"); assert.equal(nas.unc, true);
  // PostgreSQL 15.4 is outside "<15.2" → no case at all
  assert.equal(by("DB-01").length, 0);
  // campaign IOC (no product) seen from HR-PC-07 → compromise, low confidence → uncertain
  const pc = by("HR-PC-07")[0]; assert.equal(pc.status, "compromised"); assert.equal(pc.unc, true);
  // exploited + exposed beats CVSS 9.1 without exploitation
  assert.ok(by("VPN-GW-01")[0].score > by("WEB-01")[0].score);
  // every case carries evidence
  assert.ok(S.cases.every(c => c.ev.length > 0));
  // disruptive actions wait for approval; safe ones are done
  const vpnActs = S.acts.filter(a => a.cs === by("VPN-GW-01")[0].id);
  assert.deepEqual(vpnActs.filter(a => a.dis).map(a => a.st), ["pending", "pending", "pending"]);
  assert.ok(vpnActs.filter(a => !a.dis).every(a => a.st === "done"));
  assert.ok(vpnActs.find(a => a.type === "block").cmd.includes("203.0.113.45"));
  // tasks landed in the action plan, once
  const nTasks = app.js(`S.tasks.filter(t=>t.src==="soar").length`);
  assert.ok(nTasks >= 3);
  // re-running does not duplicate cases or actions
  const before = { c: S.cases.length, a: S.acts.length };
  await app.js(`soarRun("manual")`);
  assert.equal(app.js(`S.soar.cases.length`), before.c); assert.equal(app.js(`S.soar.acts.length`), before.a);
  assert.equal(app.js(`S.tasks.filter(t=>t.src==="soar").length`), nTasks);
  // approve → apply → roll back, all audited
  const blk = vpnActs.find(a => a.type === "block").id;
  app.js(`soarAct(${JSON.stringify(blk)},"apply")`); assert.equal(app.js(`S.soar.acts.find(a=>a.id===${JSON.stringify(blk)}).st`), "pending", "cannot apply before approval");
  app.js(`soarAct(${JSON.stringify(blk)},"approve")`); app.js(`soarAct(${JSON.stringify(blk)},"apply")`);
  assert.equal(app.js(`S.soar.acts.find(a=>a.id===${JSON.stringify(blk)}).st`), "done");
  app.js(`soarAct(${JSON.stringify(blk)},"rollback")`);
  assert.equal(app.js(`S.soar.acts.find(a=>a.id===${JSON.stringify(blk)}).st`), "rolled");
  assert.ok(app.js(`S.soar.audit.filter(x=>x.a==="user").length`) >= 3);
  // reassess after patching closes the case; a compromise is never closed that way
  const web = by("WEB-01")[0].id;
  app.js(`S.soar.assets.find(a=>a.name==="WEB-01").version="2.4.60";soarCase(${JSON.stringify(web)},"reassess")`);
  assert.equal(app.js(`S.soar.cases.find(c=>c.id===${JSON.stringify(web)}).status`), "resolved");
  const vpn = by("VPN-GW-01")[0].id;
  app.js(`soarCase(${JSON.stringify(vpn)},"reassess")`);
  assert.equal(app.js(`S.soar.cases.find(c=>c.id===${JSON.stringify(vpn)}).status`), "compromised");
  // reports
  app.js(`soarIncidentReport(${JSON.stringify(vpn)})`);
  assert.match(app.window.document.querySelector("#rpBody").textContent, /203\.0\.113\.45/);
  assert.match(app.js(`soarSummaryHTML(7)`), /class="rpt"/);
  app.js(`$("#reportView").classList.remove("on")`);
});

test("pre-authorized playbooks skip the approval step but still need the operator to apply", async () => {
  fresh();
  app.js(`S.soar.pb.find(p=>p.id==="pb-compromise").pre=true`);
  await app.js(`soarDemo()`);
  const st = app.get(`S.soar.acts.filter(a=>a.dis).map(a=>a.st)`);
  assert.ok(st.length && st.every(s => s === "approved"));
});

test("unauthorized assets get no disruptive actions", async () => {
  fresh();
  await app.js(`soarDemo()`);
  app.js(`(()=>{const o=S.soar;o.cases=[];o.acts=[];o.assets.forEach(a=>a.auth=false);})()`);
  await app.js(`soarRun("manual")`);
  assert.equal(app.js(`S.soar.acts.filter(a=>a.dis).length`), 0);
  assert.ok(app.js(`S.soar.cases.length`) > 0);
});

test("emergency stop blocks runs and approvals", async () => {
  fresh();
  await app.js(`soarDemo()`);
  const id = app.js(`S.soar.acts.find(a=>a.st==="pending").id`);
  app.js(`S.soar.kill=true`);
  const n = app.js(`S.soar.cases.length`);
  assert.equal(await app.js(`soarRun("manual")`), null);
  app.js(`soarAct(${JSON.stringify(id)},"approve")`);
  assert.equal(app.js(`S.soar.acts.find(a=>a.id===${JSON.stringify(id)}).st`), "pending");
  assert.equal(app.js(`S.soar.cases.length`), n);
  app.js(`S.soar.kill=false`);
});

test("copilot answers from evidence locally, and external text never becomes markup", async () => {
  fresh();
  await app.js(`soarDemo()`);
  const a = app.js(`soarLocalAnswer("ما الذي ينتظر موافقتي؟")`), pend = app.js(`S.soar.acts.filter(x=>x.st==="pending").length`);
  assert.ok(pend > 0);
  assert.ok(a.startsWith(`${pend} `), a);
  assert.match(app.js(`soarLocalAnswer("FortiOS")`), /VPN-GW-01/);
  // hostile advisory text and asset names are rendered as text
  app.js(`mergeIntel(cleanSoar({intel:[{id:"X1",product:"Evil",ver:"*",title:"<img src=x onerror=window.__pwn=1>",src:"<b>s</b>",iocs:[]}]}).intel);
    S.soar.assets.push(cleanSoar({assets:[{name:"<svg onload=window.__pwn=1>",product:"Evil",version:"1"}]}).assets[0]);`);
  await app.js(`soarRun("event")`);
  app.window.location.hash = "soar"; await sleep(30);
  const doc = app.window.document;
  assert.equal(doc.querySelector("#soarApp img"), null);
  assert.equal(doc.querySelector("#soarApp svg[onload]"), null);
  assert.equal(app.window.__pwn, undefined);
});

test("broken saved SOAR data is cleaned instead of crashing", () => {
  const c = app.get(`cleanSoar({assets:[null,{name:5,crit:"9",internet:"yes"}],intel:"x",cases:[{status:"weird",score:500,ev:"no"}],acts:[{type:"rm -rf",st:"done"}],every:3,digest:"hourly",kill:"true"})`);
  assert.equal(c.assets.length, 1); assert.equal(c.assets[0].crit, 4); assert.equal(c.assets[0].internet, false);
  assert.deepEqual(c.intel, []); assert.equal(c.cases[0].status, "potential"); assert.equal(c.cases[0].score, 100);
  assert.equal(c.acts[0].type, "task"); assert.equal(c.every, 0); assert.equal(c.digest, "off"); assert.equal(c.kill, false);
  const st = app.get(`cleanState({org:{name:"x"},soar:{assets:[{name:"A",product:"P"}],kill:true}}).soar`);
  assert.equal(st.assets[0].name, "A"); assert.equal(st.kill, true);
});
