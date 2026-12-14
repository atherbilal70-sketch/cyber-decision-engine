// Case studies (v6.2): published breaches used to back-test the engine's loss-magnitude ranges.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { loadApp } from "./lib/app.mjs";

let app;
before(async () => { app = await loadApp(); });
after(() => app.close());

test("every case has a known scenario type, a sane published loss and at least one https source", () => {
  const cases = app.get("CASES.map(c=>({id:c.id,type:c.type,ok:!!SCTYPES[c.type],lo:c.lo,hi:c.hi,rev:c.rev,src:c.src,n:c.n,nE:c.nE,what:c.what,loss:c.loss}))");
  assert.ok(cases.length >= 5);
  assert.equal(new Set(cases.map(c => c.id)).size, cases.length, "ids are unique");
  for (const c of cases) {
    assert.ok(c.ok, `${c.id}: unknown type ${c.type}`);
    assert.ok(c.lo > 0 && c.hi >= c.lo, `${c.id}: loss range`);
    assert.ok(c.rev > c.hi, `${c.id}: revenue should exceed the loss`);
    assert.ok(c.src.length >= 1 && c.src.every(([t, u]) => t && /^https:\/\//.test(u)), `${c.id}: sources`);
    for (const k of ["what", "loss"]) assert.ok(c[k].length === 2 && c[k].every(Boolean), `${c.id}: bilingual ${k}`);
  }
});

test("the back-test is deterministic, ordered and scales with revenue", () => {
  const a = app.get("caseBacktest(CASES[0])"), b = app.get("caseBacktest(CASES[0])");
  assert.deepEqual(a, b);
  for (const r of [a.def, a.scl]) {
    assert.ok(r.p10 <= r.p50 && r.p50 <= r.p90 && r.p90 <= r.p99 && r.p99 <= r.max);
    assert.ok(r.pct >= 0 && r.pct <= 1);
  }
  assert.ok(a.scl.k > 1 && a.scl.p50 > a.def.p50, "a company bigger than the reference gets larger ranges");
  assert.ok(Math.abs(a.scl.p50 / a.def.p50 - a.scl.k) / a.scl.k < 0.05, "magnitudes scale linearly with k");
});

test("validation result: revenue scaling explains most published losses, default ranges do not", () => {
  const s = app.get("(()=>{const x=caseSummary();return {def:x.def,scl:x.scl,n:x.n,v:x.rows.map(r=>[r.c.id,caseVerdict(r.b.scl.pct).k])};})()");
  assert.ok(s.scl > s.def, `scaled ${s.scl} vs default ${s.def}`);
  assert.ok(s.scl >= Math.ceil(s.n / 2), `scaled should fit at least half: ${JSON.stringify(s.v)}`);
  // BEC wire fraud is a known limitation: the loss is set by the largest transfer, not by revenue
  assert.equal(Object.fromEntries(s.v).ubiquiti, "out");
});

test("loading a case calibrates the engine and renders the tab without errors", () => {
  const r = app.get(`(()=>{loadCase("hydro");return {type:S.scen.type,size:S.org.size,pl:S.fair.pl,hash:location.hash,res:R.res.mean,inh:R.inh.mean};})()`);
  assert.equal(r.type, "ransomware"); assert.equal(r.size, "large"); assert.equal(r.hash, "#fair");
  const base = app.get("SCTYPES.ransomware.pl[1]*SIZE.large.m");
  assert.ok(r.pl[1] > base * 10, "primary-loss range was scaled by revenue");
  assert.ok(r.inh > 0 && r.res <= r.inh);
  for (const lang of ["ar", "en"]) {
    app.js(`setLang("${lang}");location.hash="cases";route();`);
    const html = app.get(`$("#caseApp").innerHTML`);
    assert.ok(html.includes("cs-lane") && html.includes("Maersk"), `${lang}: tab rendered`);
  }
  app.js(`setLang("ar")`);
  assert.deepEqual(app.errors, []);
});
