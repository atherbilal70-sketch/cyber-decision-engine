// Tests for the treatment decision rule (recommend) and for the preset scenarios end to end.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { loadApp } from "./lib/app.mjs";

let app;
before(async () => { app = await loadApp(); });
after(() => app.close());

// Runs recommend() on a hand-made result. Money in dollars, appetite defaults to $2M.
function decide({ inh90, res90, res95 = res90, rosi, n = 5, type = "ransomware", bra = "H", ap = 2e6 }) {
  return app.get(`(()=>{S.org.appetite=${ap};S.scen.type=${JSON.stringify(type)};
    R.inh={p90:${inh90}};R.res={p90:${res90},p95:${res95}};R.rosi=${rosi};R.eff={n:${n}};R.bra={k:${JSON.stringify(bra)}};
    return recommend();})()`);
}

test("inherent risk within appetite and controls that pay back → mitigate", () => {
  assert.equal(decide({ inh90: 1e6, res90: 2e5, rosi: 0.4 }).k, "mitigate");
});

test("inherent risk within appetite and controls that don't pay back → accept, and say to drop the controls", () => {
  const r = decide({ inh90: 1e6, res90: 2e5, rosi: -0.3 });
  assert.equal(r.k, "accept");
  assert.match(r.why, /لا تسترد تكلفتها/);
});

test("inherent risk within appetite and no controls selected → accept with no spend", () => {
  const r = decide({ inh90: 1e6, res90: 1e6, rosi: 0, n: 0 });
  assert.equal(r.k, "accept");
  assert.match(r.why, /لا حاجة لإنفاق/);
});

test("critical third-party risk with controls that don't pay back → avoid", () => {
  assert.equal(decide({ inh90: 5e6, res90: 3e6, rosi: -0.2, type: "thirdparty", bra: "C" }).k, "avoid");
  // the same numbers for a non-critical vendor, or another scenario type, must not say avoid
  assert.notEqual(decide({ inh90: 5e6, res90: 3e6, rosi: -0.2, type: "thirdparty", bra: "H" }).k, "avoid");
  assert.notEqual(decide({ inh90: 5e6, res90: 3e6, rosi: -0.2, type: "cloud", bra: "C" }).k, "avoid");
});

test("controls bring risk under appetite and pay back → mitigate", () => {
  assert.equal(decide({ inh90: 5e6, res90: 1.5e6, res95: 1.9e6, rosi: 1.2 }).k, "mitigate");
});

test("loss tail still above appetite after controls → transfer", () => {
  assert.equal(decide({ inh90: 9e6, res90: 2.5e6, res95: 3e6, rosi: 2 }).k, "transfer");
  assert.equal(decide({ inh90: 9e6, res90: 9e6, res95: 1.1e7, rosi: 0, n: 0 }).k, "transfer");
});

test("decision invariants hold across thousands of random cases", () => {
  // Deterministic pseudo-random grid so a failure is reproducible.
  let seed = 12345; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  const types = ["ransomware", "thirdparty", "cloud", "phishing"], bras = ["L", "M", "H", "C"];
  for (let i = 0; i < 3000; i++) {
    const ap = 2e6, inh90 = rnd() * 8e6, res90 = inh90 * rnd(), res95 = res90 * (1 + rnd()), n = rnd() < 0.15 ? 0 : 1 + Math.floor(rnd() * 8);
    const rosi = n ? rnd() * 6 - 1.5 : 0, type = types[i % 4], bra = bras[Math.floor(rnd() * 4)];
    const c = { inh90, res90, res95, rosi, n, type, bra, ap }, k = decide(c).k, ctx = JSON.stringify(c);
    assert.ok(["accept", "mitigate", "transfer", "avoid"].includes(k), ctx);
    if (k === "accept") assert.ok(inh90 <= ap, `accept with inherent above appetite: ${ctx}`);
    if (inh90 <= ap) assert.ok(k === "accept" || k === "mitigate", `inherent within appetite must be accept or mitigate: ${ctx}`);
    if (inh90 <= ap && n > 0 && rosi > 0) assert.equal(k, "mitigate", `controls pay back within appetite: ${ctx}`);
    if (inh90 <= ap && !(n > 0 && rosi > 0)) assert.equal(k, "accept", `controls do not pay back within appetite: ${ctx}`);
    if (k === "avoid") assert.ok(type === "thirdparty" && bra === "C" && rosi < 0, `avoid outside its rule: ${ctx}`);
    if (k === "transfer") assert.ok(res95 > ap, `transfer while the tail is within appetite: ${ctx}`);
  }
});

// The eight ready-made scenarios, analyzed exactly as the Analyze button does.
test("every preset scenario analyzes cleanly with a sensible result", () => {
  const n = app.js("PRESETS.length");
  assert.ok(n >= 8);
  for (let i = 0; i < n; i++) {
    const r = app.get(`(()=>{S.org.appetite=SIZE[S.org.size].app;loadPreset(${i});S.scen.type=PRESETS[${i}].t;applyScenarioDefaults(S.scen.type);S.chosen=null;recompute(true);
      return {t:S.scen.type,inh:R.inh.mean,res:R.res.mean,cost:R.eff.cost,n:R.eff.n,rosi:R.rosi,rr:R.rr,rec:R.rec.k,ctl:S.ctl};})()`);
    const ctx = `preset ${i} (${r.t})`;
    assert.ok(r.n >= 1 && r.ctl.includes("ir"), `${ctx}: default controls should include incident response`);
    assert.ok(r.inh > 0 && isFinite(r.inh), `${ctx}: inherent loss`);
    assert.ok(r.res < r.inh, `${ctx}: controls should lower the loss`);
    // v3.1 regression: residual must not collapse to almost nothing (it used to fall from $443K to $276).
    assert.ok(r.res / r.inh > 0.02, `${ctx}: residual collapsed to ${(100 * r.res / r.inh).toFixed(2)}% of inherent`);
    assert.ok(Math.abs(r.rr - (r.inh - r.res)) < 1e-6 * r.inh, `${ctx}: risk reduction`);
    assert.ok(Math.abs(r.rosi - (r.rr - r.cost) / r.cost) < 1e-9, `${ctx}: ROSI = (reduction − cost) / cost`);
  }
  assert.deepEqual(app.errors, []);
});

test("the BEC / accounts-payable preset keeps a realistic residual (v3.1 fix)", () => {
  const i = app.js("PRESETS.findIndex(p=>p.t==='phishing')");
  const r = app.get(`(()=>{S.org.size='medium';S.org.appetite=SIZE.medium.app;S.org.mPeople=2.5;S.org.mProcess=2.5;S.org.mTech=3;S.org.pressure='high';
    loadPreset(${i});S.scen.type='phishing';applyScenarioDefaults('phishing');recompute(true);return {inh:R.inh.mean,res:R.res.mean};})()`);
  assert.ok(r.res > 20000, `residual ${Math.round(r.res)} is unrealistically low`);
  assert.ok(r.res < r.inh / 3, "five relevant controls should cut the loss substantially");
});

test("the optimizer stays within budget and is never worse than the current mix", async () => {
  app.js("loadPreset(0);S.scen.type='ransomware';applyScenarioDefaults('ransomware');recompute(true)");
  const budget = app.js("R.eff.cost");
  await app.js(`optimizeControls(${budget})`);
  const o = app.get("({cost:OPT.cost,net:OPT.net,now:OPT.now.net,ids:OPT.ids,path:OPT.path.map(p=>p.cost)})");
  assert.ok(o.cost <= budget + 1e-6, "over budget");
  assert.ok(o.net >= o.now - 1, "optimizer result is worse than the controls already chosen");
  assert.equal(new Set(o.ids).size, o.ids.length);
  for (let i = 1; i < o.path.length; i++) assert.ok(o.path[i] > o.path[i - 1], "cost path should increase step by step");
});
