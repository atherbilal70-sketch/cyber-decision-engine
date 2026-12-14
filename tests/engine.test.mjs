// Unit tests for the Monte Carlo / Open FAIR engine in index.html (v6.0 engine).
// In v6.0 a control adds to resistance strength (eff.rs, up to +18 points) instead of scaling
// vulnerability (the v4.0 "vf" factor), so the control tests below follow that model.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { loadApp, draw, mean } from "./lib/app.mjs";

let app;
before(async () => { app = await loadApp(); });
after(() => app.close());

const NONE = "{tef:1,rs:0,lm:1,sl:1,cost:0,n:0}";
const near = (x, want, tol, msg) => assert.ok(Math.abs(x - want) <= tol, `${msg}: got ${x}, want ${want} ± ${tol}`);

test("the page loads without script errors", () => {
  assert.deepEqual(app.errors, []);
});

test("rng is deterministic and stays in [0,1)", () => {
  const a = draw(app, "r=>r()", 5000, 42), b = draw(app, "r=>r()", 5000, 42), c = draw(app, "r=>r()", 5000, 43);
  assert.deepEqual(a, b);
  assert.notDeepEqual(a, c);
  assert.ok(a.every(x => x >= 0 && x < 1));
  near(mean(a), 0.5, 0.02, "uniform mean");
});

test("gamma sampler has mean ≈ shape", () => {
  for (const k of [0.5, 1, 3, 9]) near(mean(draw(app, `r=>gammaS(${k},r)`, 40000, 7)), k, k * 0.04 + 0.01, `gamma(${k})`);
});

test("PERT samples stay inside [min,max] and average (min+4·ml+max)/6", () => {
  for (const [a, m, b] of [[1, 3, 8], [80e3, 350e3, 2e6], [25, 50, 80], [0, 0, 10]]) {
    const xs = draw(app, `r=>pert(r,[${a},${m},${b}])`, 30000, 11);
    assert.ok(xs.every(x => x >= a && x <= b), `PERT ${[a, m, b]} out of range`);
    near(mean(xs), (a + 4 * m + b) / 6, (b - a) * 0.01, `PERT ${[a, m, b]} mean`);
  }
});

test("PERT with no spread returns the most likely value", () => {
  assert.equal(app.js("pert(rng(1),[5,5,5])"), 5);
  assert.equal(app.js("pert(rng(1),[9,4,3])"), 4); // max <= min: falls back to ml
});

test("Poisson count has mean ≈ λ (small and large λ) and 0 for λ ≤ 0", () => {
  for (const l of [0.3, 2, 12, 80]) near(mean(draw(app, `r=>poisson(r,${l})`, 30000, 5)), l, Math.max(0.03, l * 0.02), `poisson(${l})`);
  assert.equal(app.js("poisson(rng(1),0)"), 0);
  assert.equal(app.js("poisson(rng(1),-3)"), 0);
  assert.ok(draw(app, "r=>poisson(r,80)", 2000, 9).every(x => Number.isInteger(x) && x >= 0));
});

// A FAIR scenario with fixed inputs has a known expected annual loss, so the simulator can be checked exactly.
const FIXED = (o = {}) => JSON.stringify({ tef: [2, 2, 2], poa: [100, 100, 100], tcap: [90, 90, 90], rs: [10, 10, 10], pl: [1000, 1000, 1000], slef: 0, sl: [4000, 4000, 4000], ...o });

test("simulate matches the expected annual loss of a fixed scenario", () => {
  const N = 40000;
  near(app.js(`simulate(${FIXED()},${N},1,${NONE}).mean`), 2 * 1000, 40, "primary only");
  near(app.js(`simulate(${FIXED({ slef: 50 })},${N},1,${NONE}).mean`), 2 * (1000 + 0.5 * 4000), 150, "with secondary loss");
  near(app.js(`simulate(${FIXED({ poa: [50, 50, 50] })},${N},1,${NONE}).mean`), 1000, 30, "probability of action 50%");
});

test("control effects scale the loss the way the model says", () => {
  const N = 40000, F = FIXED({ slef: 50 });
  const base = app.js(`simulate(${F},${N},3,${NONE}).mean`);
  near(app.js(`simulate(${F},${N},3,{tef:.5,rs:0,lm:1,sl:1}).mean`), base / 2, base * 0.04, "TEF ×0.5");
  near(app.js(`simulate(${F},${N},3,{tef:1,rs:0,lm:.5,sl:1}).mean`), 2 * (500 + 2000), base * 0.04, "primary loss ×0.5");
  near(app.js(`simulate(${F},${N},3,{tef:1,rs:0,lm:1,sl:.5}).mean`), 2 * (1000 + 1000), base * 0.04, "secondary loss ×0.5");
  // Resistance bonus: attacker capability 50 vs resistance 40. +5 keeps resistance below 50 (no change), +18 lifts it above (no loss).
  const G = FIXED({ slef: 50, tcap: [50, 50, 50], rs: [40, 40, 40] });
  const g0 = app.js(`simulate(${G},${N},3,${NONE}).mean`);
  near(g0, 2 * (1000 + 2000), g0 * 0.04, "capability above resistance");
  assert.equal(app.js(`simulate(${G},${N},3,{tef:1,rs:5,lm:1,sl:1}).mean`), g0, "a bonus that leaves resistance below capability changes nothing");
  assert.equal(app.js(`simulate(${G},${N},3,{tef:1,rs:18,lm:1,sl:1}).mean`), 0, "a bonus that lifts resistance above capability removes the loss");
});

test("no loss when the attacker can never beat the resistance, or no threat events occur", () => {
  const a = app.get(`simulate(${FIXED({ tcap: [10, 20, 30], rs: [40, 50, 60] })},5000,1,${NONE})`);
  assert.equal(a.mean, 0); assert.equal(a.pZero, 1); assert.equal(a.lef, 0);
  const b = app.get(`simulate(${FIXED({ tef: [0, 0, 0] })},5000,1,${NONE})`);
  assert.equal(b.mean, 0); assert.equal(b.tefEff, 0);
});

test("simulate is reproducible and its statistics are consistent", () => {
  const F = "S.fair";
  const a = app.get(`(()=>{const x=simulate(${F},8000,99,ctlEffects());delete x.sorted;return x;})()`);
  const b = app.get(`(()=>{const x=simulate(${F},8000,99,ctlEffects());delete x.sorted;return x;})()`);
  assert.deepEqual(a, b);
  assert.ok(a.mean >= 0);
  assert.ok(a.p10 <= a.p50 && a.p50 <= a.p90 && a.p90 <= a.p95 && a.p95 <= a.p99, "quantiles out of order");
  assert.ok(a.pZero >= 0 && a.pZero <= 1);
  assert.ok(a.vuln >= 0 && a.vuln <= 1);
  near(a.prim + a.sec, a.mean, a.mean * 1e-9 + 1e-6, "primary + secondary = total");
});

test("ctlEffects: no controls means no effect and no cost", () => {
  assert.deepEqual(app.get("ctlEffects([])"), { tef: 1, rs: 0, lm: 1, sl: 1, cost: 0, n: 0 });
  assert.deepEqual(app.get("ctlEffects(['no-such-control'])"), { tef: 1, rs: 0, lm: 1, sl: 1, cost: 0, n: 0 });
});

test("ctlEffects: every factor stays within its floor even with all controls", () => {
  for (const t of app.get("Object.keys(SCTYPES)")) {
    const e = app.get(`(()=>{S.scen.type=${JSON.stringify(t)};return ctlEffects(CTL.map(c=>c.id));})()`);
    assert.ok(e.tef >= 0.2 && e.tef <= 1 && e.rs >= 0 && e.rs <= 18 && e.lm >= 0.25 && e.lm <= 1 && e.sl >= 0.25 && e.sl <= 1, `${t}: ${JSON.stringify(e)}`);
    assert.equal(e.n, app.js("CTL.length"));
  }
  app.js("S.scen.type='ransomware'");
});

test("ctlEffects: adding a control never weakens protection or lowers cost", () => {
  const ids = app.get("CTL.map(c=>c.id)");
  for (const t of ["ransomware", "phishing", "thirdparty"]) {
    app.js(`S.scen.type=${JSON.stringify(t)}`);
    let prev = app.get("ctlEffects([])"), sel = [];
    for (const id of ids) {
      sel.push(id);
      const e = app.get(`ctlEffects(${JSON.stringify(sel)})`);
      for (const k of ["tef", "lm", "sl"]) assert.ok(e[k] <= prev[k] + 1e-12, `${t}: adding ${id} raised ${k}`);
      assert.ok(e.rs >= prev.rs - 1e-12, `${t}: adding ${id} lowered the resistance bonus`);
      assert.ok(e.cost >= prev.cost);
      prev = e;
    }
  }
  app.js("S.scen.type='ransomware'");
});

test("ctlEffects: a control works fully on its own scenario types and partly (35%) elsewhere", () => {
  const c = app.get("CTL.find(c=>c.rs>0&&c.t.length<Object.keys(SCTYPES).length)");
  const other = app.get(`Object.keys(SCTYPES).find(t=>!${JSON.stringify(c.t)}.includes(t))`);
  const on = app.get(`(()=>{S.scen.type=${JSON.stringify(c.t[0])};return ctlEffects([${JSON.stringify(c.id)}]);})()`);
  const off = app.get(`(()=>{S.scen.type=${JSON.stringify(other)};return ctlEffects([${JSON.stringify(c.id)}]);})()`);
  assert.ok(on.rs > off.rs, `${c.id} should add more resistance on its own type`);
  near(off.rs, on.rs * 0.35, 1e-9, "off-type effect is 35%");
  app.js("S.scen.type='ransomware'");
});

test("ctlEffects: control cost scales with organization size", () => {
  const cost = size => app.js(`(()=>{S.org.size=${JSON.stringify(size)};return ctlEffects(['mfa','edr']).cost;})()`);
  const s = cost("small"), m = cost("medium"), l = cost("large");
  app.js("S.org.size='medium'");
  assert.ok(s < m && m < l);
  near(l / m, app.js("SIZE.large.c/SIZE.medium.c"), 1e-9, "large/medium cost ratio");
});

test("sensitivity moves in the direction FAIR says", () => {
  app.js("recompute(true)");
  const s = app.get("R.sens");
  assert.equal(s.items.length, 7);
  for (const it of s.items) {
    if (it.k === "rs") assert.ok(it.hi <= it.lo + 1e-9, "more resistance should not add loss");
    else assert.ok(it.hi >= it.lo - 1e-9, `${it.k}: increasing it should not reduce loss`);
  }
  for (let i = 1; i < s.items.length; i++)
    assert.ok(Math.abs(s.items[i - 1].hi - s.items[i - 1].lo) >= Math.abs(s.items[i].hi - s.items[i].lo), "tornado should be sorted by swing");
});
