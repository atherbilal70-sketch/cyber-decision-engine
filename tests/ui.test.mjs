// Interface checks without a browser: every tab and the report render in both languages,
// the English interface has no leftover Arabic, and the main buttons work.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { loadApp, sleep } from "./lib/app.mjs";

let app, doc, TABS;
before(async () => { app = await loadApp(); doc = app.window.document; TABS = app.get("TABS"); });
after(() => app.close());

const setLang = async l => { doc.querySelector(`.langsw button[data-lang="${l}"]`).click(); await sleep(30); };
const visitAll = async () => { for (const t of TABS) { app.window.location.hash = t; await sleep(15); assert.ok(doc.querySelector(`#t-${t}.act`), `tab ${t} not shown`); } };

test("analyze three presets and keep them in the portfolio", async () => {
  for (const i of [0, 1, 5]) {
    app.window.location.hash = "triage"; await sleep(10);
    const sel = doc.querySelector("#preset"); sel.value = String(i); sel.dispatchEvent(new app.window.Event("change"));
    await app.js("analyze()");
    doc.querySelector("#btnPfSave").click();
  }
  assert.equal(app.js("S.portfolio.length"), 3);
  assert.equal(doc.querySelectorAll("#ovPf [data-pfo]").length, 3);
  assert.deepEqual(app.errors, []);
});

for (const lang of ["ar", "en"]) {
  test(`${lang}: direction, every tab and the executive report`, async () => {
    await setLang(lang);
    assert.equal(doc.documentElement.dir, lang === "ar" ? "rtl" : "ltr");
    assert.equal(doc.documentElement.lang, lang);
    await visitAll();
    doc.querySelector("#btnReport").click(); await sleep(30);
    assert.ok(doc.querySelectorAll("#rpBody .rpt h2").length >= 8, "report sections missing");
    doc.querySelector("#rpClose").click();
    assert.deepEqual(app.errors, []);
  });
}

test("en: no Arabic left in the English interface", async () => {
  await setLang("en");
  await visitAll();
  doc.querySelector("#btnReport").click(); await sleep(30);
  const AR = /[؀-ۿ]/, found = [];
  // Allowed: the switch back to Arabic, the hidden splash, the user's own saved scenario names (portfolio, 3D map legend) and old toasts.
  const allowed = el => el.closest(".langsw, #splash, #ovPf, #mapLeg, #toast, script, style, [contenteditable]");
  const w = doc.createTreeWalker(doc.body, app.window.NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) if (AR.test(n.textContent) && !allowed(n.parentElement)) found.push(n.textContent.trim().slice(0, 60));
  for (const el of doc.querySelectorAll("[title],[placeholder],[aria-label]"))
    for (const a of ["title", "placeholder", "aria-label"]) { const v = el.getAttribute(a); if (v && AR.test(v) && !allowed(el)) found.push(`${a}=${v.slice(0, 60)}`); }
  doc.querySelector("#rpClose").click();
  assert.deepEqual(found, []);
});

test("keyboard shortcuts (Alt+1…9) open tabs", async () => {
  for (const [k, t] of [["1", "overview"], ["5", "treat"], ["6", "plan"], ["3", "triage"]]) {
    doc.dispatchEvent(new app.window.KeyboardEvent("keydown", { key: k, altKey: true, bubbles: true }));
    await sleep(10);
    assert.equal(app.window.location.hash, `#${t}`);
  }
});

test("selecting a control re-runs the numbers", async () => {
  app.js("loadPreset(0);S.scen.type='ransomware';applyScenarioDefaults('ransomware');recompute(true)");
  const before = app.get("{res:R.res.mean,cost:R.eff.cost,n:R.eff.n}");
  app.js("S.ctl=S.ctl.filter(id=>id!=='ir');recompute(true)");
  const after = app.get("{res:R.res.mean,cost:R.eff.cost,n:R.eff.n}");
  assert.equal(after.n, before.n - 1);
  assert.ok(after.cost < before.cost);
  assert.ok(after.res >= before.res);
});

test("the 90-day plan exports as CSV with one row per priority", () => {
  app.js("renderPlan(true)");
  const csv = app.js("planCSV()");
  assert.equal(typeof csv, "string");
  assert.ok(csv.split("\n").length >= app.js("PRIOS.length") + 1);
});

test("accessibility: every visible control and chart has a name, in both languages", async () => {
  for (const lang of ["ar", "en"]) {
    await setLang(lang);
    await visitAll();
    const named = el => (el.getAttribute("aria-label") || el.getAttribute("title") || el.textContent || "").trim() || (el.labels && [...el.labels].some(l => l.textContent.trim()));
    const hidden = el => el.closest('.modal:not(.on), [hidden], [aria-hidden="true"]');
    const missing = [...doc.querySelectorAll("button,a[href],input:not([type=hidden]),select,textarea,[contenteditable],canvas")]
      .filter(el => !hidden(el) && !named(el)).map(el => el.outerHTML.slice(0, 90));
    assert.deepEqual(missing, [], `${lang}: unnamed controls`);
    assert.ok([...doc.querySelectorAll('canvas:not([aria-hidden="true"])')].every(c => c.getAttribute("role") === "img"));
    assert.ok([...doc.querySelectorAll(".modal")].every(m => m.getAttribute("role") === "dialog"));
    // v6.0 has two navs (sidebar and phone bar): each marks only the current tab
    const cur = [...doc.querySelectorAll('a[data-t][aria-current="page"]')];
    assert.ok(cur.length >= 1 && cur.every(a => a.classList.contains("act")));
    assert.equal(doc.querySelectorAll('nav.snav a[aria-current="page"]').length, 1);
  }
});
