// Saved, imported and portfolio state is untrusted input: it must never crash the app or inject markup.
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadApp, sleep } from "./lib/app.mjs";

const BAD_SAVES = [
  { org: { size: "huge" } },
  { org: {}, fair: { tef: "x" } },
  { org: {}, ctl: "mfa" },
  { org: { appetite: "abc" } },
  { org: {}, fair: { tef: [1, 2, 3] } },
  { org: {}, asset: null },
  { org: {}, scen: { type: "zzz", text: "hi" } },
  { org: { mPeople: 99, sector: "moon" }, bra: [1, 2], fair: { poa: [300, -5, 50], pl: [-1, 2, 3] } },
  { org: {}, portfolio: [{ name: 5, state: {} }, null, { name: "ok", type: "nope", rec: "x", inh: "1e3", state: { fair: "bad" } }] },
  { org: {}, raci: [["R", "<b>"]], plan: [{ cur: "\"><b class=\"xp\">x</b>", tgt: 9 }], stake: "no" },
  // v4.2+ modules
  { org: {}, scan: "x", vuln: { items: "y" }, tasks: [null, 5, "t"], svc: { sel: "all" }, bill: 7, history: [null, "h", { score: "NaN", mat: 99 }], scanSrc: { text: 3 } },
  { org: {}, scan: { targets: [null, 1] }, vuln: { items: [null], reports: "r" }, bill: { clients: [0, null] }, history: "no", portfolio: "no" },
];

test("the app starts cleanly from broken or old saved data", async () => {
  for (const saved of BAD_SAVES) {
    const app = await loadApp({ saved });
    await sleep(50);
    assert.deepEqual(app.errors, [], `start with ${JSON.stringify(saved)}`);
    const s = app.get("({size:S.org.size,type:S.scen.type,ctl:Array.isArray(S.ctl),inh:R.inh.mean,pf:S.portfolio.length})");
    assert.ok(["small", "medium", "large"].includes(s.size));
    assert.ok(s.ctl && isFinite(s.inh));
    // and every tab still renders
    for (const t of app.get("TABS")) { app.window.location.hash = t; await sleep(10); }
    app.js("renderPlan(false)");
    assert.equal(app.window.document.querySelector(".xp"), null, "markup from saved data was injected");
    assert.deepEqual(app.errors, [], `tabs with ${JSON.stringify(saved)}`);
    app.close();
  }
});

test("unreadable saved data is kept as a backup instead of being overwritten", async () => {
  const app = await loadApp({ saved: "{not json" });
  assert.equal(app.js("localStorage.getItem('rcde_v2_backup')"), "{not json");
  assert.deepEqual(app.errors, []);
  app.close();
});

test("cleanState keeps valid values, fixes bad ones and bounds numbers", async () => {
  const app = await loadApp();
  const c = app.get(`cleanState({org:{size:"large",mTech:7,appetite:-5,name:"Acme"},scen:{type:"cloud",sev:"Z"},asset:{cls:3,records:"1200"},
    fair:{tef:[9,1,4],poa:[120,50,-3],slef:150},ctl:["mfa","mfa","bogus","edr"],chosen:"x",memo:"transfer",preset:99})`);
  assert.equal(c.org.size, "large");
  assert.equal(c.org.name, "Acme");
  assert.equal(c.org.mTech, 5);
  assert.equal(c.org.appetite, 0);
  assert.equal(c.scen.type, "cloud");
  assert.equal(c.scen.sev, app.js("DEF.scen.sev"));
  assert.equal(c.asset.cls, "3");
  assert.equal(c.asset.records, 1200);
  assert.deepEqual(c.fair.tef, [1, 4, 9]);
  assert.deepEqual(c.fair.poa, [0, 50, 100]);
  assert.equal(c.fair.slef, 100);
  assert.deepEqual(c.ctl, ["mfa", "edr"]);
  assert.equal(c.chosen, null);
  assert.equal(c.memo, "transfer");
  assert.equal(c.preset, -1);
  app.close();
});

test("a normal project survives a save → load round trip unchanged", async () => {
  const app = await loadApp();
  app.js("loadPreset(2);S.scen.type=PRESETS[2].t;applyScenarioDefaults(S.scen.type);recompute(true);renderPlan(true);$('#btnPfSave').click();S.chosen='transfer';S.raci=raciDefault();S.raci[0][0]='C';S.analyzed=true");
  const s = app.get("S"), c = app.get("cleanState(JSON.parse(JSON.stringify(S)))");
  assert.deepEqual(c, s);
  app.close();
});

test("importing a project file restores it, and a broken file is refused without harm", async () => {
  const a = await loadApp();
  a.js("loadPreset(3);S.scen.type=PRESETS[3].t;applyScenarioDefaults(S.scen.type);S.org.name='Imported Co';recompute(true)");
  const file = a.js("JSON.stringify({app:'rcde',version:3,state:S})"), before = a.get("S.fair");
  a.close();

  const b = await loadApp();
  const imp = async text => { await b.js(`$("#fileIn").onchange({target:{files:[{text:async()=>${JSON.stringify(text)}}],value:""}})`); await sleep(30); };
  await imp(file);
  assert.equal(b.js("S.org.name"), "Imported Co");
  assert.deepEqual(b.get("S.fair"), before);
  await imp(JSON.stringify({ app: "rcde", state: { org: { size: 1 }, fair: { tef: "x" }, ctl: 7, asset: 3 } }));
  assert.ok(["small", "medium", "large"].includes(b.js("S.org.size")));
  await imp("this is not json");
  assert.deepEqual(b.errors, []);
  b.close();
});

test("switching to a workspace with broken saved data opens it safely", async () => {
  const app = await loadApp();
  app.js(`(()=>{const id="wbad";WS.list.push({id,name:"bad",updated:todayStr()});wsSave();
    localStorage.setItem("rcde_ws_"+id,JSON.stringify({org:{size:"huge",mPeople:"x"},fair:{tef:"x"},ctl:"mfa",tasks:"t",scan:1,
      plan:[{cur:'"><b class="xp">x</b>'}]}));wsSwitch(id);})()`);
  await sleep(30);
  assert.ok(["small", "medium", "large"].includes(app.js("S.org.size")));
  assert.ok(isFinite(app.js("R.inh.mean")));
  for (const t of app.get("TABS")) { app.window.location.hash = t; await sleep(10); }
  app.js("renderPlan(false)");
  assert.equal(app.window.document.querySelector(".xp"), null);
  assert.deepEqual(app.errors, []);
  app.close();
});

test("posture history from an imported file is shown as text in the history panel and before/after report", async () => {
  const app = await loadApp();
  const X = '<b class="xp">X</b>';
  const hist = [0, 1, 2].map(i => ({ d: `<b class="xp">${i}`, t: i, name: X, type: "ransomware", score: X, inh: 1e6, res: 5e5, res90: 8e5, app: 2e6, mat: 2.5 }));
  const file = JSON.stringify({ app: "rcde", state: { ...app.get("S"), history: hist } });
  await app.js(`$("#fileIn").onchange({target:{files:[{text:async()=>${JSON.stringify(file)}}],value:""}})`); await sleep(30);
  assert.equal(app.js("S.history.length"), 3);
  app.window.location.hash = "overview"; await sleep(10);
  app.js("renderHistory();openCompare();const d=document.createElement('div');d.id='cmpTest';d.innerHTML=buildCompareReport(0,2);document.body.append(d)");
  assert.equal(app.window.document.querySelectorAll(".xp").length, 0);
  assert.deepEqual(app.errors, []);
  app.close();
});

test("user text, AI text and portfolio names are always shown as text, never as markup", async () => {
  const app = await loadApp();
  const P = '<b class=\\"xp\\">X</b>';
  app.js(`S.asset.name="${P}";S.scen.text="${P}";S.org.name="${P}";recompute(true);$("#btnPfSave").click();`);
  app.js(`AI={lang:LANG,scenarioType:"ransomware",summary:"${P}",pestle:{P:"${P}",E:"${P}",S:"${P}",T:"${P}",L:"${P}",En:"${P}"},fair:{rationale:"${P}"},
    treatment:{mitigate:"${P}",transfer:"${P}",avoid:"${P}",accept:"${P}"},resilience:{dwell:["${P}"],csirt:["${P}"],bcdr:["${P}"]},
    policy:{level:2,title:"${P}",rationale:"${P}"},awareness:{title:"${P}",body:"${P}"},board:["${P}","${P}"],
    plan:[{priority:"culture",goals:"${P}",metric:"${P}",m30:"${P}"}]};recompute(false);renderPlan(true);`);
  for (const t of app.get("TABS")) { app.window.location.hash = t; await sleep(10); }
  app.js(`$("#btnReport").click()`);
  await sleep(50);
  assert.equal(app.window.document.querySelectorAll(".xp").length, 0);
  assert.deepEqual(app.errors, []);
  app.close();
});

test("quarterly review groups snapshots by calendar quarter with quarter-on-quarter change", async () => {
  const app = await loadApp();
  const Q = app.get(`histQuarters([
    {d:"2026-01-10",name:"A",type:"ransomware",score:50,res:900000},
    {d:"2026-02-20",name:"A",type:"ransomware",score:58,res:700000},
    {d:"2026-03-05",name:"B",type:"cloud",score:60,res:300000},
    {d:"2026-04-02",name:"A",type:"ransomware",score:71,res:400000},
    {d:"bad"},null])`);
  assert.deepEqual(Q.map(q => q.k), ["2026-Q1", "2026-Q2"]);
  assert.equal(Q[0].score, 60, "posture of the quarter's last snapshot");
  assert.equal(Q[0].res, 700000 + 300000, "latest residual of each scenario, summed");
  assert.equal(Q[0].n, 3); assert.equal(Q[0].dScore, null);
  assert.equal(Q[1].dScore, 11); assert.equal(Q[1].dRes, 400000 - 1000000);
  assert.ok(app.get(`quarterTableHTML(histQuarters([{d:"2026-01-10",name:"A",type:"x",score:5,res:1}]))`).includes("2026-Q1"));
  assert.deepEqual(app.errors, []);
  app.close();
});
