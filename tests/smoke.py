"""Smoke test for the Cybersecurity Decision Engine.

Loads index.html in Chromium (desktop + mobile), skips the welcome tour, analyzes three
preset scenarios, saves them to the portfolio, switches AR/EN, opens the executive report and
exports the project. v4: also checks the sidebar / bottom navigation, the command palette, the
3D risk map, the hero globe and the regional (Iraq / Saudi / UAE) compliance rules.
v4.1: posture history, portfolio CSV export, project import and the Iraq-focused presets. Fails (exit 1) on any page error. Screenshots go to tests/out/.

Usage:  python tests/smoke.py
"""
import asyncio, pathlib, sys
from playwright.async_api import async_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = (ROOT / "index.html").as_uri()
OUT = ROOT / "tests" / "out"
LOCAL_CHART = ROOT / "node_modules" / "chart.js" / "dist" / "chart.umd.js"


async def run(browser, w, h, tag, errors):
    ctx = await browser.new_context(viewport={"width": w, "height": h}, accept_downloads=True)
    pg = await ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(f"[{tag}] {e}"))
    if LOCAL_CHART.exists():
        await pg.route("**/chart.umd.min.js", lambda r: r.fulfill(path=str(LOCAL_CHART), content_type="application/javascript"))
    await pg.route("**/fonts.googleapis.com/**", lambda r: r.abort())
    await pg.goto(PAGE)
    await pg.wait_for_timeout(1200)
    if await pg.is_visible("#tourSkip"):
        await pg.click("#tourSkip")
    for preset in ["0", "1", "5"]:
        await pg.evaluate("location.hash='triage'")
        await pg.wait_for_timeout(150)
        await pg.select_option("#preset", preset)
        await pg.click("#btnAnalyze")
        await pg.wait_for_timeout(1000)
        await pg.click("#btnPfSave")
        await pg.wait_for_timeout(150)
    assert await pg.evaluate("S.portfolio.length") == 3, "portfolio should hold 3 scenarios"
    for lang in ["ar", "en"]:
        await pg.click(f'.langsw button[data-lang="{lang}"]')
        await pg.wait_for_timeout(400)
        assert await pg.evaluate("document.documentElement.dir") == ("rtl" if lang == "ar" else "ltr")
        for tab in ["overview", "calibrate", "triage", "fair", "treat", "plan"]:
            await pg.evaluate(f"location.hash='{tab}'")
            await pg.wait_for_timeout(700)
            await pg.screenshot(path=str(OUT / f"{tag}-{lang}-{tab}.png"), full_page=True)
        await pg.click("#btnReport")
        await pg.wait_for_timeout(700)
        assert await pg.evaluate("document.querySelectorAll('#rpBody .rpt h2').length") >= 8, "report sections missing"
        await pg.click("#rpClose")
    # v4: navigation through the visible nav (sidebar on desktop, bottom bar on phones)
    nav = ".bnav" if w <= 720 else ".snav"
    await pg.click(f'{nav} a[data-t="fair"]')
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("location.hash") == "#fair", "nav link should route to #fair"
    assert await pg.is_visible("#pager a.nx"), "pager should offer the next step"
    # v4: command palette opens with Ctrl+K and runs the selected command
    await pg.keyboard.press("Control+k")
    await pg.wait_for_timeout(200)
    assert await pg.is_visible("#cmdIn"), "command palette should open"
    await pg.keyboard.type("RACI")
    await pg.keyboard.press("Enter")
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("location.hash") == "#treat", "palette should route to #treat"
    # v4: 3D map and globe draw on the dashboard
    await pg.evaluate("location.hash='overview'")
    await pg.wait_for_timeout(700)
    assert await pg.evaluate("MAP.items.length") >= 3, "3D map should show the saved scenarios"
    painted = await pg.evaluate("""(()=>{const c=document.getElementById('heat3d'),d=c.getContext('2d').getImageData(0,0,c.width,c.height).data;let n=0;for(let i=3;i<d.length;i+=4)if(d[i])n++;return n;})()""")
    assert painted > 1000, "3D map canvas is empty"
    assert await pg.evaluate("document.getElementById('globe').width") > 0, "globe canvas not drawn"
    # v4: regional compliance
    laws = await pg.evaluate("(()=>{const o={...S.org};S.org.region='sa';S.org.sector='finance';S.org.critical=true;const a=compliance();S.org.region='iq';const b=compliance();Object.assign(S.org,o);return [a,b];})()")
    assert "SAMA CSF" in laws[0] and "NCA ECC" in laws[0] and "KSA PDPL" in laws[0], laws[0]
    assert "CBI" in laws[1] and "GLBA" not in laws[1], laws[1]
    # v4.1: posture history, portfolio CSV, drag-and-drop import, Iraq presets
    assert await pg.evaluate("S.history.length") >= 3, "each analysis should record a posture snapshot"
    assert await pg.evaluate("!!charts.cHist2"), "posture trend chart missing"
    async with pg.expect_download() as dl_csv:
        await pg.click("#btnPfCsv")
    assert (await dl_csv.value).suggested_filename.endswith(".csv")
    assert await pg.evaluate("PRESETS.length") == 10
    ok = await pg.evaluate("""(async()=>{const j=JSON.stringify({app:'rcde',version:4,state:S});const n=S.portfolio.length;
      await importFile(new File([j],'p.json',{type:'application/json'}));return S.portfolio.length===n&&Array.isArray(S.history);})()""")
    assert ok, "importFile round-trip failed"
    # v4.2: scan tab (web build shows the "Windows app only" card)
    await pg.evaluate("location.hash='scan'")
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("!!document.querySelector('#scanApp .card')"), "scan tab should render"
    findings = await pg.evaluate("""(()=>{const r={domain:'x.test',https:{ok:true,headers:{server:'Apache/2.4.1'},cookies:[{name:'sid',secure:false,httpOnly:false}],generator:'WordPress 5.8'},
      http:{ok:true,redirectsToHttps:false},tls:{ok:true,authorized:true,protocol:'TLSv1.3',validTo:new Date(Date.now()+5*864e5).toUTCString()},dns:{mailDomain:'x.test',spf:[],dmarc:[],mx:['mx.x.test'],caa:[]},securityTxt:{contact:false}};
      const e=evalScan(r);return {grade:e.grade,keys:e.F.map(f=>f.k)};})()""")
    for k in ["exp", "hsts", "csp", "ver", "gen", "ck-s", "spf", "dmarc", "redir"]:
        assert k in findings["keys"], (k, findings)
    assert findings["grade"] == "F", findings
    # v4.3: company vulnerability reports — parse each fixture format, then demo + scenario hand-off
    FIX = ROOT / "tests" / "fixtures"
    for fname, fmt, n in [("sample.nessus", "Nessus", 3), ("sample-openvas.xml", "OpenVAS", 2), ("sample-defender.csv", "Defender", 4)]:
        txt = (FIX / fname).read_text(encoding="utf-8")
        r = await pg.evaluate("t=>{const r=parseReport(t);return {fmt:r.fmt,n:r.items.length,first:r.items[0]}}", txt)
        assert fmt in r["fmt"] and r["n"] == n, (fname, r)
    first = await pg.evaluate("t=>parseReport(t).items[0]", (FIX / "sample.nessus").read_text(encoding="utf-8"))
    assert first["sev"] == "C" and first["exploit"] and "CVE-2017-0144" in first["cves"], first
    await pg.evaluate("location.hash='vulns'")
    await pg.wait_for_timeout(300)
    await pg.click("#vDemo")
    await pg.wait_for_timeout(500)
    agg = await pg.evaluate("(()=>{const a=vulnAgg();return {n:a.list.length,top:a.list[0].name,hosts:a.hosts.size}})()")
    assert agg["n"] == 10 and agg["hosts"] > 5, agg
    await pg.screenshot(path=str(OUT / f"{tag}-vulns.png"))
    # v4.4: send vulnerabilities to the action plan, move a task, check the board
    await pg.click("#vTasks")
    await pg.wait_for_timeout(600)
    assert await pg.evaluate("location.hash") == "#tasks"
    n_tasks = await pg.evaluate("S.tasks.length")
    assert n_tasks >= 9, n_tasks
    await pg.click(".kb-col[data-col=todo] [data-tkm]")
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("S.tasks.filter(t=>t.status==='doing').length") == 1
    await pg.evaluate("S.tasks[1].due='2020-01-01';save()")
    await pg.screenshot(path=str(OUT / f"{tag}-tasks.png"))
    await pg.evaluate("location.hash='vulns'")
    await pg.wait_for_timeout(300)
    await pg.click("#vToEng")
    await pg.wait_for_timeout(1500)
    assert await pg.evaluate("document.querySelectorAll('#ovCC .cc').length") == 4, "command center tiles"
    await pg.click("#btnReport")
    await pg.wait_for_timeout(700)
    assert await pg.evaluate("document.querySelectorAll('#rpBody .rpt h2').length") >= 10, "report should include vulns + action plan sections"
    await pg.click("#rpClose")
    eng = await pg.evaluate("({hash:location.hash,type:S.scen.type,sev:S.scen.sev})")
    assert eng["hash"] == "#overview" and eng["type"] in ("ransomware", "vuln") and eng["sev"] == "C", eng
    # v4.5: workspaces — create a second organization, switch back, data stays separate
    first_name = await pg.evaluate("S.org.name")
    first_pf = await pg.evaluate("S.portfolio.length")
    await pg.evaluate("wsNew()")
    await pg.wait_for_timeout(1500)
    assert await pg.is_visible("#setupM .bx"), "setup wizard should open for a new organization"
    await pg.click("#suNext")  # skip the template step
    await pg.wait_for_timeout(300)
    await pg.fill("#suName", "Test Org")
    for _ in range(3):
        await pg.click("#suNext")
        await pg.wait_for_timeout(300)
    await pg.wait_for_timeout(1200)
    assert await pg.evaluate("S.org.name") == "Test Org" and await pg.evaluate("S.portfolio.length") == 0
    assert await pg.evaluate("WS.list.length") == 2
    first_id = await pg.evaluate("WS.list[0].id")
    await pg.evaluate(f"wsSwitch('{first_id}')")
    await pg.wait_for_timeout(1500)
    assert await pg.evaluate("S.org.name") == first_name and await pg.evaluate("S.portfolio.length") == first_pf, "switch back should restore the first organization"
    # v5.0: active-scan findings, threat intel badges, services documents
    act = await pg.evaluate("""(()=>{const r={domain:'x.test',https:{ok:true,headers:{},cookies:[]},http:{ok:false},tls:{ok:true,authorized:true,protocol:'TLSv1.3',validTo:new Date(Date.now()+90*864e5).toUTCString()},
      dns:{mailDomain:'x.test',spf:['v=spf1 -all'],dmarc:['v=DMARC1; p=reject'],mx:[],caa:['letsencrypt.org']},securityTxt:{contact:true},
      active:{ports:[{port:22,name:'SSH',banner:'SSH-2.0-OpenSSH_7.4'},{port:3389,name:'RDP',banner:''},{port:6379,name:'Redis',banner:''}],legacy:{tls10:true,tls11:false},exposures:['git','env'],
      vulns:[{ok:true,product:'openssh',version:'7.4',total:40,kevCount:1,maxCvss:9.8,top:[{id:'CVE-2023-38408',cvss:9.8,kev:true}]}]}};
      const e=evalScan(r);return {keys:e.F.map(f=>f.k),grade:e.grade};})()""")
    for k in ["port3389", "port6379", "legacy", "exp-git", "exp-env", "ver-openssh"]:
        assert k in act["keys"], (k, act)
    await pg.evaluate("location.hash='vulns'")
    await pg.wait_for_timeout(300)
    await pg.evaluate("S.vuln.intel={kev:{'CVE-2017-0144':{name:'SMBv1',ransom:true,due:'2022-01-01',added:'2021-11-03'}},epss:{'CVE-2017-0144':0.97},at:new Date().toISOString(),kevCount:1810};renderVulns()")
    await pg.wait_for_timeout(300)
    top = await pg.evaluate("(()=>{const a=vulnAgg();return {kev:a.kev,first:a.list[0].name,epss:a.list[0].epss}})()")
    assert top["kev"] == 1 and "EternalBlue" in top["first"] and top["epss"] == 0.97, top
    # v6.0: deep findings — vulnerable JS libs, mixed content, CORS, DNSSEC/DKIM, OWASP, grade breakdown
    deep = await pg.evaluate("""(()=>{const r={domain:'x.test',https:{ok:true,headers:{'access-control-allow-origin':'https://evil.com','access-control-allow-credentials':'true'},cookies:[]},http:{ok:true,redirectsToHttps:true},tls:{ok:true,authorized:true,protocol:'TLSv1.3',validTo:new Date(Date.now()+90*864e5).toUTCString()},
      dns:{mailDomain:'x.test',spf:['v=spf1 -all'],dmarc:['v=DMARC1; p=reject'],mx:['mx'],caa:['x']},securityTxt:{contact:true},
      libs:[{lib:'jquery',version:'1.8.2',vulns:[{severity:'medium',summary:'XSS',cve:['CVE-2020-11022']}]}],deep:{mixedContent:true,corsReflect:true,corsWildcard:false},mail:{mail:'x.test',dnssec:false,spf:'v=spf1 -all',spfLookups:2,dkim:null,mx:true}};
      const e=evalScan(r),bd=gradeBreakdown(e.F,e.P),ow=owaspSummary(e.F);
      return {keys:e.F.map(f=>f.k),grade:e.grade,catVuln:bd.vuln.score<100,owasp:ow.map(o=>o.k)};})()""")
    for k in ["lib-jquery", "mixed", "cors", "dnssec"]:
        assert k in deep["keys"], (k, deep)
    assert "A06" in deep["owasp"] and "A05" in deep["owasp"], deep
    assert await pg.evaluate("!!(kbFor('lib-jquery') && kbFor('takeover') && kbFor('dnssec'))"), "deep KB entries"
    # v5.2: sector templates, before/after report, billing & subscriptions
    assert await pg.evaluate("TEMPLATES.length") >= 8
    await pg.evaluate("openSetup()")
    await pg.wait_for_timeout(300)
    await pg.click("[data-tpl=bank]")
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("SU.sector") == "finance" and await pg.evaluate("_su") == 1, "template should set sector and advance"
    await pg.click("#suSkip")
    # billing
    await pg.evaluate("location.hash='billing'")
    await pg.wait_for_timeout(300)
    await pg.fill("#blName", "Test Bank")
    await pg.fill("#blFee", "3000")
    await pg.click("#blAdd")
    await pg.wait_for_timeout(300)
    bill = await pg.evaluate("(()=>{const s=billStats();return {n:s.n,mrr:s.mrr,next:S.bill.clients[0].next}})()")
    assert bill["n"] == 1 and bill["mrr"] == 3000 and bill["next"], bill
    await pg.click("[data-blpaid]")
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("S.bill.clients[0].lastPaid"), "paid should advance next date"
    await pg.click("[data-blinv]")
    await pg.wait_for_timeout(400)
    assert await pg.evaluate("document.querySelector('#rpBody .rpt').textContent.includes('Test Bank')"), "invoice should name the client"
    await pg.click("#rpClose")
    await pg.screenshot(path=str(OUT / f"{tag}-billing.png"))
    # before/after report
    await pg.evaluate("S.history=[{d:'2026-10-01',t:Date.now()-60*864e5,name:'A',type:'vuln',score:45,inh:5e6,res:2e6,res90:4e6,mat:2.2},{d:'2026-12-01',t:Date.now(),name:'A',type:'vuln',score:72,inh:5e6,res:900000,res90:2e6,mat:3.1}]")
    html = await pg.evaluate("buildCompareReport(0,1)")
    assert html and "+27" in html and ("قبل" in html or "Before" in html), "compare report"
    # v5.1: remediation knowledge base, benchmark, compliance coverage
    kb = await pg.evaluate("""(()=>{const a=kbFor('port3389'),b=kbFor('ver-openssh'),c=kbFor('exp-git'),v=kbForVuln('Apache Log4j Remote Code Execution (Log4Shell)');
      return {port:!!(a&&a.attack&&a.fix),ver:!!b,git:!!(c&&c.cmd),log4j:!!(v&&v.attack)}})()""")
    assert all(kb.values()), kb
    await pg.evaluate("ensureScan();S.scan.targets.push({id:1,domain:'x.test',hist:[{score:80,grade:'B'}]});save()")
    bench = await pg.evaluate("(()=>{const b=benchmark();return b?{my:b.my,peer:b.peer}:null})()")
    assert bench and bench["peer"] > 0, bench
    cov = await pg.evaluate("complianceCoverage().map(c=>c.fw)")
    assert "ISO" in cov and "NIST" in cov, cov
    await pg.evaluate("location.hash='overview'")
    await pg.wait_for_timeout(500)
    assert await pg.evaluate("document.querySelectorAll('#ovBench .card').length") == 2, "benchmark + coverage cards"
    await pg.evaluate("location.hash='services'")
    await pg.wait_for_timeout(400)
    await pg.screenshot(path=str(OUT / f"{tag}-services.png"))
    await pg.click("#svcProp")
    await pg.wait_for_timeout(500)
    assert await pg.evaluate("document.querySelectorAll('#rpBody .rpt h2').length") >= 8, "proposal sections"
    await pg.click("#rpClose")
    await pg.fill("[data-sa=scope]", "example.com")
    await pg.click("#svcAuth")
    await pg.wait_for_timeout(500)
    assert await pg.evaluate("document.querySelector('#rpBody .rpt').textContent.includes('example.com')"), "authorization letter scope"
    await pg.click("#rpClose")
    # v4.5: notification center
    await pg.evaluate("pushNote('info','Test note','body','tasks')")
    assert await pg.evaluate("!document.getElementById('bellN').hidden")
    await pg.click("#btnBell")
    await pg.wait_for_timeout(200)
    await pg.click("#notesL .nt")
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("location.hash") == "#tasks"
    await pg.evaluate("location.hash='overview'")
    await pg.wait_for_timeout(500)
    await pg.screenshot(path=str(OUT / f"{tag}-viewport-overview.png"))
    async with pg.expect_download() as dl:
        await pg.click("#btnExport")
    assert (await dl.value).suggested_filename.endswith(".json")
    await ctx.close()


async def main():
    OUT.mkdir(parents=True, exist_ok=True)
    errors = []
    async with async_playwright() as p:
        b = await p.chromium.launch()
        await run(b, 1440, 1000, "desktop", errors)
        await run(b, 390, 844, "mobile", errors)
        await b.close()
    if errors:
        print("FAIL — page errors:\n" + "\n".join(errors))
        sys.exit(1)
    print(f"OK — no page errors. Screenshots in {OUT}")


asyncio.run(main())
