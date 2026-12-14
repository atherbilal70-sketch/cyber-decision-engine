# CLAUDE.md — Cybersecurity Decision Engine (محرك القرارات للأمن السيبراني)

Owner: student **Ather Bilal Mohammed (أثير بلال محمد)**. The owner speaks Iraqi Arabic; reply to him in Arabic (Iraqi dialect is fine) unless he writes in English.

## What this project is
A bilingual (Arabic RTL / English LTR), dark-themed, single-page web app that turns a cybersecurity scenario into
financial risk numbers (Open FAIR + Monte Carlo), a treatment decision (accept / mitigate / transfer / avoid),
RACI roles, policy guidance and a 90-day plan. Method: Dan Blum, *Rational Cybersecurity for Business* (Apress 2020, CC BY 4.0).

Live site: GitHub Pages from `main` / root → https://atherbilal70-sketch.github.io/cyber-decision-engine/

## Hard constraints
- **Everything lives in `index.html`** (HTML + CSS + JS). No build step, no framework, no server. Keep it that way unless the owner asks.
  The only extra files are the PWA shell: `manifest.webmanifest`, `sw.js` (bump `VERSION` when shipping) and `icons/`.
  The service worker is registered only on https/localhost and never inside claude.ai.
- `desktop/` is the Windows app (Electron 33). `prepare.js` copies `../index.html` into `desktop/app/` and swaps the cdnjs Chart.js + Google Fonts tags for bundled copies — if those tags change, update `prepare.js`. Build: `cd desktop && npm install && npm run dist` → `desktop/dist/*.exe` (unsigned).
- Automated scan (v4.2): `desktop/scanner.js` does the PASSIVE check (HTTPS, TLS cert, headers, cookies, public DNS SPF/DMARC/CAA/MTA-STS, security.txt). v5.0 `desktop/active.js` adds the AUTHORIZED active mode (per-target `t.active`, needs the written-authorization checkbox): TCP connect to ~30 ports, banners, legacy-TLS test, content-validated GETs for exposed files (contents never stored). Keep it non-destructive: never add exploitation, brute force, fuzzing or DoS. `desktop/intel.js`: CISA KEV (24h cache), FIRST EPSS, NVD CPE version lookups (rate-limited 6.5 s), crt.sh subdomains — only public identifiers leave the device. Remediation KB (v5.1): `KB`/`KBV` in index.html map finding keys and CVE-name keywords to {attack, fix, cmd, verify, effort, ref}; `kbFor()`/`kbForVuln()` resolve, `kbDrawerHTML()` renders the expandable drawer (educational defence only — never add working exploits). `benchmark()` compares to `PEER[sector]`; `complianceCoverage()` maps open findings' controls (via `CTL_FW`) to framework families. Sector templates (v5.2): `TEMPLATES` fill the setup wizard's new step 0 (`applyTemplate` → SU + `_preset`). Before/after report: `buildCompareReport(aIdx,bIdx)` over `S.history`, via `openCompare` modal. Billing: `S.bill.clients` {id,name,svc,fee,recurring,next,status}; `billStats()` computes MRR/ARR; `buildInvoice()` generates a printable invoice; the ✓ button (`addMonths`) advances `next`. Deep security (v6.0): `desktop/websec.js` — vulnerable JS libs via retire.js DB (`vulnLibs`, cached 7d, `retire-fallback.json` offline), subdomain takeover fingerprints (`takeover`, IPC `asm:takeover`), deep DNS/email (`dnsEmailDeep`: DNSSEC via DoH, DKIM selector probe, SPF lookup count). Scanner adds `r.libs/r.deep/r.mail`. Frontend `evalDeep()` turns them into findings; `gradeBreakdown()` scores per category (FCAT); `owaspSummary()` maps keys to OWASP Top 10 (OWASP map). Keep all of it non-destructive. Builds go to `desktop/release/<version>/`. `preload.js` exposes `window.desktop` (scan, notify, background/tray). In the page, `DESK` is null on the web, so the `#scan` tab shows a download card there; `evalScan(raw)` turns raw facts into bilingual findings at render time, and every remote string must go through `esc()`. Targets live in `S.scan` and need the ownership confirmation.
- Agentic SOAR (v6.1, `#soar`, banner `v6.1: Agentic SOAR`): state `S.soar` {assets, intel, cases, acts, events, logs, audit, pb, kill, every, digest} cleaned by `cleanSoar()` (literals only — it runs during load). `soarRun(why)` is the agent pipeline (intel → asset → corr → inv → resp → sup); `classify()`/`vin()`/`vcmp()` match product + version ranges and keep potential / vulnerable / compromised apart (an advisory with no versions is never "vulnerable"); `parseLogs()` (Suricata, Wazuh, Zeek, CSV, text), `parseIntel()` (CISA KEV, MISP, CSV), `parseAssets()`; `soarScore()` weighs exploitation, exposure, criticality, impact and confidence (not CVSS). Playbooks `SOAR_PB`; disruptive types `SOAR_DIS` (block/isolate/revoke) go to `pending` unless pre-authorized, and the app only prepares commands + rollback — the operator confirms (`soarAct`). Never make the app execute changes on the user's systems, never drop the approval step, keep `o.kill` honoured. Desktop feed: `intel.feed(days)` → IPC `intel:feed` → `DESK.feed`. Demo `soarDemo()` uses fictional IDs `SIM-2026-…` and documentation IPs/domains. Tests: `tests/soar.test.mjs`.
- Case studies (v6.2, `#cases`, banner `v6.2: Case studies`): `CASES` holds published breaches (published figures + https sources only, never invented numbers). `caseBacktest(c)` samples single-event loss magnitude from `SCTYPES[type]` at `SIZE.large` (default) and scaled by `rev / CASE_REF` (US$1B); `caseVerdict(pct)` labels P5–P99 as within range; `loadCase(id)` loads a case into the engine with scaled ranges. Keep the result honest (default 0/5, scaled 3/5, BEC beyond P99) — do not tune the data to make it fit. Tests: `tests/cases.test.mjs`.
- Control-mix optimizer (ported from v4.0 in v6.2, `#treat` card `#optCard`): `optimizeControls(budget)` greedy search with `netOf()` (3,000 draws), result in `OPT` (a `var`, reset in `renderAll()` when `S.fair` or the language changes), `renderOpt()`, Apply → `S.ctl`.
- Quarterly review (v6.2): `histQuarters(S.history)` groups snapshots by calendar quarter (last posture score, summed latest residual per scenario, QoQ change); `quarterTableHTML(Q, forReport)` renders it in `renderHistory()` and in `reportExtra()` when there are ≥2 quarters.
- Company vulnerabilities (v4.3, `#vulns`, works on web + desktop): `parseReport()` reads Nessus `.nessus`, OpenVAS/Greenbone XML and CSV exports (Nessus, OpenVAS, Microsoft Defender, generic) into `S.vuln.items`; `vulnAgg()` groups by vulnerability and sets fix windows from `RMX`. Reports never leave the device; the AI prompt gets aggregated names/CVEs and host COUNTS only — keep it that way. Fixtures: `tests/fixtures/`.
- Action plan (v4.4, `#tasks`): `S.tasks` items `{id,key,title(string|[ar,en]),src,sev,owner(ROLES index),due,status}`; `addTasks()` dedupes by `key`; due dates come from `RMX`. Dashboard command center = `renderCC()`; report extra sections = `reportExtra()` (numbering via `_rptNo`). Workspaces (v4.5): active org in `rcde_v2`, others in `rcde_ws_<id>`, list in `rcde_wsl` (`WS`); switch with `wsSwitch()`, never write another org's data into `S`. Setup wizard `openSetup()`; notifications `pushNote()` (global `rcde_notes`). Desktop PDF: `report:pdf` IPC renders `reportDoc('%%FONTS%%')` offline; `RCDE_PDF_OUT` env var skips the save dialog in tests only. Desktop backups: `backup:save` IPC → Documents\Cyber Decision Engine Backups (latest 14).
- Only external loads: Chart.js 4.4.1 from cdnjs, IBM Plex Sans Arabic from Google Fonts, and `fetch` to `https://api.anthropic.com/v1/messages` (bring-your-own-key AI).
- The page must also work as a claude.ai artifact: there `window.claude.use("sample")` (AI) and `use("downloads")` exist, `window.print()`/`alert()`/`confirm()` do not work, and fetch to other hosts is blocked. Always keep the fallbacks (`SAMPLE` → `API_KEY` → local engine; `DL` → Blob download → clipboard).
- The owner asked (Dec 2026) to REMOVE the "تم إعداده بواسطة الطالب أثير بلال محمد" credit from the app (sidebar, footer, tour, reports, authorization letter, exe metadata) so he can share it. Do not add it back unless he asks. (The README may still name him as the author.)
- Default numbers are illustrative estimates — keep the disclaimer in the footer and report.
- Never put an API key in code. The user's key is stored only in sessionStorage/localStorage of their browser.

## Bilingual conventions (must follow for every new string)
- `LANG` is `"ar"` or `"en"`; `L(ar, en)` returns the right string; `P([ar,en])` picks from a pair; `N(obj,"n")` reads `obj.n` / `obj.nE`.
- Static HTML: write Arabic as content and English in `data-en="..."`. `applyStatic()` swaps them and flips `dir`.
- Charts: use `RTL()` for `reverse` on x-axes and `position` of y-axes.
- AI output is tagged with `AI.lang`; `AIx()` only returns it when it matches the current language.
- Icons: `ICO("name")` returns inline SVG; static spans use `data-i="name"` and `fillIcons()`. Add new icons to `ICONS`.

## Code map (search these banner comments in index.html)
| Banner | Contents |
|---|---|
| `Language` / `Utilities` | `L`, `N`, `P`, `applyStatic`, `money`, `pct`, `todayStr`, `toast` |
| `Reference data` | `SCTYPES` (scenario types + FAIR defaults + keywords), `PRESETS`, `CTL` (20 controls with ISO/NIST/COBIT/CCM + effects), `PRIOS`, `ROLES`, `ACTS` (RACI), `PYR`, `BRAQ`, `RMX` |
| `State` | `DEF` defaults, `S` (persisted to localStorage `rcde_v2`), `AI`, `R` (computed results) |
| `Engine: …` | governance tree, compliance map, Pareto weights, ARP, BRA, PERT/Poisson Monte Carlo (`simulate`, `runMC`), `applyScenarioDefaults`, `recommend` |
| `Text generators` | PESTLE, treatment texts, memo, awareness, culture, board cards, plan |
| `Recompute & render` | `recompute()` → `renderAll()` → `renderT1..T5`, `renderSens`, `renderOverview` |
| `AI` | BYOK settings modal, `callClaudeAPI`, `aiPrompt`, `aiAnalyze` |
| `v3: …` | icons, count-up, sensitivity tornado, executive overview + gauge, portfolio, export/import/new, executive report (`buildReport`, `RPT_CSS`), welcome tour |
| `v4: …` | extra icons, `TABMETA` + `renderChrome` (page title, pager), sidebar rail, 3D tilt, hero globe (`GLOBE`, `drawGlobe`), 3D risk map (`MAP`, `renderMap3d`, `drawMap3d`), command palette (`commands`, Ctrl K), PWA install / offline / `registerSW` |
| `Tabs routing` / `Init` | `TABS` (hash routes: overview, calibrate, triage, fair, treat, plan), `route()` toggles every `a[data-t]` (sidebar `.snav` + phone `.bnav`), splash, tour on first visit |

Data flow: inputs bind via `data-k="path.in.S"` → `onChange` → `recompute(runSim)` → all tabs re-render. `analyze()` classifies the scenario, applies defaults, recomputes, then calls the AI if available, and routes to `#overview`.

## How to test
Engine, decision, saved-state and UI tests run in Node with jsdom (no browser), and on every push/PR in GitHub Actions:
```bash
npm install && npm test          # tests/*.test.mjs — loads index.html and calls the real functions
```
Add a test with every change to the maths, the decision rule or the saved state. `tests/lib/app.mjs` loads the page;
`app.js(code)` runs code in it and `app.get(code)` returns the value as plain JSON.
Saved, imported, workspace and portfolio state goes through `cleanState()` (in the `State` banner) — add new state fields there too.
Control model (v3.1, ported in v6.2): `ctlEffects()` returns `{tef, vf, lm, sl, cost, n}`; each control multiplies vulnerability by `1-min(.5, rs*.025*f)` (floor .25) — never go back to adding resistance points (it made residual collapse to ~0).

Real-browser smoke test (desktop + mobile screenshots):
```bash
pip install playwright && python -m playwright install chromium   # once
python tests/smoke.py            # loads both languages, runs analyze, portfolio, report, export; fails on any JS error
```
If cdnjs is unreachable in your environment, run `npm i --no-save chart.js@4.4.1` first — the test then serves Chart.js from `node_modules`.
After visual changes, look at the screenshots the test writes to `tests/out/` (desktop + mobile, AR + EN).

## Git & release
- Work on a branch and open a PR unless the owner asks to push to `main`; pushing to `main` redeploys the live site.
- Commit messages in Arabic, short summary line + bullet list.
- Bump the version badge (`<span class="ver">v6.2</span>`), footer version text and README when shipping a release.
- Refresh `docs/*.png` screenshots when the UI changes noticeably (README and the OG preview use them).

## Ideas backlog (from the owner's roadmap)
- Real case study with published breach figures to validate the model
- Shared multi-user portfolio (needs a backend or artifact database)
- Quarterly snapshots to track posture over time
