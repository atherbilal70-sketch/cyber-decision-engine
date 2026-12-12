# CLAUDE.md — Cybersecurity Decision Engine (محرك القرارات للأمن السيبراني)

Owner: student **Ather Bilal Mohammed (أثير بلال محمد)**. The owner speaks Iraqi Arabic; reply to him in Arabic (Iraqi dialect is fine) unless he writes in English.

## What this project is
A bilingual (Arabic RTL / English LTR), dark-themed, single-page web app that turns a cybersecurity scenario into
financial risk numbers (Open FAIR + Monte Carlo), a treatment decision (accept / mitigate / transfer / avoid),
RACI roles, policy guidance and a 90-day plan. Method: Dan Blum, *Rational Cybersecurity for Business* (Apress 2020, CC BY 4.0).

Live site: GitHub Pages from `main` / root → https://atherbilal70-sketch.github.io/cyber-decision-engine/

## Hard constraints
- **Everything lives in `index.html`** (HTML + CSS + JS). No build step, no framework, no server. Keep it that way unless the owner asks.
- Only external loads: Chart.js 4.4.1 from cdnjs, IBM Plex Sans Arabic from Google Fonts, and `fetch` to `https://api.anthropic.com/v1/messages` (bring-your-own-key AI).
- The page must also work as a claude.ai artifact: there `window.claude.use("sample")` (AI) and `use("downloads")` exist, `window.print()`/`alert()`/`confirm()` do not work, and fetch to other hosts is blocked. Always keep the fallbacks (`SAMPLE` → `API_KEY` → local engine; `DL` → Blob download → clipboard).
- **Never remove the footer credit** "تم إعداده بواسطة الطالب أثير بلال محمد / Prepared by student Ather Bilal Mohammed" (footer, tour last slide, executive report).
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
| `v4: …` | control-mix optimizer (`optimizeControls`, `renderOpt`, `OPT`; uses `ctlEffects(ids)` + `simulate`), keyboard shortcuts. Design tokens live in the `v4 executive layer` CSS block (ink + champagne gold; `--grad` is gold, so text on it is dark `#1d1608`). Each tab starts with a `.pagehead`. Controls carry `ecc` (Saudi NCA ECC-1:2018 subdomain) via the `ECC` map |
| `Tabs routing` / `Init` | `TABS` (hash routes: overview, calibrate, triage, fair, treat, plan), splash, tour on first visit |

Data flow: inputs bind via `data-k="path.in.S"` → `onChange` → `recompute(runSim)` → all tabs re-render. `analyze()` classifies the scenario, applies defaults, recomputes, then calls the AI if available, and routes to `#overview`.

## How to test
Engine, decision, saved-state and UI tests run in Node with jsdom (no browser), and on every push/PR in GitHub Actions:
```bash
npm install && npm test          # tests/*.test.mjs — loads index.html and calls the real functions
```
Add a test with every change to the maths, the decision rule or the saved state. `tests/lib/app.mjs` loads the page;
`app.js(code)` runs code in it and `app.get(code)` returns the value as plain JSON.
Saved/imported state goes through `cleanState()` (in the `State` banner) — add new state fields there too.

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
- Bump the version badge (`<span class="ver">v4.0</span>`), footer version text and README when shipping a release.
- Refresh `docs/*.png` screenshots when the UI changes noticeably (README and the OG preview use them).

## Ideas backlog (from the owner's roadmap)
- Real case study with published breach figures to validate the model
- PWA / offline install (manifest + service worker; skip SW inside claude.ai)
- Regional compliance frameworks: Saudi NCA ECC done in v4.0; Central Bank of Iraq guidance still open (needs verified clause IDs)
- Shared multi-user portfolio (needs a backend or artifact database)
- Quarterly snapshots to track posture over time
