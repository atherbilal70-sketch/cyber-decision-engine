"""Smoke test for the Cybersecurity Decision Engine.

Loads index.html in Chromium (desktop + mobile), skips the welcome tour, analyzes three
preset scenarios, saves them to the portfolio, switches AR/EN, opens the executive report and
runs the control optimizer and exports the project. Fails (exit 1) on any page error. Screenshots go to tests/out/.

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
    # v4: control-mix optimizer + keyboard shortcut
    await pg.keyboard.press("5")
    await pg.wait_for_timeout(300)
    assert await pg.evaluate("location.hash") == "#treat", "shortcut 5 should open the treatment tab"
    await pg.click("#btnOpt")
    await pg.wait_for_function("OPT !== null", timeout=60000)
    assert await pg.evaluate("OPT.net >= OPT.now.net - 1"), "optimizer should not be worse than the current mix"
    if await pg.is_enabled("#btnOptApply"):
        await pg.click("#btnOptApply")
        await pg.wait_for_timeout(500)
        assert await pg.evaluate("S.ctl.length") == await pg.evaluate("OPT.ids.length")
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
    await pg.evaluate("location.hash='overview'")
    await pg.wait_for_timeout(300)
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
