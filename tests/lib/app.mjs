// Loads index.html in jsdom and runs its script, so tests can call the real engine functions.
// Chart.js is not loaded (no network); a stub stands in for it, because the charts are drawing only.
import { JSDOM, VirtualConsole } from "jsdom";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const HTML = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
export const sleep = ms => new Promise(r => setTimeout(r, ms));

class ChartStub { constructor() {} destroy() {} update() {} resize() {} }
ChartStub.defaults = { font: {}, plugins: { legend: { labels: {} }, tooltip: {} }, scale: { grid: {} }, color: "" };

/**
 * @param {{saved?: any, lang?: string}} opts  saved: what localStorage holds before the app starts
 * @returns {Promise<{window: any, errors: string[], js: (code: string) => any, get: (code: string) => any, close: () => void}>}
 */
export async function loadApp(opts = {}) {
  const errors = [];
  const vc = new VirtualConsole();
  vc.on("jsdomError", e => errors.push(String((e && (e.detail?.message || e.message)) || e)));
  const dom = new JSDOM(HTML, {
    runScripts: "dangerously",
    pretendToBeVisual: true,
    url: "https://app.test/",
    virtualConsole: vc,
    beforeParse(w) {
      w.Chart = ChartStub;
      w.HTMLCanvasElement.prototype.getContext = () => null;
      w.matchMedia = () => ({ matches: false, addEventListener() {}, addListener() {}, removeEventListener() {} });
      w.scrollTo = () => {};
      w.URL.createObjectURL = () => "blob:test";
      w.URL.revokeObjectURL = () => {};
      try { w.localStorage.setItem("rcde_tour", "1"); } catch {}
      if (opts.saved !== undefined) w.localStorage.setItem("rcde_v2", typeof opts.saved === "string" ? opts.saved : JSON.stringify(opts.saved));
    },
  });
  const window = dom.window;
  await sleep(50);
  // Classic-script `let`/`const` bindings are not window properties, so reach them through eval.
  const js = code => window.eval(code);
  // get(): same as js() but copied out of the page as plain JSON (safe for deepStrictEqual).
  const get = code => { const t = window.eval(`JSON.stringify(${code})`); return t === undefined ? undefined : JSON.parse(t); };
  return { window, errors, js, get, close: () => window.close() };
}

/** A small seeded PRNG harness: draws n samples of fn(r) using the app's own rng(seed). */
export function draw(app, fnSrc, n, seed = 1) {
  return app.get(`(()=>{const r=rng(${seed}),f=${fnSrc},o=new Float64Array(${n});for(let i=0;i<${n};i++)o[i]=f(r);return Array.from(o);})()`);
}
export const mean = a => a.reduce((s, x) => s + x, 0) / a.length;
