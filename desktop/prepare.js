// Builds desktop/app/ from the web app so the desktop version runs fully offline:
// - copies ../index.html and the icons
// - serves Chart.js and the IBM Plex Sans Arabic font from local files instead of the CDN
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const APP = path.join(__dirname, "app");
const VENDOR = path.join(APP, "vendor");

fs.rmSync(APP, { recursive: true, force: true });
fs.mkdirSync(path.join(VENDOR, "files"), { recursive: true });

// Chart.js (same 4.4.x line the web version loads from cdnjs)
fs.copyFileSync(path.join(__dirname, "node_modules", "chart.js", "dist", "chart.umd.js"), path.join(VENDOR, "chart.umd.js"));

// IBM Plex Sans Arabic, weights 300–700, from @fontsource
const fontDir = path.join(__dirname, "node_modules", "@fontsource", "ibm-plex-sans-arabic");
let css = "";
for (const w of [300, 400, 500, 600, 700]) {
  css += fs.readFileSync(path.join(fontDir, `${w}.css`), "utf8").replace(/, url\(\.\/files\/[^)]+\.woff\) format\('woff'\)/g, "") + "\n";
}
for (const f of fs.readdirSync(path.join(fontDir, "files"))) {
  if (/-(300|400|500|600|700)-normal\.woff2$/.test(f)) fs.copyFileSync(path.join(fontDir, "files", f), path.join(VENDOR, "files", f));
}
fs.writeFileSync(path.join(VENDOR, "fonts.css"), css);

// index.html with local assets
let html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
const cdn = '<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>';
const gf = /<link href="https:\/\/fonts\.googleapis\.com\/css2\?family=IBM\+Plex\+Sans\+Arabic[^"]*" rel="stylesheet">/;
if (!html.includes(cdn) || !gf.test(html)) throw new Error("index.html: CDN tags not found — update prepare.js");
html = html
  .replace(cdn, '<script src="vendor/chart.umd.js"></script>')
  .replace(gf, '<link href="vendor/fonts.css" rel="stylesheet">')
  .replace('<link rel="preconnect" href="https://fonts.googleapis.com">\n', "")
  .replace('<link rel="manifest" href="manifest.webmanifest">\n', "");
fs.writeFileSync(path.join(APP, "index.html"), html);

fs.cpSync(path.join(ROOT, "icons"), path.join(APP, "icons"), { recursive: true });
fs.mkdirSync(path.join(__dirname, "build"), { recursive: true });
fs.copyFileSync(path.join(ROOT, "icons", "icon-512.png"), path.join(__dirname, "build", "icon.png"));
fs.copyFileSync(path.join(ROOT, "icons", "icon.ico"), path.join(__dirname, "build", "icon.ico")); // Windows exe + installer icon
console.log("desktop/app ready");
