// Desktop shell for the Cybersecurity Decision Engine (Electron).
// The whole app is app/index.html; this file opens it in a native window and adds what a web page
// cannot do: passive domain scans (scanner.js), system notifications, a tray icon so scheduled
// scans keep running in the background, and an optional "start with Windows" setting.
const { app, BrowserWindow, Menu, Tray, Notification, ipcMain, shell, nativeTheme, nativeImage, dialog } = require("electron");
const { pathToFileURL } = require("url");
const path = require("path");
const fs = require("fs");
const { scan } = require("./scanner");
const intel = require("./intel");
const websec = require("./websec");

const APP_ID = "io.github.atherbilal70.cyberdecisionengine";
if (!app.requestSingleInstanceLock()) app.quit();
app.setAppUserModelId(APP_ID);

const file = (n) => path.join(app.getPath("userData"), n);
const readJSON = (n, d) => { try { return JSON.parse(fs.readFileSync(file(n), "utf8")); } catch { return d; } };
const writeJSON = (n, v) => { try { fs.writeFileSync(file(n), JSON.stringify(v)); } catch {} };

let win, tray, quitting = false;
let bg = readJSON("background.json", { keepInTray: false, startWithWindows: false });
const startHidden = process.argv.includes("--hidden");
const ICON = path.join(__dirname, "app", "icons", "icon-512.png");

function createWindow(hidden = startHidden) {
  const b = readJSON("window.json", { width: 1400, height: 900 });
  nativeTheme.themeSource = "dark";
  win = new BrowserWindow({
    ...b, minWidth: 380, minHeight: 600, backgroundColor: "#0a0f1c",
    title: "محرك القرارات للأمن السيبراني", icon: ICON, autoHideMenuBar: true, show: false,
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true, spellcheck: false, preload: path.join(__dirname, "preload.js") }
  });
  if (b.maximized) win.maximize();
  win.loadFile(path.join(__dirname, "app", "index.html"));
  win.once("ready-to-show", () => { if (!hidden) win.show(); });

  // Links to other sites (GitHub, Anthropic console) open in the normal browser
  win.webContents.setWindowOpenHandler(({ url }) => { if (/^https?:/.test(url)) shell.openExternal(url); return { action: "deny" }; });
  win.webContents.on("will-navigate", (e, url) => { if (!url.startsWith("file:")) { e.preventDefault(); shell.openExternal(url); } });

  // If the page is ever destroyed while background mode is on, bring it back hidden so scheduled scans keep running
  win.on("closed", () => { win = null; if (bg.keepInTray && !quitting) createWindow(true); });
  win.on("close", (e) => {
    writeJSON("window.json", { ...win.getNormalBounds(), maximized: win.isMaximized() });
    if (bg.keepInTray && !quitting) {
      e.preventDefault(); win.hide();
      if (!bg._hinted) { bg._hinted = true; writeJSON("background.json", bg); notify("يعمل في الخلفية", "سيستمر الفحص التلقائي. افتح البرنامج من أيقونته بجانب الساعة."); }
    }
  });
}

function showWin() { if (!win) createWindow(true); if (win.isMinimized()) win.restore(); win.show(); win.focus(); }
function notify(title, body) {
  if (!Notification.isSupported()) return false;
  const n = new Notification({ title, body, icon: ICON });
  n.on("click", showWin); n.show(); return true;
}

function updateTray() {
  if (bg.keepInTray && !tray) {
    tray = new Tray(nativeImage.createFromPath(ICON).resize({ width: 16, height: 16 }));
    tray.setToolTip("محرك القرارات للأمن السيبراني");
    tray.on("click", showWin);
    tray.setContextMenu(Menu.buildFromTemplate([
      { label: "فتح / Open", click: showWin },
      { label: "افحص الآن / Scan now", click: () => { showWin(); win.webContents.send("scan:now"); } },
      { type: "separator" },
      { label: "خروج / Quit", click: () => { quitting = true; app.quit(); } }
    ]));
  } else if (!bg.keepInTray && tray) { tray.destroy(); tray = null; }
}

function applyLogin() {
  if (!app.isPackaged) return; // only the installed app registers itself
  app.setLoginItemSettings({ openAtLogin: !!bg.startWithWindows, args: ["--hidden"] });
}

ipcMain.handle("app:version", () => app.getVersion());
// Daily project backups in Documents\Cyber Decision Engine Backups (keeps the latest 14)
const BK = () => path.join(app.getPath("documents"), "Cyber Decision Engine Backups");
ipcMain.handle("backup:save", (_e, json) => {
  try {
    if (typeof json !== "string" || json.length > 50e6 || !json.startsWith('{"app":"rcde"')) return { ok: false, error: "invalid" };
    fs.mkdirSync(BK(), { recursive: true });
    const f = path.join(BK(), `rcde-backup-${new Date().toISOString().slice(0, 10)}.json`);
    fs.writeFileSync(f, json);
    const old = fs.readdirSync(BK()).filter((n) => /^rcde-backup-\d{4}-\d{2}-\d{2}\.json$/.test(n)).sort().reverse().slice(14);
    old.forEach((n) => fs.unlinkSync(path.join(BK(), n)));
    return { ok: true, file: f };
  } catch (e) { return { ok: false, error: String(e && e.message || e) }; }
});
// Executive report → PDF (rendered offline with the bundled Arabic font)
ipcMain.handle("report:pdf", async (_e, { html, name }) => {
  if (typeof html !== "string" || !html.startsWith("<!DOCTYPE html>") || html.length > 30e6) return { ok: false, error: "invalid" };
  const fonts = pathToFileURL(path.join(__dirname, "app", "vendor", "fonts.css")).href;
  const tmp = path.join(app.getPath("temp"), `rcde-report-${Date.now()}.html`);
  let pw;
  try {
    fs.writeFileSync(tmp, html.replace("%%FONTS%%", fonts));
    pw = new BrowserWindow({ show: false, webPreferences: { sandbox: true, contextIsolation: true, javascript: true } });
    pw.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    pw.webContents.on("will-navigate", (e) => e.preventDefault());
    await pw.loadFile(tmp);
    await pw.webContents.executeJavaScript("document.fonts.ready.then(()=>true)");
    const pdf = await pw.webContents.printToPDF({ pageSize: "A4", printBackground: true, margins: { marginType: "default" } });
    if (process.env.RCDE_PDF_OUT) { fs.writeFileSync(process.env.RCDE_PDF_OUT, pdf); return { ok: true, file: process.env.RCDE_PDF_OUT }; } // automated tests only
    const r = await dialog.showSaveDialog(win, { defaultPath: path.join(app.getPath("documents"), String(name || "report.pdf").replace(/[\\/:*?"<>|]/g, "-")), filters: [{ name: "PDF", extensions: ["pdf"] }] });
    if (r.canceled || !r.filePath) return { ok: false, error: "cancelled" };
    fs.writeFileSync(r.filePath, pdf);
    shell.openPath(r.filePath);
    return { ok: true, file: r.filePath };
  } catch (e) { return { ok: false, error: String(e && e.message || e) }; }
  finally { if (pw) pw.destroy(); try { fs.unlinkSync(tmp); } catch {} }
});
ipcMain.handle("backup:open", () => { fs.mkdirSync(BK(), { recursive: true }); return shell.openPath(BK()); });
ipcMain.handle("scan:domain", (_e, domain, opts) => scan(domain, { active: !!(opts && opts.active) }).catch((e) => ({ ok: false, error: String(e && e.message || e) })));
ipcMain.handle("intel:enrich", (_e, cves) => intel.enrich(Array.isArray(cves) ? cves.map(String) : []).catch((e) => ({ ok: false, error: String(e && e.message || e) })));
ipcMain.handle("intel:feed", (_e, days) => intel.feed(days).catch((e) => ({ ok: false, error: String(e && e.message || e) })));
ipcMain.handle("asm:subdomains", (_e, d) => intel.subdomains(String(d || "")).catch((e) => ({ ok: false, error: String(e && e.message || e) })));
ipcMain.handle("asm:takeover", async (_e, names) => { const list = (Array.isArray(names) ? names : []).slice(0, 150); const out = []; for (const n of list) { try { const r = await websec.takeover(String(n)); if (r) out.push(r); } catch {} } return { ok: true, vulnerable: out }; });
ipcMain.handle("app:notify", (_e, { title, body }) => notify(String(title).slice(0, 120), String(body).slice(0, 300)));
ipcMain.handle("app:background:get", () => ({ keepInTray: !!bg.keepInTray, startWithWindows: !!bg.startWithWindows, packaged: app.isPackaged }));
ipcMain.handle("app:background", (_e, o) => {
  bg = { ...bg, keepInTray: !!o.keepInTray, startWithWindows: !!o.startWithWindows && !!o.keepInTray };
  writeJSON("background.json", bg); updateTray(); applyLogin();
  return { keepInTray: bg.keepInTray, startWithWindows: bg.startWithWindows, packaged: app.isPackaged };
});

// Small menu (press Alt to show it): reload, zoom, full screen
Menu.setApplicationMenu(Menu.buildFromTemplate([
  { label: "عرض / View", submenu: [
    { role: "reload", label: "إعادة تحميل / Reload" },
    { type: "separator" },
    { role: "zoomIn", label: "تكبير / Zoom in" },
    { role: "zoomOut", label: "تصغير / Zoom out" },
    { role: "resetZoom", label: "الحجم الأصلي / Actual size" },
    { type: "separator" },
    { role: "togglefullscreen", label: "ملء الشاشة / Full screen" }
  ] },
  { label: "مساعدة / Help", submenu: [
    { label: "GitHub", click: () => shell.openExternal("https://github.com/atherbilal70-sketch/cyber-decision-engine") },
    { role: "toggleDevTools", label: "أدوات المطور / Developer tools" }
  ] }
]));

app.on("second-instance", showWin);
app.on("before-quit", () => { quitting = true; });
app.whenReady().then(() => { intel.setDir(path.join(app.getPath("userData"), "intel-cache"));websec.setDir(path.join(app.getPath("userData"), "intel-cache")); createWindow(); updateTray(); applyLogin(); if (startHidden && !bg.keepInTray) win.show(); });
app.on("window-all-closed", () => { if (!bg.keepInTray) app.quit(); });
