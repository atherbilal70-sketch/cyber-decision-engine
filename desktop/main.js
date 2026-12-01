// Desktop shell for the Cybersecurity Decision Engine (Electron).
// The whole app is app/index.html; this file only opens it in a native window.
const { app, BrowserWindow, Menu, shell, nativeTheme } = require("electron");
const path = require("path");
const fs = require("fs");

if (!app.requestSingleInstanceLock()) app.quit();

const STATE = () => path.join(app.getPath("userData"), "window.json");
function loadBounds() {
  try { return JSON.parse(fs.readFileSync(STATE(), "utf8")); } catch { return { width: 1400, height: 900 }; }
}

let win;
function createWindow() {
  const b = loadBounds();
  nativeTheme.themeSource = "dark";
  win = new BrowserWindow({
    ...b,
    minWidth: 380,
    minHeight: 600,
    backgroundColor: "#0a0f1c",
    title: "محرك القرارات للأمن السيبراني",
    icon: path.join(__dirname, "app", "icons", "icon-512.png"),
    autoHideMenuBar: true,
    show: false,
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true, spellcheck: false }
  });
  if (b.maximized) win.maximize();
  win.loadFile(path.join(__dirname, "app", "index.html"));
  win.once("ready-to-show", () => win.show());

  // Links to other sites (GitHub, Anthropic console) open in the normal browser
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:/.test(url)) shell.openExternal(url);
    return { action: "deny" };
  });
  win.webContents.on("will-navigate", (e, url) => {
    if (!url.startsWith("file:")) { e.preventDefault(); shell.openExternal(url); }
  });

  win.on("close", () => {
    try { fs.writeFileSync(STATE(), JSON.stringify({ ...win.getNormalBounds(), maximized: win.isMaximized() })); } catch {}
  });
}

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

app.on("second-instance", () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.whenReady().then(createWindow);
app.on("window-all-closed", () => app.quit());
