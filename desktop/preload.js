// Bridge between the page and the desktop app. The page sees only these functions.
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("desktop", {
  isDesktop: true,
  version: () => ipcRenderer.invoke("app:version"),
  scan: (domain, opts) => ipcRenderer.invoke("scan:domain", domain, opts || {}),
  enrich: (cves) => ipcRenderer.invoke("intel:enrich", cves),
  subdomains: (domain) => ipcRenderer.invoke("asm:subdomains", domain),
  feed: (days) => ipcRenderer.invoke("intel:feed", days),
  takeover: (names) => ipcRenderer.invoke("asm:takeover", names),
  notify: (title, body) => ipcRenderer.invoke("app:notify", { title, body }),
  setBackground: (opts) => ipcRenderer.invoke("app:background", opts),
  getBackground: () => ipcRenderer.invoke("app:background:get"),
  backup: (json) => ipcRenderer.invoke("backup:save", json),
  openBackups: () => ipcRenderer.invoke("backup:open"),
  pdf: (html, name) => ipcRenderer.invoke("report:pdf", { html, name }),
  onScanNow: (cb) => ipcRenderer.on("scan:now", () => cb())
});
