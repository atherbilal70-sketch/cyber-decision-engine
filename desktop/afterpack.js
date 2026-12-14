// electron-builder afterPack hook: stamps the Windows .exe with the app icon and version info
// using resedit (pure JavaScript), so the Windows build also works from Linux or macOS without Wine.
// package.json sets win.signAndEditExecutable=false, so electron-builder skips its own rcedit step.
const path = require("path");
const fs = require("fs");

exports.default = async function afterPack(ctx) {
  if (ctx.electronPlatformName !== "win32") return;
  const { NtExecutable, NtExecutableResource, Resource, Data } = await import("resedit");
  const pkg = ctx.packager.appInfo;
  const exe = path.join(ctx.appOutDir, `${pkg.productFilename}.exe`);

  const icoPath = [path.join(ctx.outDir, ".icon-ico", "icon.ico"), path.join(__dirname, "build", "icon.ico")].find(fs.existsSync);
  if (!icoPath) throw new Error("afterpack: no .ico found to embed");

  const exeData = NtExecutable.from(fs.readFileSync(exe), { ignoreCert: true });
  const res = NtExecutableResource.from(exeData);
  const lang = 1033, cp = 1200;

  // Replace the default Electron icon (icon group 1)
  const ico = Data.IconFile.from(fs.readFileSync(icoPath));
  Resource.IconGroupEntry.replaceIconsForResource(res.entries, 1, lang, ico.icons.map((i) => i.data));

  // Version info shown in Properties > Details and in Task Manager
  const [maj, min, pat] = pkg.version.split(".").map(Number);
  const vi = Resource.VersionInfo.fromEntries(res.entries)[0] || Resource.VersionInfo.createEmpty();
  vi.setFileVersion(maj, min, pat, 0, lang);
  vi.setProductVersion(maj, min, pat, 0, lang);
  vi.setStringValues({ lang, codepage: cp }, {
    FileDescription: pkg.productName,
    ProductName: pkg.productName,
    CompanyName: "Ather Bilal Mohammed",
    LegalCopyright: ctx.packager.config.copyright || "",
    InternalName: pkg.productName,
    OriginalFilename: `${pkg.productFilename}.exe`,
    FileVersion: pkg.version,
    ProductVersion: pkg.version
  });
  vi.outputToResourceEntries(res.entries);

  res.outputResource(exeData);
  fs.writeFileSync(exe, Buffer.from(exeData.generate()));
  console.log(`  • afterpack: icon + version ${pkg.version} stamped on ${path.basename(exe)}`);
};
