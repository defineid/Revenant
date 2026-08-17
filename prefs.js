// Recommended prefs for reproducing CVE-2026-74943 under an ASAN build.
// Keep the surface cache tiny so the decoder thread evicts (and notifies
// OnSurfaceDiscarded for) surfaces constantly while images are torn down.
user_pref("image.mem.surfacecache.max_size_kb", 128);
user_pref("image.mem.surfacecache.min_expiration_ms", 100);
user_pref("dom.ipc.processCount", 1);
user_pref("browser.launcherProcess.enabled", false);
user_pref("toolkit.crashreporter.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
