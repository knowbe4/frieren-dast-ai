// Navigation policy for the dashboard window: where a URL the page tries to
// open or navigate to may go. Kept free of Electron imports so node:test can
// check it directly (tests/navigation-policy.test.js).
//
// The dashboard renders content from the target under test and from imported
// files, so a URL reaching these hooks is untrusted. Only http(s) URLs are
// handed to the OS: shell.openExternal would otherwise launch whatever handler
// is registered for file:, smb:, custom app schemes and so on.

const EXTERNAL_PROTOCOLS = new Set(["http:", "https:"]);

function parseUrl(value) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

// "dashboard": same origin as the dashboard, may load in-app.
// "external":  an http(s) URL elsewhere, may open in the system browser.
// "deny":      anything else (unparseable, javascript:, file:, custom schemes).
//
// Compares parsed origins rather than string prefixes: a prefix check accepts
// "http://127.0.0.1:8088@evil.test/", whose host is evil.test.
function classifyNavigation(url, dashboardUrl) {
  const target = parseUrl(url);
  const dashboard = parseUrl(dashboardUrl);
  if (!target || !dashboard) return "deny";
  if (target.origin !== "null" && target.origin === dashboard.origin) return "dashboard";
  if (EXTERNAL_PROTOCOLS.has(target.protocol)) return "external";
  return "deny";
}

module.exports = { classifyNavigation };
