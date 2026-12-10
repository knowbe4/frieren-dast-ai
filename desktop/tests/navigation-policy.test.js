// Unit tests for the dashboard window's navigation policy (navigation-policy.js):
// which URLs load in-app, which go to the system browser, which are dropped.
// Pure function, no Electron needed.

const { test } = require("node:test");
const assert = require("node:assert/strict");

const { classifyNavigation } = require("../navigation-policy");

const DASHBOARD = "http://127.0.0.1:8088";

test("dashboard URLs stay in-app", () => {
  for (const url of [
    "http://127.0.0.1:8088",
    "http://127.0.0.1:8088/",
    "http://127.0.0.1:8088/api/report/pentest.md",
    "HTTP://127.0.0.1:8088/ui/",
    // A blob the dashboard created (e.g. a generated report) has its origin.
    "blob:http://127.0.0.1:8088/0b8f6c1e-0000-4000-8000-000000000000",
  ]) {
    assert.equal(classifyNavigation(url, DASHBOARD), "dashboard", url);
  }
});

test("lookalikes of the dashboard URL are not the dashboard", () => {
  // All of these start with the dashboard URL string, which the old
  // startsWith() check accepted as in-app.
  assert.equal(classifyNavigation("http://127.0.0.1:8088@evil.test/", DASHBOARD), "external");
  assert.equal(classifyNavigation("http://127.0.0.1:80881/", DASHBOARD), "deny");
  assert.equal(classifyNavigation("http://127.0.0.1:8088.evil.test/", DASHBOARD), "deny");
  // Same host, other port or scheme: a different origin.
  assert.equal(classifyNavigation("http://127.0.0.1:8089/", DASHBOARD), "external");
  assert.equal(classifyNavigation("https://127.0.0.1:8088/", DASHBOARD), "external");
  assert.equal(classifyNavigation("http://localhost:8088/", DASHBOARD), "external");
});

test("http and https elsewhere go to the system browser", () => {
  for (const url of ["https://example.com/docs", "http://target.test/login?next=/", "HTTPS://Example.com/"]) {
    assert.equal(classifyNavigation(url, DASHBOARD), "external", url);
  }
});

test("every other scheme is dropped, never handed to the OS", () => {
  for (const url of [
    "javascript:alert(1)",
    " JavaScript:alert(1)",
    "java\tscript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "smb://attacker.test/share",
    "vscode://file/etc/passwd",
    "ms-msdt:/id",
    "mailto:someone@example.com",
    "blob:https://evil.test/0b8f6c1e",
    "about:blank",
  ]) {
    assert.equal(classifyNavigation(url, DASHBOARD), "deny", url);
  }
});

test("unparseable input is dropped", () => {
  for (const url of ["", "not a url", "http://", undefined, null]) {
    assert.equal(classifyNavigation(url, DASHBOARD), "deny", String(url));
  }
  assert.equal(classifyNavigation("https://example.com/", "not a url"), "deny");
});
