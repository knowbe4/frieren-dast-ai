# Desktop launcher (developer notes)

User instructions: [docs/USAGE.md](../docs/USAGE.md#desktop-app).

`main.js` is a launcher and a window, with no scan logic. On start it:

1. asks for the authorization confirmation (skipped with `AUTHORIZED=1`, or after
   "Don't ask again on this machine", stored in Electron's `userData`);
2. picks free ports, starting from `PROXY_PORT` / `DASHBOARD_PORT` (8080 / 8088);
3. runs `uv run dast-ai proxy --proxy-port ... --dashboard-port ... --authorized` in the
   repo root with `DAST_DESKTOP=1`, so the backend opens no browser tab;
4. waits for the dashboard and loads it in the window, with a tray icon;
5. on quit, stops the backend's whole process group.

The backend inherits the launcher's environment and reads `.env` from the repo root.

## Run from source

```bash
cd desktop
npm install
npm run setup-electron
npm start
```

`make desktop-install` and `make desktop` do the same from the repo root.

`npm run setup-electron` (`scripts/setup-electron.js`) installs the Electron binary when
npm blocks lifecycle scripts, and falls back to the system `unzip` when the macOS
extraction is incomplete. It is idempotent; `make desktop` runs it every time.

## Test

```bash
npm test
```

An end-to-end test (`tests/launcher.test.js`) runs the real Electron binary through
Playwright's `_electron` against the real backend on non-default ports. Same as
`make desktop-test`.

## Build

| Command | Output |
|---|---|
| `npm run dist` | unpacked app for this OS |
| `npm run dist:mac` | `.dmg` and `.zip` (macOS host only) |
| `npm run dist:win` | portable `.exe` |
| `npm run dist:linux` | AppImage |

The make targets (`desktop-dist`, `desktop-dist-mac`, `desktop-dist-win`,
`desktop-dist-linux`) add `ARCH=arm64|x64|universal`. Builds package the launcher only: the
machine still needs uv and this checkout.

## Not done: self-contained binary

- Bundle Python and the dependencies (for example with PyInstaller), including boto3 data
  files and Playwright's Chromium.
- Point `main.js` at the bundled executable instead of `uv`.
- Sign and notarize the macOS build.
