# Browser end-to-end tests (optional)

These Playwright scripts drive the real app in headless Microsoft Edge (or any
Chromium browser) against the local server. They are development checks, not
required to run VaultKeys.

```bash
pip install -r tests/e2e/requirements.txt     # Python package only; no browser download needed
python scripts/serve.py --no-browser &        # keep running in another terminal (port 8080)

python tests/e2e/pwa_offline_e2e.py           # manifest, service worker, cache contents, offline reload
python tests/e2e/clipboard_layout_e2e.py      # real copy buttons, clipboard auto-clear, lock, mobile layouts
python tests/e2e/drive_backup_e2e.py          # Drive flows against a mocked Google Identity + Drive API
```

Run the scripts **one at a time** — launching several headless browsers at once
can make the first page load exceed the startup wait on slower machines.

- Screenshots are written to `tests/e2e/shots/` (override with `CIPHERNEST_SHOTS`).
- `EDGE_PATH` overrides the browser executable, `CIPHERNEST_URL` the app URL
  (keep the trailing slash). Clipboard tests need a Chromium browser.
- `drive_backup_e2e.py` intercepts `https://accounts.google.com/gsi/client`
  and `https://www.googleapis.com/**` inside the browser context with an
  in-memory fake, so it never contacts Google. It checks the same requests the
  real client makes (bearer token, `spaces=appDataFolder`, resumable media
  upload) but is **not** a substitute for one manual run with your own Google
  Cloud project and account.
- `pwa_offline_e2e.py` toggles the browser context offline; it needs a fresh
  browser profile per run, which Playwright provides.
