"""Playwright end-to-end Drive backup flow with a mocked Google Identity Services script and fake Drive API."""
import json, os, sys, time
from playwright.sync_api import sync_playwright

HERE = os.path.dirname(os.path.abspath(__file__))
# Any Chromium-based browser works. Override with EDGE_PATH if Edge is elsewhere.
EDGE = os.environ.get("EDGE_PATH", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
# Start the app first (scripts/serve.py) and keep the trailing slash.
URL = os.environ.get("CIPHERNEST_URL", "http://localhost:8080/")
ORIGIN = "/".join(URL.split("/")[:3])
OUT = os.environ.get("CIPHERNEST_SHOTS", os.path.join(HERE, "shots"))
os.makedirs(OUT, exist_ok=True)
CLIENT_ID = "1234567890-testclient.apps.googleusercontent.com"
SCOPE = "https://www.googleapis.com/auth/drive.appdata"
PW_A = "Velvet-Otter-Cactus-Marble-9!"
PW_B = "Second-Vault-Passphrase-7!"
failures = []


def check(cond, label):
    print(("  PASS " if cond else "  FAIL ") + label)
    if not cond:
        failures.append(label)


MOCK_FETCH = r"""
(() => {
  const saved = (() => { try { return JSON.parse(sessionStorage.getItem('__mockDrive') || 'null'); } catch { return null; } })();
  window.__mock = saved || { files: {}, seq: 0, clock: 0 };
  window.__mock.requests = [];
  window.__mock.writes = 0;
  const realFetch = window.fetch.bind(window);
  const persist = () => sessionStorage.setItem('__mockDrive', JSON.stringify({ files: window.__mock.files, seq: window.__mock.seq, clock: window.__mock.clock }));
  const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
  const nowIso = () => { window.__mock.clock = Math.max(Date.now(), window.__mock.clock + 1500); return new Date(window.__mock.clock).toISOString(); };
  window.__mock.injectRemote = (content, modifiedTime) => {
    const f = Object.values(window.__mock.files)[0];
    if (!f) throw new Error('no file to mutate');
    f.content = content; f.size = content.length; f.modifiedTime = modifiedTime;
    window.__mock.lastInjected = modifiedTime;
    persist();
    return f;
  };
  window.__mock.nextTime = () => {
    const f = Object.values(window.__mock.files)[0];
    const base = Math.max(Date.now(), f ? Date.parse(f.modifiedTime) : 0);
    return new Date(base + 120000).toISOString();
  };
  window.fetch = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    const method = String(init.method || 'GET').toUpperCase();
    const headers = init.headers || {};
    const auth = headers.Authorization || headers.authorization || '';
    const expected = 'Bearer ' + (window.__mock.token || 'mock-token');
    if (url.startsWith('https://oauth2.googleapis.com/revoke')) {
      window.__mock.revokes = (window.__mock.revokes || 0) + 1;
      return new Response('', { status: 200 });
    }
    if (url.startsWith('https://www.googleapis.com/')) {
      window.__mock.requests.push(method + ' ' + url);
      if (auth !== expected) return json({ error: { message: 'Invalid Credentials' } }, 401);
      const u = new URL(url);
      if (method === 'GET' && u.pathname === '/drive/v3/files') {
        if (u.searchParams.get('spaces') !== 'appDataFolder') return json({ error: { message: 'wrong space' } }, 400);
        const files = Object.values(window.__mock.files)
          .filter((f) => !f.trashed)
          .sort((a, b) => Date.parse(b.modifiedTime) - Date.parse(a.modifiedTime))
          .map((f) => ({ id: f.id, name: f.name, modifiedTime: f.modifiedTime, size: String(f.size) }));
        return json({ files });
      }
      const m = u.pathname.match(/^\/drive\/v3\/files\/([^/]+)$/);
      if (m && method === 'GET' && u.searchParams.get('alt') === 'media') {
        const f = window.__mock.files[decodeURIComponent(m[1])];
        if (!f) return json({ error: { message: 'File not found' } }, 404);
        return new Response(f.content, { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (method === 'POST' && u.pathname === '/drive/v3/files') {
        const meta = JSON.parse(init.body);
        if (!Array.isArray(meta.parents) || meta.parents[0] !== 'appDataFolder') return json({ error: { message: 'bad parent' } }, 400);
        window.__mock.lastParent = meta.parents[0];
        const id = 'mock-file-' + (++window.__mock.seq);
        window.__mock.files[id] = { id, name: meta.name, modifiedTime: nowIso(), size: 0, content: '' };
        persist();
        return json({ id, name: meta.name, modifiedTime: window.__mock.files[id].modifiedTime });
      }
      return json({ error: { message: 'Unhandled ' + method + ' ' + url } }, 400);
    }
    if (url.startsWith('https://www.googleapis.com/upload/drive/v3/files/')) {
      // (unreachable because the block above matches googleapis.com; kept for clarity)
      return json({ error: { message: 'unreachable' } }, 500);
    }
    return realFetch(input, init);
  };
})();
"""

# Put upload handling in the same googleapis branch by overriding the prefix logic: the upload URL starts
# with https://www.googleapis.com/upload/... which is handled below in MOCK_FETCH_2. We prepend handlers
# via a second wrapper so both drive/v3 and upload/drive/v3 are served.
MOCK_FETCH = MOCK_FETCH.replace(
    "    if (url.startsWith('https://www.googleapis.com/')) {\n      window.__mock.requests.push(method + ' ' + url);\n      if (auth !== expected) return json({ error: { message: 'Invalid Credentials' } }, 401);\n      const u = new URL(url);",
    """    if (url.startsWith('https://www.googleapis.com/')) {
      window.__mock.requests.push(method + ' ' + url);
      if (auth !== expected) return json({ error: { message: 'Invalid Credentials' } }, 401);
      const u = new URL(url);
      if (method === 'PATCH' && u.pathname.startsWith('/upload/drive/v3/files/')) {
        if (window.__mock.failUploads > 0) {
          window.__mock.failUploads -= 1;
          return json({ error: { message: 'Simulated outage' } }, 500);
        }
        const id = decodeURIComponent(u.pathname.split('/').pop());
        const f = window.__mock.files[id];
        if (!f) return json({ error: { message: 'File not found' } }, 404);
        f.content = String(init.body);
        f.size = f.content.length;
        f.modifiedTime = nowIso();
        window.__mock.writes += 1;
        persist();
        return json({ id: f.id, name: f.name, modifiedTime: f.modifiedTime, size: String(f.size) });
      }""",
)

GIS_MOCK = r"""
(function () {
  window.__gisLoads = (window.__gisLoads || 0) + 1;
  window.google = {
    accounts: {
      oauth2: {
        initTokenClient: function (cfg) {
          window.__lastTokenRequest = { client_id: cfg.client_id, scope: cfg.scope };
          return {
            requestAccessToken: function () {
              window.__tokenRequests = (window.__tokenRequests || 0) + 1;
              setTimeout(function () {
                cfg.callback({ access_token: (window.__mock && window.__mock.token) || 'mock-token', expires_in: 3599 });
              }, 30);
            },
          };
        },
      },
    },
  };
})();
"""



def wait_until(page, expr, timeout=10000, interval=0.12):
    """Poll a JS expression with page.evaluate (Runtime.evaluate bypasses CSP, unlike wait_for_function's eval)."""
    end = time.time() + timeout / 1000.0
    last = None
    while time.time() < end:
        try:
            value = page.evaluate(expr)
            if value:
                return value
        except Exception as exc:  # page navigating, etc.
            last = exc
        time.sleep(interval)
    raise AssertionError(f"wait_until timed out after {timeout}ms: {expr[:160]} (last={last})")


def create_vault(page, pw):
    page.fill("#create-password", pw)
    page.fill("#create-confirm", pw)
    page.check("#create-ack")
    page.click("#create-form button[type=submit]")
    wait_until(page, "document.body.dataset.screen === 'vault'", timeout=40000)


def add_note(page, name, body, wait_saved=True):
    page.click(".new-item-btn")
    page.click(".type-option[data-type=note]")
    page.wait_for_selector("#editor-form")
    page.fill("#editor-name", name)
    page.fill("#editor-body", body)
    page.click("#editor-form button[type=submit]")
    page.wait_for_selector("#editor-form", state="detached", timeout=20000)
    if wait_saved:
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Item added and encrypted')")


def add_login(page, service, username, password):
    page.click(".new-item-btn")
    page.click(".type-option[data-type=login]")
    page.wait_for_selector("#editor-form")
    page.fill("#editor-service", service)
    page.fill("#editor-username", username)
    page.fill("#editor-password", password)
    page.click("#editor-form button[type=submit]")
    page.wait_for_selector("#editor-form", state="detached", timeout=20000)
    wait_until(page, "document.querySelector('#toast-root').textContent.includes('Item added and encrypted')")


def local_env(page):
    return page.evaluate("JSON.parse(localStorage.getItem('ciphernest.envelope.v1'))")


def prefs(page):
    return page.evaluate("JSON.parse(localStorage.getItem('ciphernest.prefs.v1'))")


def mock_state(page):
    return page.evaluate("""() => ({
        files: Object.values(window.__mock.files).map(f => ({id: f.id, name: f.name, modifiedTime: f.modifiedTime, size: f.size, content: f.content})),
        writes: window.__mock.writes, revokes: window.__mock.revokes || 0,
        requests: window.__mock.requests.slice(), tokenRequests: window.__tokenRequests || 0,
        gisLoads: window.__gisLoads || 0, lastTokenRequest: window.__lastTokenRequest || null, lastParent: window.__mock.lastParent || null,
    })""")


def banner_text(page):
    loc = page.locator("[data-drive-banner-slot]")
    return loc.inner_text() if loc.count() else ""


def go_settings(page):
    page.click("[data-action=go-view][data-view=settings]")
    page.wait_for_selector("#setting-autolock")


def wait_autobackup_sync(page, old_content, timeout=9):
    """Wait until the fake Drive file holds the current local envelope."""
    expr = (
        "(() => { const f = Object.values(window.__mock.files)[0];"
        " const env = localStorage.getItem('ciphernest.envelope.v1');"
        f" return !!f && f.content !== {json.dumps(old_content)} && f.content === env; }})()"
    )
    wait_until(page, expr, timeout=timeout * 1000)


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=EDGE, headless=True)
    errors = []

    def prep(ctx):
        ctx.add_init_script(MOCK_FETCH)
        ctx.route("https://accounts.google.com/gsi/client*", lambda route: route.fulfill(status=200, content_type="application/javascript", body=GIS_MOCK))

    ctx_a = browser.new_context(viewport={"width": 1440, "height": 1000})
    prep(ctx_a)
    page = ctx_a.new_page()
    page.on("pageerror", lambda e: errors.append(f"A pageerror: {e}"))
    page.on("console", lambda m: errors.append(f"A console.error: {m.text}") if m.type == "error" else None)
    try:
        print("== Auth restore: lazy GIS load + first-click preload behaviour ==")
        page.goto(URL)
        wait_until(page, "document.body.dataset.screen === 'welcome'")
        st = mock_state(page)
        check(st["gisLoads"] == 0 and page.evaluate("typeof window.google === 'undefined'"), "GIS is not loaded and google is undefined on first visit")
        check(len(st["requests"]) == 0, "no Drive requests before user connects")
        page.click("[data-action=auth-tab][data-tab=restore]")
        page.wait_for_selector("#auth-drive-client")
        page.fill("#auth-drive-client", CLIENT_ID)
        page.click("[data-action=auth-drive-restore]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Google sign-in is ready')", timeout=8000)
        check("Select Connect again" in page.locator("#toast-root").inner_text(), "first click loads GIS and shows 'ready, click again' toast")
        st = mock_state(page)
        check(st["gisLoads"] == 1 and st["lastTokenRequest"] is None and st["tokenRequests"] == 0, "first click did not request a token")
        check(page.evaluate("document.body.dataset.screen") == "welcome", "still on welcome after GIS preload")
        check(prefs(page)["drive"]["clientId"] == CLIENT_ID, "Client ID from restore card saved to prefs")
        page.screenshot(path=os.path.join(OUT, "dr-01-auth-restore-gis-ready.png"))
        page.click("[data-action=auth-drive-restore]")
        wait_until(page, "document.querySelector('#restore-error') && !document.querySelector('#restore-error').hidden", timeout=10000)
        err_text = page.locator("#restore-error").inner_text()
        check("No VaultKeys backup was found" in err_text, f"second click connects then reports no Drive backup ({err_text[:70]!r})")
        st = mock_state(page)
        check(st["lastTokenRequest"] and st["lastTokenRequest"]["scope"] == SCOPE and st["lastTokenRequest"]["client_id"] == CLIENT_ID, "token request uses drive.appdata scope and configured Client ID")
        check(st["gisLoads"] == 1, "GIS script loaded once")
        page.screenshot(path=os.path.join(OUT, "dr-02-auth-no-backup.png"))

        print("== Create vault, save Client ID, connect, manual backup ==")
        page.click("[data-action=auth-tab][data-tab=create]")
        page.wait_for_selector("#create-form")
        create_vault(page, PW_A)
        add_login(page, "GitHub", "octocat@example.com", "S3cure!Passw0rd#2026")
        go_settings(page)
        check(page.locator("#drive-client-id").input_value() == CLIENT_ID, "settings Drive Client ID prefilled from prefs")
        panel = page.locator("[data-drive-panel]").inner_text()
        check("Not connected" in panel and "Connect Google Drive" in panel, "Drive panel shows configured but not connected")
        check("Not configured" not in page.locator("[data-drive-mini]").inner_text(), "sidebar mini no longer says Not configured")
        page.screenshot(path=os.path.join(OUT, "dr-03-settings-configured.png"), full_page=True)
        page.click("[data-action=drive-connect]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Google Drive connected')", timeout=8000)
        panel = page.locator("[data-drive-panel]").inner_text()
        check("Connected to Google Drive" in panel and "No encrypted backup has been uploaded from this device yet" in panel, "Drive panel shows connected, no backup yet")
        check("Tap to connect" not in page.locator("[data-drive-mini]").inner_text(), "sidebar mini reflects connection")
        page.screenshot(path=os.path.join(OUT, "dr-04-connected.png"))
        page.click("[data-action=drive-backup]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Encrypted vault backed up to Google Drive')", timeout=10000)
        st = mock_state(page)
        env = local_env(page)
        pr = prefs(page)
        check(len(st["files"]) == 1 and st["files"][0]["name"] == "ciphernest-backup.json", "one backup file created with fixed name")
        check(st["files"][0]["content"] == page.evaluate("localStorage.getItem('ciphernest.envelope.v1')"), "uploaded content equals local encrypted envelope")
        check(st["writes"] == 1, "exactly one upload write")
        check(st["lastParent"] == "appDataFolder", "upload targets the hidden appDataFolder")
        raw = st["files"][0]["content"]
        for secret in [PW_A, "S3cure", "octocat", "GitHub"]:
            check(secret not in raw, f"Drive backup contains no plaintext '{secret[:12]}…'")
        up = json.loads(raw)
        check(up["format"] == "ciphernest-vault" and "payload" in up and "wrappedKey" in up, "Drive file is a VaultKeys envelope (legacy format id kept)")
        check(pr["drive"]["fileId"] == st["files"][0]["id"] and pr["drive"]["lastRemoteModifiedTime"] == st["files"][0]["modifiedTime"] and pr["drive"]["lastSyncedUpdatedAt"] == env["updatedAt"], "Drive baseline saved in prefs")
        check("Never" not in page.locator("[data-drive-meta]").inner_text().split("Local changes")[0], "last backup time now shown")
        check("None — backup matches this device" in page.locator("[data-drive-meta]").inner_text(), "meta says backup matches this device")
        page.screenshot(path=os.path.join(OUT, "dr-05-backed-up.png"))
        base_content = st["files"][0]["content"]
        base_modified = st["files"][0]["modifiedTime"]

        print("== Auto-backup after a change ==")
        page.click(".new-item-btn")
        page.click(".type-option[data-type=note]")
        page.wait_for_selector("#editor-form")
        page.fill("#editor-name", "Auto Note")
        page.fill("#editor-body", "auto backup body")
        page.click("#editor-form button[type=submit]")
        page.wait_for_selector("#editor-form", state="detached", timeout=20000)
        check(mock_state(page)["files"][0]["content"] == base_content, "backup is debounced (not uploaded immediately)")
        wait_autobackup_sync(page, base_content, timeout=8)
        st = mock_state(page)
        env = local_env(page)
        check(st["writes"] == 2, f"auto-backup performed exactly one upload (writes={st['writes']})")
        check(st["files"][0]["modifiedTime"] != base_modified, "remote modifiedTime advanced")
        check(prefs(page)["drive"]["lastSyncedUpdatedAt"] == env["updatedAt"], "baseline updated after auto-backup")
        base_content = st["files"][0]["content"]
        base_modified = st["files"][0]["modifiedTime"]
        print("  auto-backup PASS")

        print("== Conflict detection when Drive changed elsewhere (silent auto-backup) ==")
        remote_marker = "REMOTE-CONTENT-FROM-OTHER-DEVICE"
        remote_time = page.evaluate("(c) => { const t = window.__mock.nextTime(); window.__mock.injectRemote(c, t); return t; }", remote_marker)
        add_note(page, "Conflict Note", "local change while remote differs")
        wait_until(page, "document.querySelector('[data-drive-banner-slot]').textContent.includes('Backup conflict')", timeout=9000)
        page.wait_for_timeout(500)
        st = mock_state(page)
        check(st["files"][0]["content"] == remote_marker, "auto-backup did not overwrite the changed remote backup")
        check(st["files"][0]["modifiedTime"] == remote_time, "remote modifiedTime untouched by auto-backup")
        check(prefs(page)["drive"]["lastRemoteModifiedTime"] == base_modified, "baseline not updated while conflict unresolved")
        check(page.locator(".modal").count() == 0, "silent auto-backup does not pop a modal")
        check("Review conflict" in banner_text(page), "banner offers conflict review")
        check("Backup conflict — review" in page.locator("[data-drive-mini]").inner_text(), "sidebar mini flags conflict")
        page.screenshot(path=os.path.join(OUT, "dr-06-conflict-banner.png"))

        print("== Review conflict -> overwrite with this device ==")
        page.click("[data-drive-banner-slot] [data-action=review-conflict]")
        page.wait_for_selector(".modal .restore-options")
        modal_text = page.locator(".modal").inner_text()
        check("Backup conflict" in modal_text and "This device" in modal_text and "Google Drive backup" in modal_text, "conflict modal compares both copies")
        page.wait_for_timeout(350)
        page.screenshot(path=os.path.join(OUT, "dr-07-conflict-modal.png"))
        page.click("[data-action=conflict-overwrite]")
        page.wait_for_selector("#confirm-root .confirm-modal")
        check("Overwrite the Google Drive backup" in page.locator("#confirm-root").inner_text(), "overwrite requires explicit confirmation")
        page.screenshot(path=os.path.join(OUT, "dr-08-confirm-overwrite.png"))
        page.click("#confirm-root [data-action=confirm-accept]")
        wait_until(page, "!document.querySelector('.modal') && !document.querySelector('[data-drive-banner-slot]').textContent.includes('Backup conflict')", timeout=12000)
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Encrypted vault backed up to Google Drive')", timeout=8000)
        st = mock_state(page)
        env = local_env(page)
        pr = prefs(page)
        check(st["files"][0]["content"] == page.evaluate("localStorage.getItem('ciphernest.envelope.v1')"), "overwrite uploads local encrypted envelope")
        check(st["files"][0]["modifiedTime"] != remote_time, "remote modifiedTime updated by overwrite")
        check(pr["drive"]["lastRemoteModifiedTime"] == st["files"][0]["modifiedTime"] and pr["drive"]["lastSyncedUpdatedAt"] == env["updatedAt"], "baseline reset after overwrite")
        check(not any("Review conflict" in b for b in [banner_text(page)]), "conflict banner cleared")
        base_content = st["files"][0]["content"]

        print("== Upload failure -> banner -> retry ==")
        page.evaluate("window.__mock.failUploads = 1")
        add_note(page, "Retry Note", "this upload should fail once")
        wait_until(page, "document.querySelector('[data-drive-banner-slot]').textContent.includes('Drive backup needs attention')", timeout=10000)
        bt = banner_text(page)
        check("Simulated outage" in bt, f"banner shows Drive error detail ({bt[:70]!r})")
        check(page.locator("[data-drive-banner-slot] [data-action=retry-backup]").count() == 1, "banner has Retry button")
        check(mock_state(page)["files"][0]["content"] == base_content, "failed upload left Drive backup unchanged")
        check("Needs attention" in page.locator("[data-drive-mini]").inner_text(), "sidebar mini says Needs attention")
        page.screenshot(path=os.path.join(OUT, "dr-09-error-banner.png"))
        page.click("[data-drive-banner-slot] [data-action=retry-backup]")
        wait_until(page, "!document.querySelector('[data-drive-banner-slot]').textContent.includes('Drive backup needs attention')", timeout=10000)
        wait_until(page, "Object.values(window.__mock.files)[0].content === localStorage.getItem('ciphernest.envelope.v1')", timeout=8000)
        check(True, "retry uploads latest envelope and clears banner")
        base_content = mock_state(page)["files"][0]["content"]

        print("== Device B creates a different encrypted backup ==")
        ctx_b = browser.new_context(viewport={"width": 1440, "height": 1000})
        prep(ctx_b)
        page_b = ctx_b.new_page()
        page_b.on("pageerror", lambda e: errors.append(f"B pageerror: {e}"))
        page_b.goto(URL)
        wait_until(page_b, "document.body.dataset.screen === 'welcome'")
        create_vault(page_b, PW_B)
        add_note(page_b, "Device B secret", "This note exists only on device B.")
        add_login(page_b, "Bank B", "device-b-user", "B-Password!2026")
        go_settings(page_b)
        page_b.fill("#drive-client-id", CLIENT_ID)
        page_b.click("[data-action=save-drive-client]")
        wait_until(page_b, "!!(window.google && window.google.accounts && window.google.accounts.oauth2)", timeout=8000)
        page_b.wait_for_timeout(250)
        page_b.click("[data-action=drive-connect]")
        wait_until(page_b, "document.querySelector('#toast-root').textContent.includes('Google Drive connected')", timeout=8000)
        page_b.click("[data-action=drive-backup]")
        wait_until(page_b, "document.querySelector('#toast-root').textContent.includes('Encrypted vault backed up to Google Drive')", timeout=10000)
        bst = mock_state(page_b)
        check(len(bst["files"]) == 1 and bst["files"][0]["name"] == "ciphernest-backup.json", "device B uploaded its own encrypted backup")
        b_content = bst["files"][0]["content"]
        check("Device B" not in b_content, "device B's note title is not plaintext in Drive")
        ctx_b.close()

        print("== Device A: remote changed again -> conflict -> restore Drive copy ==")
        new_remote_time = page.evaluate("(c) => { const t = window.__mock.nextTime(); window.__mock.injectRemote(c, t); return t; }", b_content)
        add_note(page, "Trigger Restore Conflict", "local change triggers conflict")
        wait_until(page, "document.querySelector('[data-drive-banner-slot]').textContent.includes('Backup conflict')", timeout=9000)
        check(mock_state(page)["files"][0]["content"] == b_content, "device A did not overwrite device B's backup")
        page.click("[data-drive-banner-slot] [data-action=review-conflict]")
        page.wait_for_selector(".modal .restore-options")
        page.click("[data-action=conflict-restore]")
        page.wait_for_selector("#restore-password-form", timeout=10000)
        modal_text = page.locator(".modal").inner_text()
        check("Google Drive · ciphernest-backup.json" in modal_text, "restore modal names Drive backup source")
        check("Restoring replaces the vault saved in this browser" in modal_text, "restore modal warns local vault will be replaced")
        page.screenshot(path=os.path.join(OUT, "dr-10-restore-drive-password.png"))
        page.fill("#restore-password", PW_A)
        page.click("#restore-password-form button[type=submit]")
        wait_until(page, "document.querySelector('[data-restore-error]') && !document.querySelector('[data-restore-error]').hidden && document.querySelector('[data-restore-error]').textContent.includes('Incorrect password')", timeout=25000)
        check(True, "device A's own password cannot decrypt device B's backup")
        page.fill("#restore-password", PW_B)
        page.click("#restore-password-form button[type=submit]")
        wait_until(page, "!document.querySelector('#restore-password-form') && document.querySelector('#toast-root').textContent.includes('Vault restored from your Google Drive backup')", timeout=35000)
        page.wait_for_timeout(400)
        names = page.locator(".item-card .item-name").all_inner_texts()
        check("Device B secret" in names and "device-b-user" in names and "octocat@example.com" not in names, f"vault replaced with device B items ({names})")
        check(page.locator(".modal").count() == 0 and "conflict" not in banner_text(page).lower(), "conflict cleared after Drive restore")
        pr = prefs(page)
        env = local_env(page)
        check(pr["drive"]["lastRemoteModifiedTime"] == new_remote_time and pr["drive"]["lastSyncedUpdatedAt"] == env["updatedAt"], "Drive baseline reset to restored remote copy")
        check(mock_state(page)["files"][0]["content"] == b_content, "Drive backup untouched by restore")
        page.screenshot(path=os.path.join(OUT, "dr-11-restored-from-drive.png"))
        # post-restore auto-backup should upload without conflict
        go_settings(page)
        check("None — backup matches this device" in page.locator("[data-drive-meta]").inner_text(), "after Drive restore the local vault matches backup baseline")
        page.click(".new-item-btn")
        page.click(".type-option[data-type=note]")
        page.wait_for_selector("#editor-form")
        page.fill("#editor-name", "Post-restore note")
        page.fill("#editor-body", "made on device A after restoring")
        page.click("#editor-form button[type=submit]")
        page.wait_for_selector("#editor-form", state="detached", timeout=20000)
        wait_autobackup_sync(page, b_content, timeout=9)
        st = mock_state(page)
        check(st["files"][0]["content"] != b_content and json.loads(st["files"][0]["content"])["updatedAt"] == local_env(page)["updatedAt"], "auto-backup after restore uploads the new local envelope")
        check("conflict" not in banner_text(page).lower(), "no conflict after post-restore auto-backup")
        base_content = st["files"][0]["content"]

        print("== Token expiry -> session expired -> reconnect -> backup ==")
        page.evaluate("window.__mock.token = 'rotated-token'")
        add_note(page, "Token Test Note", "expired session should pause backup")
        wait_until(page, "document.querySelector('[data-drive-banner-slot]').textContent.includes('Drive backup paused')", timeout=10000)
        bt = banner_text(page)
        check("Drive backup paused" in bt and "session has expired" in bt and "Reconnect to continue" in bt, f"banner explains Drive paused and offers reconnect ({bt[:90]!r})")
        check(mock_state(page)["files"][0]["content"] == base_content, "expired session did not modify remote backup")
        check("Needs reconnect" in page.locator("[data-drive-mini]").inner_text(), "sidebar mini says Needs reconnect")
        check(page.locator("[data-drive-banner-slot] [data-action=drive-connect]").count() == 1, "banner offers Connect button")
        page.screenshot(path=os.path.join(OUT, "dr-12-session-expired.png"))
        token_reqs_before = mock_state(page)["tokenRequests"]
        page.click("[data-drive-banner-slot] [data-action=drive-connect]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Google Drive connected')", timeout=8000)
        check(page.locator("[data-drive-banner-slot]").inner_text().strip() == "", "banner clears after reconnecting")
        check(mock_state(page)["tokenRequests"] == token_reqs_before + 1, "reconnect requested a fresh access token")
        go_settings(page)
        page.click("[data-action=drive-backup]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Encrypted vault backed up to Google Drive')", timeout=10000)
        check(mock_state(page)["files"][0]["content"] == page.evaluate("localStorage.getItem('ciphernest.envelope.v1')"), "backup works after reconnect")
        base_content = mock_state(page)["files"][0]["content"]

        print("== Reload: token not persisted, unlock does not auto-connect ==")
        page.reload()
        wait_until(page, "document.body.dataset.screen === 'unlock'", timeout=10000)
        check(mock_state(page)["tokenRequests"] == 0, "no token request on page load / lock screen")
        page.fill("#unlock-password", PW_B)
        page.click("#unlock-form button[type=submit]")
        wait_until(page, "document.body.dataset.screen === 'vault'", timeout=40000)
        wait_until(page, "document.querySelector('[data-drive-banner-slot]').textContent.includes('Drive backup paused')", timeout=8000)
        st = mock_state(page)
        check(st["tokenRequests"] == 0, "unlock did not auto-connect to Google Drive")
        check(st["files"][0]["content"] == base_content, "no upload while disconnected")
        check(page.locator("#toast-root").inner_text().strip() == "" or "paused" not in page.locator("#toast-root").inner_text().lower(), "paused auto-backup does not spam error toasts")
        page.screenshot(path=os.path.join(OUT, "dr-13-paused-after-reload.png"))
        # Reconnect via banner. The reloaded page has not loaded Google Identity
        # Services yet, so the first click only preloads it (and the banner stays).
        page.click("[data-drive-banner-slot] [data-action=drive-connect]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Google sign-in is ready')", timeout=8000)
        check(mock_state(page)["tokenRequests"] == 0, "first Connect click after reload only preloads Google sign-in")
        page.wait_for_timeout(200)
        check("Drive backup paused" in banner_text(page) and page.locator("[data-drive-banner-slot] [data-action=drive-connect]").count() == 1, "banner stays visible after preload so Connect can be clicked again")
        page.click("[data-drive-banner-slot] [data-action=drive-connect]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Google Drive connected')", timeout=8000)
        check(mock_state(page)["tokenRequests"] == 1, "second Connect click requested a fresh access token")
        go_settings(page)
        page.click("[data-action=drive-backup]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Encrypted vault backed up to Google Drive')", timeout=10000)
        check(mock_state(page)["files"][0]["content"] == page.evaluate("localStorage.getItem('ciphernest.envelope.v1')"), "backup succeeds after reconnect post-reload")

        print("== Disconnect ==")
        page.click("[data-action=drive-disconnect]")
        page.wait_for_selector("#confirm-root .confirm-modal")
        check("Disconnect Google Drive" in page.locator("#confirm-root").inner_text(), "disconnect asks for confirmation")
        page.click("#confirm-root [data-action=confirm-accept]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Google Drive disconnected')", timeout=8000)
        st = mock_state(page)
        check(st["revokes"] == 1, "disconnect revokes the access token")
        panel = page.locator("[data-drive-panel]").inner_text()
        check("Not connected" in panel and "Connect Google Drive" in panel, "Drive panel shows disconnected")
        pr = prefs(page)
        check(pr["drive"]["fileId"] != "" and pr["drive"]["lastSyncedUpdatedAt"] != "", "baseline retained after disconnect for conflict detection")
        page.screenshot(path=os.path.join(OUT, "dr-14-disconnected.png"), full_page=True)
        # client ID change resets in-memory session
        page.fill("#drive-client-id", "999-other-client.apps.googleusercontent.com")
        page.click("[data-action=save-drive-client]")
        page.wait_for_timeout(250)
        check("other-client" in page.evaluate("localStorage.getItem('ciphernest.prefs.v1')"), "changing Client ID saves new value")
        # restore original id to leave prefs tidy (not needed, context closes)
        print("  page errors:", errors[:5])
        check(not errors, f"no page errors or console errors ({errors[:2]})")
    finally:
        ctx_a.close()
        browser.close()

print("\nFAILURES:", len(failures))
for f in failures:
    print(" -", f)
sys.exit(1 if failures else 0)
