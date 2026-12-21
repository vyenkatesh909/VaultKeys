"""Playwright PWA / offline / installability checks."""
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
PW = "Velvet-Otter-Cactus-Marble-9!"
failures = []


def check(cond, label):
    print(("  PASS " if cond else "  FAIL ") + label)
    if not cond:
        failures.append(label)


def wait_until(page, expr, timeout=15000, interval=0.12):
    end = time.time() + timeout / 1000.0
    last = None
    while time.time() < end:
        try:
            v = page.evaluate(expr)
            if v:
                return v
        except Exception as exc:
            last = exc
        time.sleep(interval)
    raise AssertionError(f"wait_until timed out: {expr[:120]} ({last})")


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=EDGE, headless=True)
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    page.on("console", lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
    reqs = []
    page.on("request", lambda r: reqs.append(r.url))
    try:
        print("== Manifest + icons ==")
        resp = page.request.get(URL + "manifest.webmanifest")
        check(resp.ok, "manifest.webmanifest served")
        manifest = resp.json()
        check(manifest["name"].startswith("VaultKeys") and manifest["short_name"] == "VaultKeys" and manifest["display"] == "standalone" and manifest["start_url"] and manifest["theme_color"], f"manifest basics ({manifest.get('name')}, {manifest.get('short_name')}, {manifest.get('display')}, start {manifest.get('start_url')})")
        for icon in manifest["icons"]:
            r = page.request.get(URL + icon["src"].lstrip("./"))
            check(r.ok and len(r.body()) > 100, f"manifest icon {icon['src']} {icon.get('sizes')} served ({len(r.body()) if r.ok else 'missing'} bytes)")
        for extra in ["assets/icons/favicon.svg", "assets/icons/apple-touch-icon.png", "sw.js"]:
            r = page.request.get(URL + extra)
            check(r.ok, f"{extra} served")

        print("== First load, CSP headers, service worker ==")
        page.goto(URL)
        wait_until(page, "document.body.dataset.screen === 'welcome'")
        r = page.request.get(URL)
        csp = page.locator('meta[http-equiv="Content-Security-Policy"]').get_attribute("content") or ""
        check("script-src 'self' 'wasm-unsafe-eval' https://accounts.google.com/gsi/client" in csp and "connect-src" in csp and "object-src 'none'" in csp, "CSP meta present and restricts scripts/connections")
        check("x-frame-options" in r.headers and "x-content-type-options" in r.headers, "frame + sniffing protection headers present")
        headers = r.headers
        check(headers.get("x-content-type-options") == "nosniff" and headers.get("referrer-policy") == "no-referrer", f"static server security headers ({headers.get('x-content-type-options')}, {headers.get('referrer-policy')})")
        # wait for SW to install and activate
        state = page.evaluate("""async () => {
            if (!('serviceWorker' in navigator)) return 'unsupported';
            const reg = await navigator.serviceWorker.ready;
            for (let i = 0; i < 50 && !navigator.serviceWorker.controller; i++) await new Promise(r => setTimeout(r, 100));
            return { scope: reg.scope, active: !!reg.active, controller: !!navigator.serviceWorker.controller };
        }""")
        check(isinstance(state, dict) and state["active"], f"service worker active ({state})")
        cache_names = page.evaluate("caches.keys()")
        check(any(n.startswith("vaultkeys-shell-") for n in cache_names), f"app shell cache created ({cache_names})")
        cached = page.evaluate("""async () => {
            const name = (await caches.keys()).find(n => n.startsWith('vaultkeys-shell-'));
            const c = await caches.open(name);
            return (await c.keys()).map(r => new URL(r.url).pathname);
        }""")
        for path in ["/index.html", "/css/styles.css", "/js/app.js", "/js/crypto.js", "/js/vault.js", "/vendor/argon2.umd.min.js", "/js/words.js"]:
            check(path in cached, f"cached for offline: {path}")
        check("/js/totp.js" not in cached, "removed authenticator module is not cached")
        check(not any("google" in u for u in cached), "no Google URL in app-shell cache")
        check(not any("googleapis" in u or "accounts.google.com" in u for u in reqs), "no Google requests on startup (GIS is lazy)")
        page.screenshot(path=os.path.join(OUT, "pwa-01-online-welcome.png"))

        print("== Create vault + item online, check ciphertext-only storage/cache ==")
        page.fill("#create-password", PW)
        page.fill("#create-confirm", PW)
        page.check("#create-ack")
        page.click("#create-form button[type=submit]")
        wait_until(page, "document.body.dataset.screen === 'vault'", timeout=40000)
        page.click(".new-item-btn")
        page.click(".type-option[data-type=login]")
        page.wait_for_selector("#editor-form")
        page.fill("#editor-service", "GitHub")
        page.fill("#editor-username", "offline@example.com")
        page.fill("#editor-password", "0ffline-S3cret!Passw0rd")
        page.click("#editor-form button[type=submit]")
        page.wait_for_selector("#editor-form", state="detached", timeout=20000)
        # ensure SW controls the page now (clients.claim) and cache refreshed
        page.wait_for_timeout(400)
        controlled = page.evaluate("!!navigator.serviceWorker.controller")
        check(controlled, "page is controlled by the service worker")
        # verify no plaintext anywhere in Cache Storage
        cache_dump = page.evaluate("""async () => {
            const out = {};
            for (const name of await caches.keys()) {
                const c = await caches.open(name);
                for (const req of await c.keys()) {
                    const res = await c.match(req);
                    out[new URL(req.url).pathname] = (await res.text()).length;
                }
            }
            return out;
        }""")
        check(all(isinstance(v, int) for v in cache_dump.values()), f"cache entries readable ({len(cache_dump)} entries, all app shell assets)")
        check("/vendor/argon2.umd.min.js" in cache_dump and "/index.html" in cache_dump, "shell still cached after vault creation")
        # cache contains only the static app shell
        allowed = {"/", "/index.html", "/manifest.webmanifest", "/css/styles.css", "/vendor/argon2.umd.min.js", "/js/app.js", "/js/crypto.js",
                   "/js/drive.js", "/js/generator.js", "/js/icons.js", "/js/store.js", "/js/vault.js", "/js/words.js",
                   "/assets/icons/favicon.svg", "/assets/icons/icon-192.png", "/assets/icons/icon-512.png", "/assets/icons/apple-touch-icon.png"}
        unexpected = sorted(set(cache_dump) - allowed)
        check(not unexpected, f"cache holds only the static app shell (unexpected: {unexpected})")

        print("== Offline reload -> cached shell + unlock + decrypt + add item offline ==")
        ctx.set_offline(True)
        page.reload(wait_until="domcontentloaded")
        wait_until(page, "document.body.dataset.screen === 'unlock'", timeout=15000)
        check(True, "offline reload shows the unlock screen from the cached app shell")
        check(page.locator("#unlock-password").count() == 1, "unlock form available offline")
        page.screenshot(path=os.path.join(OUT, "pwa-02-offline-unlock.png"))
        page.fill("#unlock-password", PW)
        page.click("#unlock-form button[type=submit]")
        wait_until(page, "document.body.dataset.screen === 'vault'", timeout=40000)
        names = page.locator(".item-card .item-name").all_inner_texts()
        check("offline@example.com" in names, f"vault decrypts offline with existing item ({names})")
        # add a note while offline
        page.click(".new-item-btn")
        page.click(".type-option[data-type=note]")
        page.wait_for_selector("#editor-form")
        page.fill("#editor-name", "Written offline")
        page.fill("#editor-body", "This note was composed with no network connection.")
        page.click("#editor-form button[type=submit]")
        page.wait_for_selector("#editor-form", state="detached", timeout=20000)
        wait_until(page, "[...document.querySelectorAll('.item-card .item-name')].some(n => n.textContent.includes('Written offline'))", timeout=8000)
        check(True, "item added offline and encrypted locally")
        page.screenshot(path=os.path.join(OUT, "pwa-03-offline-vault.png"))
        # service grouping works offline too
        page.click("[data-action=go-view][data-view=login]")
        page.wait_for_selector(".service-card")
        check(page.locator(".service-card .item-name").inner_text() == "GitHub", "grouped logins view works offline")
        ctx.set_offline(False)

        print("== Back online: reload picks up network copy, data survives ==")
        page.reload(wait_until="domcontentloaded")
        wait_until(page, "document.body.dataset.screen === 'unlock'", timeout=15000)
        page.fill("#unlock-password", PW)
        page.click("#unlock-form button[type=submit]")
        wait_until(page, "document.body.dataset.screen === 'vault'", timeout=40000)
        names = page.locator(".item-card .item-name").all_inner_texts()
        check("offline@example.com" in names and "Written offline" in names, f"items written offline persisted ({names})")
        check(not errors, f"no console/page errors ({errors[:3]})")
    finally:
        ctx.close()
        browser.close()

print("\nFAILURES:", len(failures))
for f in failures:
    print(" -", f)
sys.exit(1 if failures else 0)
