"""Playwright checks: real-click clipboard auto-clear, lock clearing, service pages, mobile UI."""
import json, os, sys, time
from playwright.sync_api import sync_playwright, expect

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



def wait_until(page, expr, timeout=20000, interval=0.1):
    end = time.time() + timeout / 1000.0
    last = None
    while time.time() < end:
        try:
            value = page.evaluate(expr)
            if value:
                return value
        except Exception as exc:
            last = exc
        time.sleep(interval)
    raise AssertionError(f"wait_until timed out: {expr[:140]} (last={last})")


def create_vault(page, pw=PW):
    page.fill("#create-password", pw)
    page.fill("#create-confirm", pw)
    page.check("#create-ack")
    page.click("#create-form button[type=submit]")
    wait_until(page, "document.body.dataset.screen === 'vault'", timeout=40000)


def add_login(page, service="GitHub", username="octocat@example.com", password="S3cure!Passw0rd#2026",
              url="github.com", notes="Recovery codes"):
    page.click(".new-item-btn")
    page.click(".type-option[data-type=login]")
    page.wait_for_selector("#editor-form")
    page.fill("#editor-service", service)
    page.fill("#editor-username", username)
    page.fill("#editor-password", password)
    page.fill("#editor-url", url)
    page.fill("#editor-notes", notes)
    page.click("#editor-form button[type=submit]")
    page.wait_for_selector("#editor-form", state="detached", timeout=20000)


def clipboard(page):
    return page.evaluate("navigator.clipboard.readText()")


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=EDGE, headless=True)
    ctx = browser.new_context(viewport={"width": 1440, "height": 1000})
    ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=ORIGIN)
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    page.on("console", lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
    page.goto(URL)
    wait_until(page, "document.body.dataset.screen === 'welcome'")
    try:
        print("== Create vault + login with real input events ==")
        create_vault(page)
        add_login(page)
        check(page.locator(".item-card").count() == 1, "login added via real clicks/typing")
        check(page.locator(".item-card .item-name").inner_text() == "octocat@example.com", "login card is titled by its email/username")
        print("== Service index + service page: accounts grouped, add/remove ==")
        page.click("[data-action=go-view][data-view=login]")
        page.wait_for_selector(".service-card")
        check(page.locator(".service-card .item-name").all_inner_texts() == ["GitHub"], "service index lists the GitHub page")
        check("octocat@example.com" not in page.locator("#main-content").inner_text(), "service index does not list account emails")
        page.click(".service-card-main")
        page.wait_for_selector(".account-row")
        check(page.locator(".account-row .account-label").all_inner_texts() == ["octocat@example.com"], "service page lists the account label")
        check(page.locator(".account-row .account-email").count() == 0, "untagged accounts show only the email label")
        check("S3cure!Passw0rd#2026" not in page.locator("#main-content").inner_text(), "password is not shown on the service page")
        # add a second account from the service page (service prefilled) with a tag
        page.click("[data-action=add-service-account]")
        page.wait_for_selector("#editor-form")
        check(page.locator("#editor-service").input_value() == "GitHub", "add account prefills the service")
        page.fill("#editor-tag", "Mom")
        page.fill("#editor-username", "second@example.com")
        page.fill("#editor-password", "Second-Passw0rd#2026")
        page.click("#editor-form button[type=submit]")
        page.wait_for_selector("#editor-form", state="detached", timeout=20000)
        wait_until(page, "document.querySelectorAll('.account-row').length === 2", timeout=8000)
        check(page.locator(".account-row .account-label").all_inner_texts() == ["Mom", "octocat@example.com"], "tagged account shows its tag as the main label")
        check(page.locator(".account-row .account-email").all_inner_texts() == ["second@example.com"], "tagged account shows the email ID underneath in smaller text")
        # open the tagged account: detail title uses the tag, subtitle keeps the email
        page.click(".account-row:has-text('Mom') .account-main")
        page.wait_for_selector(".modal-detail")
        check(page.locator(".modal-title").inner_text() == "Mom", "detail modal is titled by the account tag")
        check("second@example.com" in page.locator(".modal-sub").inner_text(), "detail subtitle keeps the email ID")
        page.keyboard.press("Escape")
        page.wait_for_selector(".modal-detail", state="detached")
        # remove the second account
        page.click(".account-row:has-text('second@example.com') [data-action=remove-account]")
        page.wait_for_selector("#confirm-root .confirm-modal")
        check("Remove account" in page.locator("#confirm-root").inner_text(), "removing an account asks for confirmation")
        page.click("#confirm-root [data-action=confirm-accept]")
        wait_until(page, "document.querySelectorAll('.account-row').length === 1", timeout=8000)
        check(page.locator(".account-row .account-label").all_inner_texts() == ["octocat@example.com"], "account removed from the service page")
        page.screenshot(path=os.path.join(OUT, "pw-39-service-page.png"))
        print("== Clipboard copy + 30s default arming ==")
        page.click(".account-main")
        page.wait_for_selector(".modal-detail")
        check(page.locator(".modal-title").inner_text() == "octocat@example.com", "detail modal is titled by email/username")
        check("GitHub" in page.locator(".modal-sub").inner_text(), "detail modal names the service")
        page.click("[data-detail-field=password] [data-action=detail-copy]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Clipboard clears in 30s')")
        check(clipboard(page) == "S3cure!Passw0rd#2026", "copy password writes it to the clipboard")
        check(page.evaluate("document.querySelector('[data-detail-field=password] .detail-value').textContent").startswith("••••"), "password stays masked after copying")
        page.keyboard.press("Escape")
        page.wait_for_selector(".modal-detail", state="detached")
        # switch to 10 second clear
        page.click("[data-action=go-view][data-view=settings]")
        page.wait_for_selector("#setting-clipboard")
        page.select_option("#setting-clipboard", "10")
        check("10 seconds" in page.locator("#toast-root").inner_text(), "clipboard setting changed to 10 seconds")
        page.click("[data-action=go-view][data-view=all]")
        page.click(".item-card-main")
        page.wait_for_selector(".modal-detail")
        page.click("[data-detail-field=password] [data-action=detail-copy]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Clipboard clears in 10s')")
        check(clipboard(page) == "S3cure!Passw0rd#2026", "second copy lands on clipboard")
        print("  waiting 10.8s for auto-clear…")
        time.sleep(10.8)
        check(clipboard(page) == "", f"clipboard auto-cleared after 10 seconds (got {clipboard(page)!r})")
        print("== Lock clears armed clipboard immediately ==")
        page.click("[data-detail-field=username] [data-action=detail-copy]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Copied username or email')")
        check(clipboard(page) == "octocat@example.com", "username copy works")
        page.click("[data-action=detail-copy][data-key=password]")
        wait_until(page, "document.querySelector('#toast-root').textContent.includes('Clipboard clears in 10s')")
        check(clipboard(page) == "S3cure!Passw0rd#2026", "password copied before locking")
        page.keyboard.press("Escape")
        page.wait_for_selector(".modal-detail", state="detached")
        page.click("[data-action=lock-vault]")
        wait_until(page, "document.body.dataset.screen === 'unlock'")
        page.wait_for_timeout(400)
        check(clipboard(page) == "", f"locking clears the clipboard immediately (got {clipboard(page)!r})")
        page.screenshot(path=os.path.join(OUT, "pw-40-unlock-after-lock.png"))
        # auto-lock test: set auto-lock to 1 minute; wait? 60s is long but acceptable once; use visibility? Let's verify via time skip not possible.
        check(not errors, f"no console/page errors ({errors[:2]})")

        print("== Mobile viewport pass (390x844, touch) ==")
        # Reuse saved vault storage (currently locked, session survived only in same context).
        env = page.evaluate("localStorage.getItem('ciphernest.envelope.v1')")
        prefs = page.evaluate("localStorage.getItem('ciphernest.prefs.v1')")
        mctx = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True,
                                   user_agent="Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36")
        mp = mctx.new_page()
        merrors = []
        mp.on("pageerror", lambda e: merrors.append(f"pageerror: {e}"))
        mp.goto(URL)
        wait_until(mp, "document.body.dataset.screen === 'welcome'")
        mp.screenshot(path=os.path.join(OUT, "pw-41-mobile-welcome.png"), full_page=True)
        # seed the saved vault and reload -> unlock screen
        mp.evaluate("([e, p]) => { localStorage.setItem('ciphernest.envelope.v1', e); localStorage.setItem('ciphernest.prefs.v1', p); }", [env, prefs])
        mp.reload()
        wait_until(mp, "document.body.dataset.screen === 'unlock'")
        mp.screenshot(path=os.path.join(OUT, "pw-42-mobile-unlock.png"), full_page=True)
        mp.fill("#unlock-password", PW)
        mp.click("#unlock-form button[type=submit]")
        wait_until(mp, "document.body.dataset.screen === 'vault'", timeout=40000)
        mp.wait_for_selector(".item-card")
        mp.wait_for_timeout(350)
        mp.screenshot(path=os.path.join(OUT, "pw-43-mobile-vault.png"), full_page=True)
        # open sidebar
        mp.click("[data-action=open-sidebar]")
        mp.wait_for_timeout(350)
        check(mp.evaluate("document.getElementById('sidebar').classList.contains('is-open')"), "mobile sidebar opens")
        mp.screenshot(path=os.path.join(OUT, "pw-44-mobile-sidebar.png"))
        mp.mouse.click(370, 420)
        mp.wait_for_timeout(300)
        check(not mp.evaluate("document.getElementById('sidebar').classList.contains('is-open')"), "mobile sidebar closes via backdrop")
        # detail modal
        mp.click(".item-card-main")
        mp.wait_for_selector(".modal-detail")
        mp.wait_for_timeout(350)
        mp.screenshot(path=os.path.join(OUT, "pw-45-mobile-detail.png"))
        # scroll modal and check edit button visible
        mp.evaluate("document.querySelector('.modal-detail .modal-actions').scrollIntoView({block:'end'})")
        mp.wait_for_timeout(200)
        check(mp.locator("[data-action=detail-edit]").is_visible(), "mobile detail edit button reachable by scrolling")
        mp.screenshot(path=os.path.join(OUT, "pw-46-mobile-detail-bottom.png"))
        mp.click("[data-action=detail-edit]")
        mp.wait_for_selector("#editor-form")
        mp.wait_for_timeout(350)
        mp.screenshot(path=os.path.join(OUT, "pw-47-mobile-editor.png"))
        # scroll editor to bottom
        mp.evaluate("document.querySelector('#editor-form .modal-actions').scrollIntoView({block:'end'})")
        mp.wait_for_timeout(250)
        mp.screenshot(path=os.path.join(OUT, "pw-48-mobile-editor-bottom.png"))
        check(mp.locator("#editor-form button[type=submit]").is_visible(), "mobile editor submit reachable")
        mp.keyboard.press("Escape")
        mp.wait_for_selector("#editor-form", state="detached")
        mp.wait_for_timeout(250)
        mp.screenshot(path=os.path.join(OUT, "pw-49-mobile-back-to-detail.png"))
        mp.keyboard.press("Escape")
        mp.wait_for_selector(".modal-detail", state="detached")
        # service page mobile
        mp.click("[data-action=open-sidebar]")
        mp.wait_for_timeout(300)
        mp.click(".sidebar [data-action=go-view][data-view=login]")
        mp.wait_for_selector(".service-card")
        mp.click(".service-card-main")
        mp.wait_for_selector(".account-row")
        mp.wait_for_timeout(300)
        mp.screenshot(path=os.path.join(OUT, "pw-50-mobile-service-page.png"), full_page=True)
        mo = mp.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        check(mo <= 1, f"no horizontal overflow on mobile service page (overflow={mo})")
        # settings mobile
        mp.click("[data-action=open-sidebar]")
        mp.wait_for_timeout(300)
        mp.click(".sidebar [data-action=go-view][data-view=settings]")
        mp.wait_for_selector("#setting-autolock")
        mp.wait_for_timeout(300)
        mp.screenshot(path=os.path.join(OUT, "pw-51-mobile-settings.png"), full_page=True)
        # horizontal overflow check
        overflow = mp.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        check(overflow <= 1, f"no horizontal overflow on mobile settings (overflow={overflow})")
        # mobile lock + verify
        mp.click("[data-action=open-sidebar]")
        mp.wait_for_timeout(300)
        mp.screenshot(path=os.path.join(OUT, "pw-52-mobile-sidebar-settings.png"))
        # also smaller 360x740 welcome + add type chooser
        sctx = browser.new_context(viewport={"width": 360, "height": 740}, device_scale_factor=2, is_mobile=True, has_touch=True)
        sp = sctx.new_page()
        sp.goto(URL)
        wait_until(sp, "document.body.dataset.screen === 'welcome'")
        sp.screenshot(path=os.path.join(OUT, "pw-53-mobile-small-welcome.png"), full_page=True)
        so = sp.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        check(so <= 1, f"no horizontal overflow on 360px welcome (overflow={so})")
        check(not merrors, f"no mobile page errors ({merrors[:2]})")
        mctx.close(); sctx.close()
    finally:
        ctx.close()
        browser.close()

print("\nFAILURES:", len(failures))
for f in failures:
    print(" -", f)
sys.exit(1 if failures else 0)
