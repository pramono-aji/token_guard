import hashlib
import os
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright
from redis import Redis


DEMO = "http://demo-client.integration.test:5000"
TOKEN_GUARD = "http://token-guard.integration.test:3000"


def session_key(prefix, cookie):
    digest = hashlib.sha256(cookie.encode("ascii")).hexdigest()
    return f"{prefix}:{digest}"


def test_browser_sign_in_and_single_click_sign_out():
    with sync_playwright() as playwright, Redis.from_url(os.environ["REDIS_URL"]) as redis:
        browser = playwright.chromium.launch()
        context = browser.new_context()
        context.set_default_timeout(10_000)
        page = context.new_page()
        flow = []

        def record(request):
            url = urlsplit(request.url)
            flow.append((request.method, url.netloc, url.path))

        page.on("request", record)

        page.goto(DEMO)
        page.get_by_role("link", name="Sign in with Token Guard").click()
        expect(page.get_by_role("heading", name="Review access")).to_be_visible()
        expect(page.get_by_text("orders:read", exact=True)).to_be_visible()
        assert ("GET", "oidc-provider:3000", "/authorize") in flow
        assert ("GET", urlsplit(TOKEN_GUARD).netloc, "/oidc/callback") in flow
        page.get_by_role("button", name="Approve access").click()
        expect(page).to_have_url(DEMO + "/result")
        expect(page.get_by_text("Hi, Integration User", exact=True)).to_be_visible()
        expect(page.get_by_text("ORD-1001", exact=True)).to_be_visible()

        sessions = {
            name: next(cookie for cookie in context.cookies(url) if cookie["name"] == name)
            for name, url in (("tg_session", TOKEN_GUARD), ("tg_demo_session", DEMO))
        }
        assert all(cookie["httpOnly"] for cookie in sessions.values())
        guard_key = session_key("tg:session", sessions["tg_session"]["value"])
        demo_key = session_key("tg:demo:session", sessions["tg_demo_session"]["value"])
        assert redis.exists(guard_key, demo_key) == 2

        flow.clear()
        page.get_by_role("link", name="Sign out", exact=True).click()
        expect(page).to_have_url(DEMO + "/signed-out")
        expect(page.get_by_role("heading", name="Signed out")).to_be_visible()
        assert [entry for entry in flow if entry[0] == "POST"] == [
            ("POST", urlsplit(TOKEN_GUARD).netloc, "/logout"),
        ]
        assert ("GET", urlsplit(DEMO).netloc, "/logout/callback") in flow
        assert not {"tg_session", "tg_demo_session"} & {cookie["name"] for cookie in context.cookies()}
        assert redis.exists(guard_key, demo_key) == 0
        browser.close()
