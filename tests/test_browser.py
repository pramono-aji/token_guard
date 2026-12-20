import base64
import hashlib
import json
import os
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from playwright.sync_api import expect, sync_playwright
from redis import Redis

from test_integration import db


DEMO = "http://demo-client.integration.test:5000"
TOKEN_GUARD = "http://token-guard.integration.test:3000"


def session_key(prefix, cookie):
    digest = hashlib.sha256(cookie.encode("ascii")).hexdigest()
    return f"{prefix}:{digest}"


def read_session(redis, key):
    record = json.loads(redis.get(key))

    def decode(field):
        value = record[field]
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    cipher = AESGCM(base64.b64decode(os.environ["DEMO_SESSION_ENCRYPTION_KEY_B64"]))
    return json.loads(cipher.decrypt(decode("iv"), decode("ciphertext") + decode("tag"), key.encode()))


def test_browser_sign_in_refresh_orders_and_single_click_sign_out(db):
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
        previous_session = read_session(redis, demo_key)
        original_hash = hashlib.sha256(previous_session["accessToken"].encode("ascii")).digest()
        # Expire the old access token so the next Orders response requires
        # the rotated token and a new request to the resource server.
        family, = db.execute(
            """
            UPDATE access_tokens
            SET expires_at = issued_at + interval '1 microsecond'
            WHERE token_hash = %s RETURNING family_id
            """,
            (original_hash,),
        ).fetchone()

        flow.clear()
        page.get_by_role("button", name="Refresh access token", exact=True).click()
        expect(page).to_have_url(DEMO + "/orders")
        expect(page.get_by_text("Hi, Integration User", exact=True)).to_be_visible()
        expect(page.get_by_role("table", name="Orders")).to_contain_text("ORD-1001")
        assert ("POST", urlsplit(DEMO).netloc, "/refresh") in flow
        rotated = read_session(redis, demo_key)
        assert rotated["accessToken"] != previous_session["accessToken"]
        assert rotated["refreshToken"] != previous_session["refreshToken"]
        refresh_hash = hashlib.sha256(rotated["refreshToken"].encode("ascii")).digest()
        assert db.execute(
            """
            SELECT parent.consumed_at IS NOT NULL, child.consumed_at IS NULL
            FROM refresh_tokens AS child
            JOIN refresh_tokens AS parent ON parent.id = child.parent_id
            WHERE child.family_id = %s AND child.token_hash = %s
            """,
            (family, refresh_hash),
        ).fetchall() == [(True, True)]
        access_hash = hashlib.sha256(rotated["accessToken"].encode("ascii")).digest()
        assert db.execute(
            "SELECT family_id FROM access_tokens WHERE token_hash = %s AND expires_at > now()",
            (access_hash,),
        ).fetchone() == (family,)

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
        assert db.execute(
            "SELECT revoke_reason FROM token_families WHERE id = %s", (family,),
        ).fetchone() == ("logout",)
        browser.close()
