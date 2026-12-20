import hashlib
import json
import os
from urllib.parse import parse_qs, urlsplit

from joserfc.jwk import ECKey
from playwright.sync_api import expect, sync_playwright
from redis import Redis

from test_integration import db, digest, introspect, read_demo_record, refresh, sign_token_proof


DEMO = "http://demo-client.integration.test:5000"
TOKEN_GUARD = "http://token-guard.integration.test:3000"


def session_key(prefix, cookie):
    digest = hashlib.sha256(cookie.encode("ascii")).hexdigest()
    return f"{prefix}:{digest}"


def test_browser_dpop_refresh_retry_reuse_recovery_and_single_click_sign_out(db):
    db.execute("DELETE FROM consent_decisions WHERE client_id = 'integration-demo'")
    with sync_playwright() as playwright, Redis.from_url(os.environ["REDIS_URL"]) as redis:
        browser = playwright.chromium.launch()
        context = browser.new_context()
        context.set_default_timeout(10_000)
        page = context.new_page()
        flow = []
        authorization = {}

        def record(request):
            url = urlsplit(request.url)
            flow.append((request.method, url.netloc, url.path))
            params = parse_qs(url.query) if url.path == "/authorize" else {}
            if url.netloc == urlsplit(TOKEN_GUARD).netloc and "dpop_jkt" in params:
                authorization.update(params)

        page.on("request", record)

        page.goto(DEMO)
        page.get_by_role("link", name="Sign in with Token Guard").click()
        expect(page.get_by_role("heading", name="Review access")).to_be_visible()
        expect(page.get_by_text("orders:read", exact=True)).to_be_visible()
        assert ("GET", "oidc-provider:3000", "/authorize") in flow
        assert ("GET", urlsplit(TOKEN_GUARD).netloc, "/oidc/callback") in flow
        state, = authorization["state"]
        thumbprint, = authorization["dpop_jkt"]
        pending_key = session_key("tg:demo:oauth", state)
        pending_jwk = read_demo_record(redis, pending_key)["dpopPrivateJwk"]
        assert ECKey.import_key(pending_jwk).thumbprint() == thumbprint
        assert pending_jwk["d"] not in page.content()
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
        assert not redis.exists(pending_key)
        previous_session = read_demo_record(redis, demo_key)
        assert previous_session["dpopPrivateJwk"] == pending_jwk
        assert pending_jwk["d"] not in page.content()
        details = introspect(previous_session["accessToken"])
        assert details["token_type"] == "DPoP"
        assert details["cnf"] == {"jkt": thumbprint}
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

        fault_key = "tg:test:drop-refresh:" + digest(previous_session["refreshToken"]).hexdigest()
        with redis.pipeline() as pipeline:
            pipeline.rpush(fault_key, "armed").expire(fault_key, 60).execute()

        flow.clear()
        page.get_by_role("button", name="Refresh access token", exact=True).click()
        expect(page).to_have_url(DEMO + "/orders")
        expect(page.get_by_text("Hi, Integration User", exact=True)).to_be_visible()
        expect(page.get_by_role("table", name="Orders")).to_contain_text("ORD-1001")
        assert flow.count(("POST", urlsplit(DEMO).netloc, "/refresh")) == 1
        marker, *payloads = redis.lrange(fault_key, 0, -1)
        assert marker == b"armed"
        attempts = [json.loads(payload) for payload in payloads]
        assert [attempt["status"] for attempt in attempts] == [400, 200, 200]
        assert len({attempt["retry_id_hash"] for attempt in attempts}) == 1
        assert len({attempt["proof_hash"] for attempt in attempts}) == 3
        redis.delete(fault_key)

        demo_cookie = next(cookie for cookie in context.cookies(DEMO) if cookie["name"] == "tg_demo_session")
        assert demo_cookie["value"] == sessions["tg_demo_session"]["value"]
        assert redis.exists(guard_key, demo_key) == 2
        rotated = read_demo_record(redis, demo_key)
        assert rotated["dpopPrivateJwk"] == pending_jwk
        assert introspect(rotated["accessToken"])["cnf"] == {"jkt": thumbprint}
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
            """SELECT f.id, f.revoked_at
               FROM access_tokens AS a JOIN token_families AS f ON f.id = a.family_id
               WHERE a.token_hash = %s AND a.expires_at > now()""",
            (access_hash,),
        ).fetchone() == (family, None)

        # Exercise the real reuse check with the test session's bound key and a fresh proof.
        proof = sign_token_proof(ECKey.import_key(pending_jwk))
        assert refresh(previous_session["refreshToken"], 400, proof=proof)["error"] == "invalid_grant"
        assert db.execute(
            "SELECT revoke_reason FROM token_families WHERE id = %s", (family,),
        ).fetchone() == ("refresh_token_reuse",)
        assert introspect(rotated["accessToken"]) == {"active": False}

        with page.expect_response(
            lambda response: response.url == DEMO + "/refresh" and response.request.method == "POST",
        ) as failed_refresh:
            page.get_by_role("button", name="Refresh access token", exact=True).click()
        assert failed_refresh.value.status == 401
        expect(page.get_by_role("heading", name="Refresh failed")).to_be_visible()
        assert not any(cookie["name"] == "tg_demo_session" for cookie in context.cookies(DEMO))
        assert not redis.exists(demo_key)
        assert redis.exists(guard_key)

        flow.clear()
        authorization.clear()
        page.get_by_role("link", name="Sign in again", exact=True).click()
        expect(page).to_have_url(DEMO + "/result")
        recovery_thumbprint, = authorization["dpop_jkt"]
        assert recovery_thumbprint != thumbprint
        assert ("GET", urlsplit(TOKEN_GUARD).netloc, "/consent") not in flow
        expect(page.get_by_text("Hi, Integration User", exact=True)).to_be_visible()
        expect(page.get_by_role("table", name="Orders")).to_contain_text("ORD-1001")

        new_cookie = next(cookie for cookie in context.cookies(DEMO) if cookie["name"] == "tg_demo_session")
        recovered_key = session_key("tg:demo:session", new_cookie["value"])
        assert new_cookie["httpOnly"]
        assert recovered_key != demo_key
        assert not redis.exists(demo_key)
        recovered = read_demo_record(redis, recovered_key)
        assert ECKey.import_key(recovered["dpopPrivateJwk"]).thumbprint() == recovery_thumbprint
        details = introspect(recovered["accessToken"])
        assert details["active"] is True
        assert details["cnf"] == {"jkt": recovery_thumbprint}
        recovered_family, stored_thumbprint, revoked_at = db.execute(
            """SELECT f.id, f.dpop_jkt, f.revoked_at
               FROM access_tokens AS a JOIN token_families AS f ON f.id = a.family_id
               WHERE a.token_hash = %s""",
            (digest(recovered["accessToken"]).digest(),),
        ).fetchone()
        assert recovered_family != family
        assert stored_thumbprint == recovery_thumbprint
        assert revoked_at is None

        flow.clear()
        page.get_by_role("link", name="Sign out", exact=True).click()
        expect(page).to_have_url(DEMO + "/signed-out")
        expect(page.get_by_role("heading", name="Signed out")).to_be_visible()
        assert [entry for entry in flow if entry[0] == "POST"] == [
            ("POST", urlsplit(TOKEN_GUARD).netloc, "/logout"),
        ]
        assert ("GET", urlsplit(DEMO).netloc, "/logout/callback") in flow
        assert not {"tg_session", "tg_demo_session"} & {cookie["name"] for cookie in context.cookies()}
        assert redis.exists(guard_key, demo_key, recovered_key) == 0
        assert db.execute(
            "SELECT revoke_reason FROM token_families WHERE id = %s", (recovered_family,),
        ).fetchone() == ("logout",)
        assert introspect(recovered["accessToken"]) == {"active": False}
        assert page.goto(DEMO + "/orders").status == 401
        expect(page.get_by_role("heading", name="Session expired")).to_be_visible()
        browser.close()
