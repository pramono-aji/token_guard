import { createCipheriv, createDecipheriv, createHash, createPublicKey, randomBytes, timingSafeEqual, verify as verifySignature } from "node:crypto";
import { createServer } from "node:http";
import { createClient } from "redis";
import { dpopThumbprint, generateDpopPrivateJwk, signDpopProof } from "./dpop.js";

const port = Number(process.env.PORT ?? "5000");
const clientId = process.env.DEMO_CLIENT_ID ?? "demo-client";
const redirectUri = process.env.DEMO_CLIENT_REDIRECT_URI ?? "http://localhost:5000/callback";
const authorizeUrl = process.env.TOKEN_GUARD_AUTHORIZE_URL ?? "http://localhost:3000/authorize";
const logoutUrl = new URL("/logout", authorizeUrl);
const demoOrigin = new URL(redirectUri).origin;
const logoutTtlSeconds = 120;
const tokenUrl = process.env.TOKEN_GUARD_TOKEN_URL ?? "http://localhost:3000/token";
const jwksUrl = process.env.TOKEN_GUARD_JWKS_URL ?? "http://localhost:3000/.well-known/jwks.json";
const issuer = process.env.TOKEN_GUARD_ISSUER ?? "http://localhost:3000";
const scope = process.env.DEMO_CLIENT_SCOPE ?? "openid profile email";
const ordersAudience = process.env.ORDERS_API_AUDIENCE ?? "";
const ordersUrl = process.env.ORDERS_API_URL ?? "http://localhost:3001/orders";
const transactionTtlSeconds = Number(process.env.DEMO_OAUTH_TRANSACTION_TTL_SECONDS ?? "600");
const stateCookieName = "tg_demo_state";
const sessionCookieName = "tg_demo_session";
const sessionKeyB64 = process.env.DEMO_SESSION_ENCRYPTION_KEY_B64 ?? "";
const sessionEncryptionKey = Buffer.from(sessionKeyB64, "base64");
if (sessionEncryptionKey.length !== 32 || sessionEncryptionKey.toString("base64") !== sessionKeyB64) {
  throw new Error("DEMO_SESSION_ENCRYPTION_KEY_B64 must be a base64-encoded 32-byte key");
}
const oneTimeResults = new Map();
const oneTimeResultTtlMs = 60_000;
const redis = createClient({ url: process.env.REDIS_URL ?? "redis://localhost:6379/0" });
redis.on("error", () => undefined);


function hash(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function encryptDemoRecord(redisKey, value) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", sessionEncryptionKey, iv);
  cipher.setAAD(Buffer.from(redisKey, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
  return JSON.stringify({
    version: 1,
    iv: iv.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
  });
}

async function storeDemoSession(session, refreshExpiresAt) {
  if (refreshExpiresAt <= Math.floor(Date.now() / 1000)) {
    throw new Error("Refresh token expired before session creation");
  }
  const sessionId = randomBytes(32).toString("base64url");
  const redisKey = `tg:demo:session:${hash(sessionId)}`;
  const saved = await redis.set(redisKey, encryptDemoRecord(redisKey, session), { EXAT: refreshExpiresAt, NX: true });
  if (saved !== "OK") throw new Error("Could not store demo session");
  return sessionId;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
}

function matches(left, right) {
  const leftBuffer = Buffer.from(left, "utf8");
  const rightBuffer = Buffer.from(right, "utf8");
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function createTokenExchange(privateJwk, { retryId, timeoutMs = 10_000 } = {}) {
  let nonce;
  function send(parameters) {
    const headers = { Accept: "application/json", DPoP: signDpopProof(privateJwk, "POST", tokenUrl, { nonce }) };
    if (retryId) headers["Idempotency-Key"] = retryId;
    return fetch(tokenUrl, {
      method: "POST",
      headers,
      body: new URLSearchParams(parameters),
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });
  }
  return async (parameters) => {
    const response = await send(parameters);
    const challenge = response.headers.get("DPoP-Nonce");
    if (response.status === 400 && challenge && (await response.clone().json())?.error === "use_dpop_nonce") {
      nonce = challenge;
      return send(parameters);
    }
    return response;
  };
}

async function requestRefreshTokens(session) {
  const exchange = createTokenExchange(session.dpopPrivateJwk, {
    retryId: randomBytes(32).toString("base64url"), timeoutMs: 5_000,
  });
  const parameters = {
    grant_type: "refresh_token", client_id: clientId, refresh_token: session.refreshToken,
  };
  async function attempt() {
    const startedAt = Math.floor(Date.now() / 1000);
    const upstream = await exchange(parameters);
    return { startedAt, tokens: upstream.ok ? await upstream.json() : null };
  }
  try {
    return await attempt();
  } catch {
    // A dropped response can follow a committed rotation. This attempt gets a new proof.
    return attempt();
  }
}

function isDpopTokenType(type) {
  return typeof type === "string" && type.toLowerCase() === "dpop";
}

async function loadOrders({ accessToken, dpopPrivateJwk }) {
  try {
    async function send(nonce) {
      return fetch(ordersUrl, {
        headers: {
          Accept: "application/json",
          Authorization: `DPoP ${accessToken}`,
          DPoP: signDpopProof(dpopPrivateJwk, "GET", ordersUrl, { accessToken, nonce }),
        },
        redirect: "error",
        signal: AbortSignal.timeout(5_000),
      });
    }
    let response = await send();
    const nonce = response.headers.get("DPoP-Nonce");
    if (response.status === 401 && nonce
      && /(?:^|\s|,)DPoP\s+error="use_dpop_nonce"(?:\s|,|$)/i.test(response.headers.get("WWW-Authenticate") ?? "")) {
      response = await send(nonce);
    }
    if (response.status === 503) {
      const retryAfter = response.headers.get("Retry-After");
      return { unavailable: true, retryAfter: /^[0-9]+$/.test(retryAfter ?? "") ? retryAfter : null };
    }
    if (!response.ok) return null;
    const { orders } = await response.json();
    if (!Array.isArray(orders) || orders.some((order) =>
      typeof order?.id !== "string"
      || typeof order.item !== "string"
      || typeof order.status !== "string"
      || !Number.isSafeInteger(order.total_cents)
      || order.total_cents < 0
    )) return null;
    return orders;
  } catch {
    return null;
  }
}

function renderOrders(orders) {
  if (orders === undefined) return "";
  const heading = "<h2>Orders</h2>";
  if (orders === null) return `${heading}<p>Could not load your orders.</p>`;
  if (orders.unavailable) return `${heading}<p>Orders are temporarily unavailable. Try again shortly.</p>`;
  if (!orders.length) return `${heading}<p>No orders found.</p>`;

  const currency = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });
  const rows = orders.map((order) => `
    <tr>
      <th scope="row">${escapeHtml(order.id)}</th>
      <td>${escapeHtml(order.item)}</td>
      <td>${escapeHtml(order.status)}</td>
      <td>${currency.format(order.total_cents / 100)}</td>
    </tr>`).join("");
  return `${heading}<div class="orders"><table aria-label="Orders">
    <thead><tr><th scope="col">Order</th><th scope="col">Item</th><th scope="col">Status</th><th scope="col">Total</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`;
}

function decodeJwtPart(part) {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) throw new Error("Malformed JWT");
  const value = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Malformed JWT");
  return value;
}

async function verifyTokenGuardJwt(encodedToken, expectedType) {
  if (typeof encodedToken !== "string" || encodedToken.length > 16_384) {
    throw new Error("Invalid Token Guard JWT");
  }
  const parts = encodedToken.split(".");
  if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) {
    throw new Error("Malformed JWT");
  }
  const header = decodeJwtPart(parts[0]);
  const claims = decodeJwtPart(parts[1]);
  if (header.alg !== "RS256" || header.typ !== expectedType || typeof header.kid !== "string" || header.crit) {
    throw new Error("Unsupported JWT header");
  }

  const jwksResponse = await fetch(jwksUrl, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(10_000),
  });
  if (!jwksResponse.ok) throw new Error("Could not load signing keys");
  const jwks = await jwksResponse.json();
  const key = Array.isArray(jwks?.keys)
    ? jwks.keys.find((candidate) =>
      candidate?.kid === header.kid
      && candidate.kty === "RSA"
      && candidate.alg === "RS256"
      && candidate.use === "sig"
      && typeof candidate.n === "string"
      && typeof candidate.e === "string")
    : undefined;
  if (!key) throw new Error("JWT signing key was not found");

  const signatureValid = verifySignature(
    "RSA-SHA256",
    Buffer.from(`${parts[0]}.${parts[1]}`, "ascii"),
    createPublicKey({ key, format: "jwk" }),
    Buffer.from(parts[2], "base64url"),
  );
  if (!signatureValid) throw new Error("Invalid JWT signature");

  const now = Math.floor(Date.now() / 1000);
  const audiences = typeof claims.aud === "string"
    ? [claims.aud]
    : Array.isArray(claims.aud) && claims.aud.every((value) => typeof value === "string")
      ? claims.aud
      : [];
  if (claims.iss !== issuer || !audiences.includes(clientId)) throw new Error("Invalid JWT issuer or audience");
  if (audiences.length > 1 && claims.azp !== clientId) throw new Error("Invalid authorized party");
  if (claims.azp !== undefined && claims.azp !== clientId) throw new Error("Invalid authorized party");
  if (!Number.isFinite(claims.exp) || claims.exp <= now) throw new Error("Expired JWT");
  if (!Number.isFinite(claims.iat) || claims.iat > now + 60) throw new Error("Invalid JWT issue time");
  return claims;
}

async function validateIdToken(encodedToken, expectedNonce) {
  const claims = await verifyTokenGuardJwt(encodedToken, "JWT");
  if (typeof claims.sub !== "string" || !claims.sub) throw new Error("Missing ID token subject");
  if (typeof expectedNonce !== "string" || !expectedNonce || !matches(claims.nonce ?? "", expectedNonce)) {
    throw new Error("ID token nonce did not match");
  }
  return claims;
}

function cookieValue(request, name) {
  const header = request.headers.cookie;
  if (!header) return undefined;
  for (const item of header.split(";")) {
    const separator = item.indexOf("=");
    if (separator < 0) continue;
    if (item.slice(0, separator).trim() === name) {
      return decodeURIComponent(item.slice(separator + 1).trim());
    }
  }
  return undefined;
}

function demoSessionKey(request) {
  const sessionId = cookieValue(request, sessionCookieName);
  return /^[A-Za-z0-9_-]{43}$/.test(sessionId ?? "") ? `tg:demo:session:${hash(sessionId)}` : null;
}

async function loadDemoSession(sessionKey) {
  const sessionJson = sessionKey && await redis.get(sessionKey);
  const session = sessionJson && decryptDemoRecord(sessionKey, JSON.parse(sessionJson));
  return session?.dpopPrivateJwk ? session : null;
}

function decryptDemoRecord(redisKey, record) {
  const decipher = createDecipheriv("aes-256-gcm", sessionEncryptionKey, Buffer.from(record.iv, "base64url"));
  decipher.setAAD(Buffer.from(redisKey, "utf8"));
  decipher.setAuthTag(Buffer.from(record.tag, "base64url"));
  return JSON.parse(Buffer.concat([
    decipher.update(Buffer.from(record.ciphertext, "base64url")), decipher.final(),
  ]).toString("utf8"));
}

function renderGreeting(session) {
  const name = typeof session?.displayName === "string" ? session.displayName.trim() : "";
  return `<p class="greeting">Hi, ${escapeHtml(name || "there")}</p>`;
}

async function signOutLink(sessionKey) {
  const intent = randomBytes(32).toString("base64url");
  await redis.set(`tg:demo:logout:intent:${hash(intent)}`, sessionKey, { EX: 900 });
  return `<a class="button" href="/logout/start?intent=${intent}">Sign out</a>`;
}

async function sessionActions(sessionKey) {
  const intent = randomBytes(32).toString("base64url");
  await redis.set(`tg:demo:refresh:intent:${hash(intent)}`, sessionKey, { EX: 900 });
  return `<form method="post" action="/refresh">
    <input type="hidden" name="intent" value="${intent}">
    <button class="button" type="submit">Refresh access token</button>
  </form>${await signOutLink(sessionKey)}`;
}

// Replace only the version we read. This also prevents restoring a session
// that was deleted by a simultaneous sign-out.
async function updateDemoSession(sessionKey, previous, replacement, expiresAt = 0) {
  return await redis.eval(`
    if redis.call("GET", KEYS[1]) ~= ARGV[1] then return 0 end
    if ARGV[2] == "" then return redis.call("DEL", KEYS[1]) end
    if ARGV[3] == "0" then
      redis.call("SET", KEYS[1], ARGV[2], "KEEPTTL")
    else
      redis.call("SET", KEYS[1], ARGV[2], "EXAT", ARGV[3])
    end
    return 1
  `, { keys: [sessionKey], arguments: [previous, replacement, String(expiresAt)] }) === 1;
}

function setSessionCookie(response, sessionId, maxAge) {
  const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
  response.setHeader("Set-Cookie",
    `${sessionCookieName}=${sessionId}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure}`);
}

async function refreshSession(request, response) {
  const sessionKey = demoSessionKey(request);
  if (!sessionKey || request.headers["content-type"]?.split(";")[0] !== "application/x-www-form-urlencoded") {
    page(response, 403, "Refresh unavailable", "Start from the signed-in demo page.");
    return;
  }
  let body = "";
  for await (const chunk of request) {
    body += chunk.toString("utf8");
    if (body.length > 1024) {
      page(response, 400, "Invalid refresh request", "Return to the demo and try again.");
      return;
    }
  }
  const intents = new URLSearchParams(body).getAll("intent");
  const intent = intents[0] ?? "";
  const intentKey = `tg:demo:refresh:intent:${hash(intent)}`;
  if (intents.length !== 1 || !/^[A-Za-z0-9_-]{43}$/.test(intent)
      || await redis.get(intentKey) !== sessionKey || await redis.getDel(intentKey) !== sessionKey) {
    page(response, 403, "Refresh unavailable", "Return to the demo for a new refresh button.");
    return;
  }

  const previous = await redis.get(sessionKey);
  const session = previous && decryptDemoRecord(sessionKey, JSON.parse(previous));
  if (!session?.dpopPrivateJwk) {
    page(response, 401, "Session expired", '<a class="button" href="/login">Sign in again</a>');
    return;
  }
  // Keep the claim until the exchange settles. A process restart must not
  // make a possibly used refresh token eligible for another exchange.
  const claimed = encryptDemoRecord(sessionKey, { ...session, refreshPending: true });
  if (session.refreshPending || !await updateDemoSession(sessionKey, previous, claimed)) {
    page(response, 409, "Refresh already started", 'Return to the demo to check the session, or <a href="/login">sign in again</a>.');
    return;
  }

  try {
    const { startedAt, tokens } = await requestRefreshTokens(session);
    if (!tokens) throw new Error("Refresh failed");
    const { access_token, refresh_token, expires_in, refresh_token_expires_at, token_type } = tokens;
    const currentTime = Math.floor(Date.now() / 1000);
    if (!isDpopTokenType(token_type)
        || typeof access_token !== "string" || !access_token || access_token === session.accessToken
        || typeof refresh_token !== "string" || !refresh_token || refresh_token === session.refreshToken
        || !Number.isSafeInteger(expires_in) || expires_in <= 0
        || !Number.isSafeInteger(refresh_token_expires_at) || refresh_token_expires_at <= currentTime) {
      throw new Error("Invalid refresh response");
    }
    const updated = encryptDemoRecord(sessionKey, {
      ...session,
      accessToken: access_token,
      refreshToken: refresh_token,
      accessExpiresAt: startedAt + expires_in,
      refreshExpiresAt: refresh_token_expires_at,
    });
    if (!await updateDemoSession(sessionKey, claimed, updated, refresh_token_expires_at)) {
      throw new Error("Session changed during refresh");
    }
    setSessionCookie(response, cookieValue(request, sessionCookieName), refresh_token_expires_at - currentTime);
    response.writeHead(303, { Location: "/orders", "Cache-Control": "no-store" });
    response.end();
  } catch {
    await updateDemoSession(sessionKey, claimed, "");
    setSessionCookie(response, "", 0);
    page(response, 401, "Refresh failed", '<a class="button" href="/login">Sign in again</a>');
  }
}

async function startLogout(request, response, url) {
  const sessionKey = demoSessionKey(request);
  const intents = url.searchParams.getAll("intent");
  if (!sessionKey || intents.length !== 1 || !/^[A-Za-z0-9_-]{43}$/.test(intents[0])) {
    page(response, 403, "Sign-out unavailable", "Start sign-out from the demo page.");
    return;
  }
  const intentKey = `tg:demo:logout:intent:${hash(intents[0])}`;
  if (await redis.get(intentKey) !== sessionKey || await redis.getDel(intentKey) !== sessionKey) {
    page(response, 403, "Sign-out link expired", "Return to the demo for a new sign-out link.");
    return;
  }
  const session = await loadDemoSession(sessionKey);
  if (!session) {
    page(response, 400, "Session expired", "Return to the demo to sign in again.");
    return;
  }

  const ticket = randomBytes(32).toString("base64url");
  const state = randomBytes(32).toString("base64url");
  await redis.multi()
    .set(`tg:demo:logout:request:${hash(ticket)}`, JSON.stringify({
      client_id: clientId, refresh_hash: hash(session.refreshToken), state,
    }), { EX: logoutTtlSeconds })
    .set(`tg:demo:logout:state:${hash(state)}`, sessionKey, { EX: logoutTtlSeconds })
    .exec();

  const nonce = randomBytes(18).toString("base64");
  response.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Referrer-Policy": "strict-origin",
    "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; form-action ${logoutUrl.origin} ${demoOrigin}; base-uri 'none'; frame-ancestors 'none'`,
  });
  response.end(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Signing out</title>
    <form id="logout" method="post" action="${escapeHtml(logoutUrl.href)}">
      <input type="hidden" name="logout_request" value="${ticket}">
      <button type="submit">Continue signing out</button>
    </form>
    <script nonce="${nonce}">document.getElementById("logout").submit();</script></html>`);
}

async function completeLogout(request, response, url) {
  try {
    const results = url.searchParams.getAll("result");
    const states = url.searchParams.getAll("state");
    const sessionKey = demoSessionKey(request);
    if (results.length !== 1 || states.length !== 1 || !sessionKey
        || !/^[A-Za-z0-9_-]{43}$/.test(states[0])) {
      throw new Error("Invalid logout callback");
    }
    const claims = await verifyTokenGuardJwt(results[0], "tg-logout+jwt");
    const stateKey = `tg:demo:logout:state:${hash(states[0])}`;
    if (claims.state !== states[0] || await redis.get(stateKey) !== sessionKey) {
      throw new Error("Logout does not match the demo session");
    }
    await redis.multi().del(stateKey).del(sessionKey).exec();
  } catch {
    page(response, 400, "Sign-out could not be confirmed", "Return to the demo and try signing out again.");
    return;
  }

  const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
  response.writeHead(303, {
    Location: "/signed-out",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Set-Cookie": [
      `${sessionCookieName}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
      `tg_demo_result=; Path=/result; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
    ],
  });
  response.end();
}

function page(response, status, title, message) {
  const body = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>${title} · Token Guard</title>
  <style>
    :root { font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #1a2638; background: #f4f7fb; font-synthesis: none; }
    * { box-sizing: border-box; }
    body { min-height: 100vh; margin: 0; background: radial-gradient(ellipse at 80% 0%, #e2edff 0, transparent 44%), #f4f7fb; }
    .shell { width: min(100% - 36px, 620px); margin: 0 auto; padding: 34px 0 28px; }
    .brand { display: flex; align-items: center; gap: 11px; margin: 0 0 28px; color: #33435a; font-size: 14px; font-weight: 700; letter-spacing: .01em; }
    .brand-mark { display: grid; width: 34px; height: 34px; place-items: center; border-radius: 11px; color: white; background: #315ce8; box-shadow: 0 5px 14px #315ce833; font-size: 12px; font-weight: 800; }
    .brand-tag { margin-left: auto; color: #75839a; font-size: 10px; font-weight: 750; letter-spacing: .13em; }
    main { padding: clamp(26px, 6vw, 48px); border: 1px solid #e4eaf2; border-radius: 23px; background: #fff; box-shadow: 0 22px 70px #29476f12; }
    .eyebrow { margin: 0 0 12px; color: #315ce8; font-size: 11px; font-weight: 800; letter-spacing: .14em; text-transform: uppercase; }
    h1 { margin: 0; color: #172438; font-size: clamp(28px, 5vw, 38px); line-height: 1.12; letter-spacing: -.04em; }
    .copy { margin-top: 18px; color: #617086; font-size: 15px; line-height: 1.7; }
    .copy p { margin: 0 0 16px; }
    .copy .greeting { color: #23344a; font-size: 18px; font-weight: 650; overflow-wrap: anywhere; }
    .copy .button { display: inline-flex; align-items: center; gap: 12px; margin: 7px 0 4px; padding: 13px 18px; border-radius: 12px; color: #fff; background: #315ce8; box-shadow: 0 8px 18px #315ce833; font-size: 14px; font-weight: 700; text-decoration: none; transition: background .15s ease, transform .15s ease; }
    .copy .button:hover { transform: translateY(-1px); background: #244bc9; }
    .copy button.button { border: 0; cursor: pointer; font-family: inherit; }
    .copy .button:focus-visible, .back:focus-visible { outline: 3px solid #8da9ff; outline-offset: 3px; }
    .copy .subtle { margin-top: 15px; color: #8290a4; font-size: 13px; }
    .copy h2 { margin: 22px 0 8px; color: #43536b; font-size: 12px; letter-spacing: .06em; text-transform: uppercase; }
    .orders { margin-bottom: 18px; overflow-x: auto; }
    .orders table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
    .orders th, .orders td { padding: 8px; border-bottom: 1px solid #e4eaf2; }
    .orders th { color: #43536b; }
    .orders th:last-child, .orders td:last-child { text-align: right; white-space: nowrap; }
    .token-output { max-height: 190px; overflow: auto; margin: 0; padding: 13px; border: 1px solid #e4eaf2; border-radius: 10px; background: #f7f9fc; color: #33445d; font: 11px/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; white-space: pre-wrap; user-select: all; }
    .back { display: inline-block; margin-top: 22px; color: #315ce8; font-size: 13px; font-weight: 650; text-decoration: none; }
    .footnote { margin: 18px 4px 0; color: #8793a5; font-size: 12px; text-align: center; }
    @media (max-width: 480px) { .shell { width: min(100% - 24px, 620px); padding-top: 20px; } .brand { margin-bottom: 18px; } main { border-radius: 18px; } }
  </style>
</head>
<body><div class="shell">
  <header class="brand"><span class="brand-mark" aria-hidden="true">TG</span><span>Token Guard</span><span class="brand-tag">DEMO CLIENT</span></header>
  <main><p class="eyebrow">OAuth 2.0 · PKCE</p><h1>${title}</h1><div class="copy">${message}</div><a class="back" href="/">← Back to demo client</a></main>
  <p class="footnote">A local demo of a protected sign-in flow.</p>
</div></body>
</html>`;
  response.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  });
  response.end(body);
}

function clearStateCookie(response) {
  const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
  response.setHeader(
    "Set-Cookie",
    `${stateCookieName}=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
  );
}

function finishCallback(response, result, tokens, sessionCookie) {
  const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
  let resultCookie = result;
  if (tokens) {
    const resultId = randomBytes(32).toString("base64url");
    oneTimeResults.set(resultId, tokens);
    const timer = setTimeout(() => oneTimeResults.delete(resultId), oneTimeResultTtlMs);
    timer.unref?.();
    resultCookie = `tokens:${resultId}`;
  }
  response.writeHead(303, {
    Location: "/result",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Set-Cookie": [
      `${stateCookieName}=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
      `tg_demo_result=${resultCookie}; Path=/result; Max-Age=30; HttpOnly; SameSite=Lax${secure}`,
      ...(sessionCookie ? [sessionCookie] : []),
    ],
  });
  response.end();
}

async function startAuthorization(response) {
  const state = randomBytes(32).toString("base64url");
  const nonce = randomBytes(32).toString("base64url");
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
  const dpopPrivateJwk = generateDpopPrivateJwk();
  const transaction = {
    state,
    codeVerifier,
    nonce,
    dpopPrivateJwk,
    createdAt: Math.floor(Date.now() / 1000),
  };
  const transactionKey = `tg:demo:oauth:${hash(state)}`;
  const stored = await redis.set(
    transactionKey,
    encryptDemoRecord(transactionKey, transaction),
    { EX: transactionTtlSeconds, NX: true },
  );
  if (!stored) {
    page(response, 503, "Sign-in unavailable", "Could not start an authorization request.");
    return;
  }

  const authorize = new URL(authorizeUrl);
  authorize.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope,
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    dpop_jkt: dpopThumbprint(dpopPrivateJwk),
    nonce,
  }).toString();
  if (ordersAudience) authorize.searchParams.append("resource", ordersAudience);
  const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
  response.writeHead(302, {
    Location: authorize.toString(),
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Set-Cookie": `${stateCookieName}=${state}; Path=/callback; Max-Age=${transactionTtlSeconds}; HttpOnly; SameSite=Lax${secure}`,
  });
  response.end();
}

async function completeAuthorization(request, response, url) {
  const states = url.searchParams.getAll("state");
  const stateCookie = cookieValue(request, stateCookieName);
  if (states.length !== 1 || !stateCookie || !matches(stateCookie, states[0])) {
    clearStateCookie(response);
    page(response, 400, "Authorization failed", "The OAuth state did not match.");
    return;
  }

  const transactionKey = `tg:demo:oauth:${hash(states[0])}`;
  const transactionJson = await redis.getDel(transactionKey);
  if (!transactionJson) {
    clearStateCookie(response);
    page(response, 400, "Authorization expired", "Start a new sign-in from the demo client.");
    return;
  }
  let transaction;
  try {
    const record = JSON.parse(transactionJson);
    transaction = decryptDemoRecord(transactionKey, record);
  } catch {
    clearStateCookie(response);
    page(response, 400, "Authorization failed", "The saved OAuth request was invalid.");
    return;
  }
  if (typeof transaction?.state !== "string" || !matches(transaction.state, states[0])
      || typeof transaction.codeVerifier !== "string" || !transaction.codeVerifier
      || !transaction.dpopPrivateJwk) {
    clearStateCookie(response);
    page(response, 400, "Authorization failed", "The saved OAuth request was invalid.");
    return;
  }

  const errors = url.searchParams.getAll("error");
  if (errors.length > 0) {
    if (errors.length !== 1 || url.searchParams.has("code")) {
      clearStateCookie(response);
      page(response, 400, "Authorization failed", "Token Guard returned an invalid authorization response.");
      return;
    }
    finishCallback(response, "denied");
    return;
  }

  const codes = url.searchParams.getAll("code");
  if (codes.length !== 1 || !codes[0] || codes[0].length > 4096) {
    clearStateCookie(response);
    page(response, 400, "Authorization failed", "Token Guard did not return one authorization code.");
    return;
  }

  try {
    const exchangeStartedAt = Math.floor(Date.now() / 1000);
    const exchange = createTokenExchange(transaction.dpopPrivateJwk);
    const tokenHttpResponse = await exchange({
      grant_type: "authorization_code",
      code: codes[0],
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: transaction.codeVerifier,
    });
    const tokenResponse = await tokenHttpResponse.json();
    if (!tokenHttpResponse.ok || typeof tokenResponse?.access_token !== "string") {
      process.stdout.write(`Token exchange failed with HTTP ${tokenHttpResponse.status}\n`);
      finishCallback(response, "error");
      return;
    }
    const { access_token, refresh_token, expires_in, refresh_token_expires_at, id_token, token_type } = tokenResponse;
    if (!isDpopTokenType(token_type)
        || !access_token || typeof refresh_token !== "string" || !refresh_token
        || !Number.isSafeInteger(expires_in) || expires_in <= 0
        || !Number.isSafeInteger(refresh_token_expires_at)) {
      throw new Error("Token exchange did not return valid session credentials");
    }
    const identity = scope.split(/\s+/).includes("openid")
      ? await validateIdToken(id_token, transaction.nonce)
      : undefined;
    const session = {
      accessToken: access_token,
      refreshToken: refresh_token,
      dpopPrivateJwk: transaction.dpopPrivateJwk,
      accessExpiresAt: exchangeStartedAt + expires_in,
      refreshExpiresAt: refresh_token_expires_at,
      userId: identity?.sub,
      displayName: typeof identity?.name === "string" ? identity.name : undefined,
    };
    const sessionId = await storeDemoSession(session, refresh_token_expires_at);
    const orders = ordersAudience ? await loadOrders(session) : undefined;
    const maxAge = Math.max(0, refresh_token_expires_at - Math.floor(Date.now() / 1000));
    const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
    const sessionCookie = `${sessionCookieName}=${sessionId}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure}`;
    finishCallback(response, "approved", {
      accessToken: access_token,
      idToken: id_token,
      refreshToken: refresh_token,
      orders,
    }, sessionCookie);
  } catch {
    process.stdout.write("Demo authorization could not establish a session\n");
    finishCallback(response, "error");
  }
}

const server = createServer((request, response) => {
  void (async () => {
    try {
      const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);
      process.stdout.write(`Demo client request: ${request.method} ${url.pathname}\n`);
      if (request.method === "POST" && url.pathname === "/refresh") {
        await refreshSession(request, response);
        return;
      }
      if (request.method !== "GET") {
        response.writeHead(405, { Allow: "GET", "Cache-Control": "no-store" });
        response.end("Method not allowed");
        return;
      }
      if (url.pathname === "/") {
        const sessionKey = demoSessionKey(request);
        const session = await loadDemoSession(sessionKey);
        if (session) {
          page(response, 200, "Token Guard demo client", renderGreeting(session) + await sessionActions(sessionKey));
          return;
        }
        page(
          response,
          200,
          "Token Guard demo client",
          '<p>Use your Token Guard account to authorize this demo client.</p><a class="button" href="/login">Sign in with Token Guard <span aria-hidden="true">→</span></a><p class="subtle">You’ll review the requested access before approving it.</p>',
        );
        return;
      }
      if (url.pathname === "/login") {
        await startAuthorization(response);
        return;
      }
      if (url.pathname === "/callback") {
        await completeAuthorization(request, response, url);
        return;
      }
      if (url.pathname === "/logout/start") {
        await startLogout(request, response, url);
        return;
      }
      if (url.pathname === "/logout/callback") {
        await completeLogout(request, response, url);
        return;
      }
      if (url.pathname === "/signed-out") {
        page(response, 200, "Signed out", '<a class="button" href="/login">Sign in again</a>');
        return;
      }
      if (url.pathname === "/orders") {
        const sessionKey = demoSessionKey(request);
        const session = await loadDemoSession(sessionKey);
        if (!session) {
          page(response, 401, "Session expired", '<a class="button" href="/login">Sign in again</a>');
          return;
        }
        const orders = ordersAudience ? await loadOrders(session) : undefined;
        if (orders?.retryAfter) response.setHeader("Retry-After", orders.retryAfter);
        page(response, orders?.unavailable ? 503 : 200, "Demo account",
          renderGreeting(session) + renderOrders(orders) + await sessionActions(sessionKey));
        return;
      }
      if (url.pathname === "/result") {
        const result = cookieValue(request, "tg_demo_result");
        const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
        response.setHeader(
          "Set-Cookie",
          `tg_demo_result=; Path=/result; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
        );
        if (result?.startsWith("tokens:")) {
          const resultId = result.slice("tokens:".length);
          const tokens = oneTimeResults.get(resultId);
          oneTimeResults.delete(resultId);
          if (!tokens?.accessToken) {
            page(response, 400, "Tokens expired", "The temporary token display expired or was already viewed. Start a new sign-in to view tokens.");
            return;
          }
          const tokenSections = [
            ["Access token", tokens.accessToken],
            ["ID token", tokens.idToken],
            ["Refresh token", tokens.refreshToken],
          ].filter(([, value]) => value).map(([label, value]) => (
            `<h2>${label}</h2><pre class="token-output">${escapeHtml(value)}</pre>`
          )).join("");
          const tokenMarkup = `<p>Token Guard returned these values. They are shown once and disappear when you refresh this page.</p>${tokenSections}`;
          const sessionKey = demoSessionKey(request);
          const session = await loadDemoSession(sessionKey);
          const actions = session ? await sessionActions(sessionKey) : "";
          page(response, 200, "Authorization complete", renderGreeting(session) + renderOrders(tokens.orders) + actions + tokenMarkup);
          return;
        }
        if (result === "approved") {
          page(
            response,
            200,
            "Authorization complete",
            "The authorization code was exchanged successfully.",
          );
        } else if (result === "denied") {
          page(response, 200, "Authorization denied", "You denied the requested access.");
        } else if (result === "error") {
          page(response, 400, "Token exchange failed", "Token Guard could not exchange the authorization code. Start a new sign-in and try again.");
        } else {
          page(response, 400, "Authorization response unavailable", "Start a new sign-in from the demo client.");
        }
        return;
      }
      if (url.pathname === "/health") {
        await redis.ping();
        response.writeHead(200, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
        response.end("ok");
        return;
      }
      page(response, 404, "Not found", "That demo client page does not exist.");
    } catch {
      page(response, 503, "Demo client unavailable", "The authorization service is temporarily unavailable.");
    }
  })();
});

await redis.connect();
server.listen(port, "0.0.0.0", () => {
  process.stdout.write(`Token Guard demo client listening on port ${port}\n`);
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => {
    server.close(() => {
      void redis.close().finally(() => process.exit(0));
    });
  });
}
