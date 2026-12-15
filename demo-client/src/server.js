import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { createClient } from "redis";

const port = Number(process.env.PORT ?? "5000");
const clientId = process.env.DEMO_CLIENT_ID ?? "demo-client";
const redirectUri = process.env.DEMO_CLIENT_REDIRECT_URI ?? "http://localhost:5000/callback";
const authorizeUrl = process.env.TOKEN_GUARD_AUTHORIZE_URL ?? "http://localhost:3000/authorize";
const scope = process.env.DEMO_CLIENT_SCOPE ?? "openid profile email";
const transactionTtlSeconds = Number(process.env.DEMO_OAUTH_TRANSACTION_TTL_SECONDS ?? "600");
const authorizationCodeTtlSeconds = Number(
  process.env.DEMO_AUTHORIZATION_CODE_TTL_SECONDS ?? "60",
);
const stateCookieName = "tg_demo_state";
const redis = createClient({ url: process.env.REDIS_URL ?? "redis://localhost:6379/0" });
redis.on("error", () => undefined);


function hash(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function matches(left, right) {
  const leftBuffer = Buffer.from(left, "utf8");
  const rightBuffer = Buffer.from(right, "utf8");
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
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
    .copy .button { display: inline-flex; align-items: center; gap: 12px; margin: 7px 0 4px; padding: 13px 18px; border-radius: 12px; color: #fff; background: #315ce8; box-shadow: 0 8px 18px #315ce833; font-size: 14px; font-weight: 700; text-decoration: none; transition: background .15s ease, transform .15s ease; }
    .copy .button:hover { transform: translateY(-1px); background: #244bc9; }
    .copy .button:focus-visible, .back:focus-visible { outline: 3px solid #8da9ff; outline-offset: 3px; }
    .copy .subtle { margin-top: 15px; color: #8290a4; font-size: 13px; }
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

function finishCallback(response, result) {
  const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
  response.writeHead(303, {
    Location: "/result",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Set-Cookie": [
      `${stateCookieName}=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
      `tg_demo_result=${result}; Path=/result; Max-Age=30; HttpOnly; SameSite=Lax${secure}`,
    ],
  });
  response.end();
}

async function startAuthorization(response) {
  const state = randomBytes(32).toString("base64url");
  const nonce = randomBytes(32).toString("base64url");
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
  const transaction = {
    state,
    codeVerifier,
    nonce,
    createdAt: Math.floor(Date.now() / 1000),
  };
  const stored = await redis.set(
    `tg:demo:oauth:${hash(state)}`,
    JSON.stringify(transaction),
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
    nonce,
  }).toString();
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

  const transactionJson = await redis.getDel(`tg:demo:oauth:${hash(states[0])}`);
  if (!transactionJson) {
    clearStateCookie(response);
    page(response, 400, "Authorization expired", "Start a new sign-in from the demo client.");
    return;
  }
  let transaction;
  try {
    transaction = JSON.parse(transactionJson);
  } catch {
    clearStateCookie(response);
    page(response, 400, "Authorization failed", "The saved OAuth request was invalid.");
    return;
  }
  if (!transaction || !matches(transaction.state, states[0]) || !transaction.codeVerifier) {
    clearStateCookie(response);
    page(response, 400, "Authorization failed", "The saved OAuth request was invalid.");
    return;
  }

  const errors = url.searchParams.getAll("error");
  if (errors.length > 0) {
    finishCallback(response, "denied");
    return;
  }

  const codes = url.searchParams.getAll("code");
  if (codes.length !== 1 || !codes[0] || codes[0].length > 4096) {
    clearStateCookie(response);
    page(response, 400, "Authorization failed", "Token Guard did not return one authorization code.");
    return;
  }

  const codeKey = `tg:demo:code:${hash(codes[0])}`;
  const stored = await redis.set(
    codeKey,
    JSON.stringify({
      codeVerifier: transaction.codeVerifier,
      nonce: transaction.nonce,
      receivedAt: Math.floor(Date.now() / 1000),
    }),
    { EX: authorizationCodeTtlSeconds, NX: true },
  );
  if (!stored) {
    clearStateCookie(response);
    page(response, 503, "Authorization unavailable", "Could not save the temporary authorization response.");
    return;
  }
  finishCallback(response, "approved");
}

const server = createServer((request, response) => {
  void (async () => {
    try {
      const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);
      if (request.method !== "GET") {
        response.writeHead(405, { Allow: "GET", "Cache-Control": "no-store" });
        response.end("Method not allowed");
        return;
      }
      if (url.pathname === "/") {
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
      if (url.pathname === "/result") {
        const result = cookieValue(request, "tg_demo_result");
        const secure = new URL(redirectUri).protocol === "https:" ? "; Secure" : "";
        response.setHeader(
          "Set-Cookie",
          `tg_demo_result=; Path=/result; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
        );
        if (result === "approved") {
          page(
            response,
            200,
            "Authorization complete",
            "The authorization code was received and saved briefly for the future token exchange. No tokens were requested or stored.",
          );
        } else if (result === "denied") {
          page(response, 200, "Authorization denied", "You denied the requested access.");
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
