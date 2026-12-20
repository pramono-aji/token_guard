import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";

export function generateDpopPrivateJwk() {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return privateKey.export({ format: "jwk" });
}

function publicJwk({ crv, kty, x, y }) {
  // RFC 7638 hashes these members in lexicographic order.
  return { crv, kty, x, y };
}

export function dpopThumbprint(privateJwk) {
  return createHash("sha256").update(JSON.stringify(publicJwk(privateJwk))).digest("base64url");
}

export function signDpopProof(privateJwk, method, url, { accessToken, nonce } = {}) {
  const target = new URL(url);
  target.search = "";
  target.hash = "";
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: publicJwk(privateJwk) };
  const claims = {
    jti: randomBytes(16).toString("base64url"),
    htm: method,
    htu: target.href,
    iat: Math.floor(Date.now() / 1000),
  };
  if (accessToken !== undefined) {
    claims.ath = createHash("sha256").update(accessToken, "ascii").digest("base64url");
  }
  if (nonce !== undefined) claims.nonce = nonce;
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
  const encodedClaims = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const input = `${encodedHeader}.${encodedClaims}`;
  const key = createPrivateKey({ key: privateJwk, format: "jwk" });
  const signature = sign("sha256", Buffer.from(input, "ascii"), { key, dsaEncoding: "ieee-p1363" });
  return `${input}.${signature.toString("base64url")}`;
}
