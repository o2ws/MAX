// MAXPlus Anti-Script Gatekeeper (Cloudflare Pages Function)
const EXPECTED_PKG = "com.max.plus";
const EXPECTED_SIG = "CE2BE85B59F42B13834FA81C41A4EC58A26D4A628906FA8C6D3BD6C1AE2CD762";
const SECRET_KEY = "82d9bb33b29ae8ef08b8b2d0fecbd622a4c762e7ab4b763355366e13ee886864";
const MAX_SKEW_SEC = 180;

async function hmacSha256Hex(keyStr, msgStr) {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(keyStr),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", cryptoKey, enc.encode(msgStr));
  return [...new Uint8Array(sigBuf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function onRequest(context) {
  const req = context.request;
  if (req.method !== "GET") {
    return new Response('{"error":"Method Not Allowed"}', { status: 405, headers: { "Content-Type": "application/json" } });
  }

  const tsStr = (req.headers.get("X-App-Time") || "").trim();
  const nonce = (req.headers.get("X-App-Nonce") || "").trim();
  const pkg = (req.headers.get("X-App-Pkg") || "").trim();
  const sig = (req.headers.get("X-App-Sig") || "").trim().toUpperCase();
  const proof = (req.headers.get("X-App-Proof") || "").trim().toLowerCase();

  const ts = parseInt(tsStr, 10);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!ts || Math.abs(nowSec - ts) > MAX_SKEW_SEC) {
    return new Response('{"error":"Forbidden"}', { status: 403, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  }
  if (!/^[a-fA-F0-9]{16,64}$/.test(nonce) || pkg !== EXPECTED_PKG || sig !== EXPECTED_SIG || !/^[a-f0-9]{64}$/.test(proof)) {
    return new Response('{"error":"Forbidden"}', { status: 403, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  }

  const expectedProof = await hmacSha256Hex(SECRET_KEY, tsStr + "|" + nonce + "|" + pkg + "|" + sig);
  if (!timingSafeEqual(proof, expectedProof)) {
    return new Response('{"error":"Forbidden"}', { status: 403, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  }

  const assetResp = await context.next();
  const headers = new Headers(assetResp.headers);
  headers.set("Cache-Control", "no-store, private");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(assetResp.body, { status: assetResp.status, headers });
}