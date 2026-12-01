import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { InputError, qaI18n, reconcileLedgers, solidityQuickscan } from "./audit_tools.mjs";

const DEFAULT_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
const DEFAULT_FEE_PAYER = "F742C4VfFLQ9zRQyithoj5229ZgtX2WqKCSFKgH2EThq";
const CHAINS = [
  {
    legacy: "base", network: "eip155:8453", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    payTo: "0xe30a013ba2d32ce51481006ca5c06f6ede188024",
    extra: { name: "USD Coin", version: "2" },
  },
  {
    legacy: "solana", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    payTo: "F4FVdS3sM7PF2kwxF4sd6deAMc73RX97Gs5xNTedjrpn",
  },
];
const ROUTES = new Map([
  ["/v1/audit/solidity-quickscan", { amount: "50000", description: "Heuristic Solidity risk scan", run: solidityQuickscan }],
  ["/v1/qa/i18n-json", { amount: "20000", description: "JSON localization quality checks", run: qaI18n }],
  ["/v1/reconcile/csv-json", { amount: "30000", description: "Ledger reconciliation", run: reconcileLedgers }],
]);
const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64");
const utf8 = new TextDecoder("utf-8", { fatal: true });

function decodeBase64(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  const buffer = Buffer.from(value, "base64");
  return value === buffer.toString("base64") || value === buffer.toString("base64").replace(/=+$/, "")
    ? buffer : null;
}

function exactMatch(presented, advertised) {
  return object(presented) &&
    ["scheme", "network", "asset", "payTo", "amount", "maxTimeoutSeconds"].every((key) => presented[key] === advertised[key]) &&
    object(presented.extra) && Object.keys(presented.extra).length === Object.keys(advertised.extra).length &&
    Object.entries(advertised.extra).every(([key, value]) => presented.extra[key] === value);
}

function replayIdentity(payment, chain, now) {
  if (chain.legacy === "base") {
    const auth = payment.payload.authorization;
    if (!object(auth) || typeof auth.from !== "string" || !/^0x[0-9a-f]{40}$/i.test(auth.from) ||
        typeof auth.nonce !== "string" || !/^0x[0-9a-f]{64}$/i.test(auth.nonce) ||
        typeof auth.validBefore !== "string" || !/^\d{1,13}$/.test(auth.validBefore)) return null;
    const expires = Number(auth.validBefore) * 1000;
    if (expires <= now) return null;
    return { key: `${chain.network}:${auth.from.toLowerCase()}:${auth.nonce.toLowerCase()}`, expires };
  }
  const tx = decodeBase64(payment.payload.transaction);
  if (!tx || tx.length > 1232 || tx.length < 66) return null;
  // Hash the Solana message, not mutable signature slots. Packet-sized transactions
  // can only have a single-byte shortvec signature count.
  const count = tx[0], messageOffset = 1 + count * 64;
  if (!count || count > 19 || messageOffset >= tx.length) return null;
  const message = tx.subarray(messageOffset);
  const header = (message[0] & 0x80) === 0 ? 0 : 1;
  if (message[header] !== count) return null;
  return { key: `${chain.network}:${createHash("sha256").update(message).digest("hex")}` };
}

class PaymentRejected extends Error {}

function facilitatorClient(base, timeout) {
  const endpoint = new URL(base);
  if (!["http:", "https:"].includes(endpoint.protocol) || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new TypeError("facilitatorUrl must be an HTTP(S) base URL");
  }
  async function post(action, context) {
    const response = await fetch(`${endpoint.href.replace(/\/$/, "")}/${action}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(context),
      signal: AbortSignal.timeout(timeout),
      redirect: "error",
    });
    const data = await response.json();
    if (action === "verify" && response.status < 500 && data?.isValid === false) throw new PaymentRejected();
    if (!response.ok || !object(data)) throw new Error("invalid facilitator response");
    return data;
  }
  return async (context, prepare) => {
    const verification = await post("verify", context);
    if (verification.isValid !== true) throw new Error("invalid verification response");
    prepare();
    return post("settle", context);
  };
}

class BodyTooLarge extends Error {}
async function jsonBody(req, cap) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > cap) throw new BodyTooLarge();
    chunks.push(chunk);
  }
  let body;
  try { body = JSON.parse(utf8.decode(Buffer.concat(chunks, size))); }
  catch { throw new InputError("body must be valid UTF-8 JSON"); }
  if (!object(body)) throw new InputError("body must be a JSON object");
  return body;
}

export function createX402MicroServer({
  publicOrigin,
  facilitatorUrl = DEFAULT_FACILITATOR,
  solanaFeePayer,
  verifyAndSettle,
  maxBodyBytes = 128 * 1024,
  maxPaymentHeaderBytes = 8192,
  facilitatorTimeoutMs = 10_000,
  replayTtlMs = 600_000,
  maxReplayEntries = 10_000,
} = {}) {
  for (const [name, value] of Object.entries({ maxBodyBytes, maxPaymentHeaderBytes, facilitatorTimeoutMs, replayTtlMs, maxReplayEntries })) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new TypeError(`${name} must be a positive safe integer`);
  }
  const payment = verifyAndSettle ?? facilitatorClient(facilitatorUrl, facilitatorTimeoutMs);
  if (typeof payment !== "function") throw new TypeError("verifyAndSettle must be a function");
  const feePayer = solanaFeePayer ?? ((facilitatorUrl === DEFAULT_FACILITATOR || verifyAndSettle) ? DEFAULT_FEE_PAYER : null);
  if (typeof feePayer !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(feePayer)) {
    throw new TypeError("set solanaFeePayer to the exact-scheme Solana fee payer for this facilitator");
  }
  const origin = publicOrigin === undefined ? undefined : new URL(publicOrigin);
  if (origin && (!["http:", "https:"].includes(origin.protocol) || origin.href !== `${origin.origin}/`)) {
    throw new TypeError("publicOrigin must be an HTTP(S) origin with no path or credentials");
  }
  const replay = new Map();
  function offer(path, route, port) {
    const resource = { url: `${origin?.origin ?? `http://localhost:${port}`}${path}`, description: route.description, mimeType: "application/json" };
    const accepts = (version) => CHAINS.map((c) => ({
      scheme: "exact", network: version === 1 ? c.legacy : c.network, asset: c.asset,
      payTo: c.payTo, maxTimeoutSeconds: 60, extra: c.extra ?? { feePayer },
      ...(version === 1 ? {
        maxAmountRequired: route.amount, resource: resource.url, description: resource.description, mimeType: resource.mimeType,
      } : { amount: route.amount }),
    }));
    return { resource, v1: accepts(1), v2: accepts(2) };
  }

  async function serve(req, res) {
    const path = req.url.split("?", 1)[0], route = ROUTES.get(path);
    function send(status, body, headers = {}) {
      const unread = !req.readableEnded && (req.headers["transfer-encoding"] || Number(req.headers["content-length"]) > 0);
      if (unread) req.resume();
      res.writeHead(status, {
        "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
        "x-content-type-options": "nosniff", ...(unread ? { connection: "close" } : {}), ...headers,
      });
      res.end(JSON.stringify(body));
    }

    if (path === "/health" || path === "/.well-known/x402.json") {
      if (req.method !== "GET") return send(405, { error: "method_not_allowed" }, { allow: "GET" });
      if (path === "/health") return send(200, { status: "ok" });
      return send(200, {
        name: "x402 Code Audit Desk", x402Versions: [1, 2],
        endpoints: [...ROUTES].map(([path, entry]) => {
          const { resource, v2: accepts } = offer(path, entry, req.socket.localPort);
          return { path, method: "POST", resource, pricing: { currency: "USDC", amount: entry.amount, decimals: 6 }, accepts };
        }),
      });
    }
    if (!route) return send(404, { error: "not_found" });
    if (req.method !== "POST") return send(405, { error: "method_not_allowed" }, { allow: "POST" });
    if (Number(req.headers["content-length"]) > maxBodyBytes) return send(413, { error: "payload_too_large" });

    const { resource, v1, v2 } = offer(path, route, req.socket.localPort);
    const legacy = req.headersDistinct["x-payment"] ?? [];
    const modern = req.headersDistinct["payment-signature"] ?? [];
    function challenge(error, version = modern.length ? 2 : 1) {
      const v2Body = { x402Version: 2, error, resource, accepts: v2 };
      return send(402, version === 2 ? v2Body : { x402Version: 1, error, accepts: v1 }, {
        "payment-required": encode(v2Body),
      });
    }
    if (legacy.length + modern.length !== 1) return challenge(legacy.length + modern.length ? "ambiguous_payment_header" : "payment_required");
    const version = modern.length ? 2 : 1;
    const header = (modern.length ? modern : legacy)[0];
    if (header.length > maxPaymentHeaderBytes) return send(431, { error: "payment_header_too_large" });
    const decoded = decodeBase64(header);
    let payload;
    try { if (decoded) payload = JSON.parse(utf8.decode(decoded)); }
    catch { /* Invalid encoding is equivalent to an absent usable payment. */ }
    if (!object(payload) || payload.x402Version !== version || !object(payload.payload)) return challenge("invalid_payment");
    const selected = version === 2
      ? v2.findIndex((requirement) => exactMatch(payload.accepted, requirement))
      : v1.findIndex((requirement, i) => payload.scheme === requirement.scheme &&
        [requirement.network, CHAINS[i].network].includes(payload.network));
    if (selected === -1 ||
        (version === 2 && payload.resource !== undefined && payload.resource?.url !== resource.url)) {
      return challenge("invalid_payment_requirements");
    }
    const chain = CHAINS[selected];
    const identity = replayIdentity(payload, chain, Date.now());
    if (!identity) return challenge("invalid_payment_identity");
    let body;
    try { body = await jsonBody(req, maxBodyBytes); }
    catch (error) {
      if (error instanceof BodyTooLarge) return send(413, { error: "payload_too_large" });
      if (error instanceof InputError) return send(400, { error: error.message });
      throw error;
    }

    const now = Date.now();
    if (identity.expires !== undefined && identity.expires <= now) return challenge("expired_payment");
    for (const [key, expires] of replay) if (expires <= now) replay.delete(key);
    if (replay.has(identity.key)) return send(409, { error: "payment_replay" });
    if (replay.size >= maxReplayEntries) return send(503, { error: "payment_capacity_reached" });
    replay.set(identity.key, Infinity);
    try {
      const requirements = version === 2 ? v2[selected] : { ...v1[selected], network: payload.network };
      const context = { x402Version: version, paymentPayload: payload, paymentRequirements: requirements };
      let result;
      const prepare = () => { result = route.run(body); };
      if (verifyAndSettle) prepare();
      const receipt = await payment(context, prepare);
      if (receipt?.errorReason === "settlement_pending") return send(503, { error: "payment_settlement_pending" }, {
        [version === 2 ? "payment-response" : "x-payment-response"]: encode(receipt),
      });
      if (receipt?.success === false) {
        if (!receipt.transaction) replay.delete(identity.key);
        return challenge("payment_settlement_failed");
      }
      if (receipt?.success !== true || typeof receipt.transaction !== "string" || !receipt.transaction ||
          ![chain.legacy, chain.network].includes(receipt.network)) throw new Error("invalid settlement response");
      return send(200, result, {
        [version === 2 ? "payment-response" : "x-payment-response"]: encode({
          ...receipt, network: requirements.network,
        }),
      });
    } catch (error) {
      if (error instanceof PaymentRejected || error instanceof InputError) {
        replay.delete(identity.key);
        if (error instanceof InputError) return send(400, { error: error.message });
        return challenge("payment_verification_failed");
      }
      return send(503, { error: "payment_facilitator_unavailable" });
    } finally {
      if (replay.has(identity.key)) replay.set(identity.key, Math.max(identity.expires ?? 0, Date.now() + replayTtlMs));
    }
  }
  return createServer({ headersTimeout: 10_000, requestTimeout: 20_000 }, (req, res) => {
    serve(req, res).catch(() => {
      if (res.destroyed || res.headersSent) { res.destroy(); return; }
      res.writeHead(500, { "content-type": "application/json", "cache-control": "no-store", connection: "close" });
      res.end('{"error":"internal_server_error"}');
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  createX402MicroServer({
    publicOrigin: process.env.PUBLIC_ORIGIN,
    facilitatorUrl: process.env.FACILITATOR_URL,
    solanaFeePayer: process.env.SOLANA_FEE_PAYER,
  }).listen(Number(process.env.PORT ?? 3000), process.env.HOST ?? "127.0.0.1", function () {
    console.log(`x402 Code Audit Desk listening on port ${this.address().port}`);
  });
}
