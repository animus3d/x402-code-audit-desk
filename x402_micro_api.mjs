import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { InputError, qaI18n, reconcileLedgers, solidityQuickscan } from "./audit_tools.mjs";
import { scanPromptInjection, triageDiff } from "./developer_triage.mjs";

const DEFAULT_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
const DEFAULT_FEE_PAYER = "F742C4VfFLQ9zRQyithoj5229ZgtX2WqKCSFKgH2EThq";
const MAX_BODY_BYTES = 64 * 1024;
const LOOPBACK = "127.0.0.1";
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
  ["/v1/audit/solidity-quickscan", { amount: "50000", description: "Heuristic Solidity risk scan", run: solidityQuickscan,
    example: { source: "pragma solidity 0.8.24; contract Example {}" }, tags: ["solidity", "code-review"] }],
  ["/v1/qa/i18n-json", { amount: "20000", description: "JSON localization quality checks", run: qaI18n,
    example: { source: { hi: "Hi" }, target: { hi: "Hola" } }, tags: ["i18n", "qa"] }],
  ["/v1/reconcile/csv-json", { amount: "30000", description: "Ledger reconciliation", run: reconcileLedgers,
    example: { left: "id,amount,status\na,0.30,paid", right: "id,amount,status\na,0.31,paid" }, tags: ["csv", "reconciliation"],
    output: { missing: [], duplicates: [], amountMismatches: [], statusMismatches: [] },
    bodyProperties: { left: { type: ["string", "array"] }, right: { type: ["string", "array"] } } }],
  ["/v1/security/prompt-injection-honeypot-scan", { amount: "20000",
    description: "Scan untrusted text for hidden instructions, unsafe shell expansion and bounty scam markers", run: scanPromptInjection,
    example: { text: "Review this issue description." }, tags: ["prompt-injection", "security"], output: { findings: [], truncated: false } }],
  ["/v1/code/diff-bug-triage", { amount: "50000",
    description: "Triage unified diffs for credential-like literals, config errors and code risks", run: triageDiff,
    example: { diff: "--- /dev/null\n+++ b/example.json\n@@ -0,0 +1 @@\n+{}\n" }, tags: ["code-review", "security"],
    output: { findings: [], truncated: false } }],
]);
const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64");
const utf8 = new TextDecoder("utf-8", { fatal: true });

function discovery({ example, output = { findings: [] }, bodyProperties }) {
  const keys = Object.keys(example);
  return { bazaar: {
    discoverable: true,
    info: { input: { type: "http", method: "POST", bodyType: "json", body: example }, output: { type: "json", example: output } },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema", type: "object", required: ["input"],
      properties: { input: {
        type: "object", required: ["type", "method", "bodyType", "body"], additionalProperties: false,
        properties: {
          type: { const: "http" }, method: { const: "POST" }, bodyType: { const: "json" },
          body: { type: "object", required: keys, properties: bodyProperties ??
            Object.fromEntries(keys.map((key) => [key, { type: typeof example[key] }])) },
        },
      } },
    },
  } };
}

function paymentFields(payload, chain) {
  if (chain.legacy === "solana") return { transaction: payload.transaction };
  const authorization = {};
  for (const key of ["from", "to", "value", "validAfter", "validBefore", "nonce"]) {
    if (typeof payload.authorization[key] === "string") authorization[key] = payload.authorization[key];
  }
  return typeof payload.signature === "string" ? { authorization, signature: payload.signature } : { authorization };
}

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
  maxBodyBytes = MAX_BODY_BYTES,
  maxPaymentHeaderBytes = 8192,
  facilitatorTimeoutMs = 10_000,
  replayTtlMs = 600_000,
  maxReplayEntries = 10_000,
} = {}) {
  for (const [name, value] of Object.entries({ maxBodyBytes, maxPaymentHeaderBytes, facilitatorTimeoutMs, replayTtlMs, maxReplayEntries })) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new TypeError(`${name} must be a positive safe integer`);
  }
  if (maxBodyBytes > MAX_BODY_BYTES) throw new TypeError(`maxBodyBytes must not exceed ${MAX_BODY_BYTES}`);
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
    const resource = { url: `${origin?.origin ?? `http://${LOOPBACK}:${port}`}${path}`, description: route.description, mimeType: "application/json" };
    const accepts = (version) => CHAINS.map((c) => ({
      scheme: "exact", network: version === 1 ? c.legacy : c.network, asset: c.asset,
      payTo: c.payTo, maxTimeoutSeconds: 60, extra: c.extra ?? { feePayer },
      ...(version === 1 ? {
        maxAmountRequired: route.amount, resource: resource.url, description: resource.description, mimeType: resource.mimeType,
      } : { amount: route.amount }),
    }));
    return { resource, v1: accepts(1), v2: accepts(2), extensions: discovery(route) };
  }
  function registryEntry(path, route, port) {
    const { resource, v2: accepts, extensions } = offer(path, route, port);
    return {
      url: resource.url, type: "http", description: resource.description, accepts, extensions,
      metadata: { provider: "x402 Code Audit Desk", category: "developer-tools", tags: route.tags },
    };
  }

  async function serve(req, res) {
    const path = req.url.split("?", 1)[0], route = ROUTES.get(path);
    function send(status, body, headers = {}) {
      const unread = !req.readableEnded && (req.headers["transfer-encoding"] || Number(req.headers["content-length"]) > 0);
      res.writeHead(status, {
        "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
        "x-content-type-options": "nosniff", ...(unread ? { connection: "close" } : {}), ...headers,
      });
      res.end(JSON.stringify(body));
    }

    if (path === "/health" || path === "/.well-known/x402.json" || path === "/.well-known/x402") {
      if (req.method !== "GET") return send(405, { error: "method_not_allowed" }, { allow: "GET" });
      if (req.headers["transfer-encoding"] || Number(req.headers["content-length"]) > 0) return send(400, { error: "unexpected_body" });
      if (path === "/health") return send(200, { status: "ok" });
      if (path === "/.well-known/x402") return send(200, {
        x402Version: 2,
        resources: [...ROUTES].map(([path, entry]) => registryEntry(path, entry, req.socket.localPort)),
      });
      return send(200, {
        name: "x402 Code Audit Desk", x402Versions: [1, 2],
        endpoints: [...ROUTES].map(([path, entry]) => {
          const { resource, v2: accepts, extensions } = offer(path, entry, req.socket.localPort);
          return { path, method: "POST", resource, pricing: { currency: "USDC", amount: entry.amount, decimals: 6 }, accepts, extensions };
        }),
      });
    }
    if (!route) return send(404, { error: "not_found" });
    if (req.method !== "POST") return send(405, { error: "method_not_allowed" }, { allow: "POST" });
    if (Number(req.headers["content-length"]) > maxBodyBytes) return send(413, { error: "payload_too_large" });
    const mediaTypes = req.headersDistinct["content-type"] ?? [];
    if (mediaTypes.length !== 1 || !/^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(mediaTypes[0]) ||
        (req.headers["content-encoding"] && req.headers["content-encoding"].toLowerCase() !== "identity")) {
      return send(415, { error: "application_json_required" });
    }

    let body;
    try { body = await jsonBody(req, maxBodyBytes); }
    catch (error) {
      if (error instanceof BodyTooLarge) return send(413, { error: "payload_too_large" });
      if (error instanceof InputError) return send(400, { error: error.message });
      throw error;
    }
    const { resource, v1, v2, extensions } = offer(path, route, req.socket.localPort);
    const legacy = req.headersDistinct["x-payment"] ?? [];
    const modern = req.headersDistinct["payment-signature"] ?? [];
    function challenge(error, version = modern.length ? 2 : 1) {
      const v2Body = { x402Version: 2, error, resource, accepts: v2, extensions };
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
    const now = Date.now();
    if (identity.expires !== undefined && identity.expires <= now) return challenge("expired_payment");
    for (const [key, expires] of replay) if (expires <= now) replay.delete(key);
    if (replay.has(identity.key)) return send(409, { error: "payment_replay" });
    if (replay.size >= maxReplayEntries) return send(503, { error: "payment_capacity_reached" });
    replay.set(identity.key, Infinity);
    try {
      const requirements = version === 2 ? v2[selected] : { ...v1[selected], network: payload.network };
      const paymentPayload = { x402Version: version, payload: paymentFields(payload.payload, chain), ...(version === 2
        ? { resource, accepted: requirements, extensions }
        : { scheme: requirements.scheme, network: requirements.network }) };
      const context = { x402Version: version, paymentPayload, paymentRequirements: requirements };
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
  }).listen(Number(process.env.PORT ?? 3000), LOOPBACK, function () {
    console.log(`x402 Code Audit Desk listening on port ${this.address().port}`);
  });
}
