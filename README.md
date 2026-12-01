# x402 Code Audit Desk

A dependency-free pay-per-call HTTP API and three standalone developer utilities. Requires Node.js 20+ and Python 3.9+. No package installation is needed.

```sh
npm test
npm start
curl -sS http://127.0.0.1:3000/health
curl -sS http://127.0.0.1:3000/.well-known/x402.json
```

## 1. x402 Micro-API

All paid endpoints accept a UTF-8 JSON object and return structured JSON on successful settlement.

| POST endpoint | USDC | Atomic units | Request |
|---|---:|---:|---|
| `/v1/audit/solidity-quickscan` | 0.05 | `50000` | `{"source":"pragma solidity 0.8.24; contract Example {}"}` |
| `/v1/qa/i18n-json` | 0.02 | `20000` | `{"source":{"hello":"Hi {name}"},"target":{"hello":"你好 {name}"}}` |
| `/v1/reconcile/csv-json` | 0.03 | `30000` | `{"left":[{"id":"a","amount":"0.30","status":"paid"}],"right":"id,amount,status\na,0.31,paid\n","tolerance":"0.01"}` |
| `/v1/security/prompt-injection-honeypot-scan` | 0.02 | `20000` | `{"text":"Review this issue description."}` |
| `/v1/code/diff-bug-triage` | 0.05 | `50000` | `{"diff":"--- /dev/null\n+++ b/example.json\n@@ -0,0 +1 @@\n+{}\n"}` |

- **Solidity:** Findings include rule, severity, and a 1-based line. The scanner uses syntax and scope heuristics, not a compiler or full audit; it can miss indirect calls, aliases, custom guards, and cross-function behavior. Review findings manually.
- **Localization:** Reports missing and extra keys, type changes, empty and identical strings, and placeholder or HTML tag drift. Paths use JSON Pointer escaping.
- **Reconciliation:** Accepts CSV text or arrays of row objects, independently for each side. Optional `key`, `amount`, and `status` select columns. Exact decimal arithmetic compares unique pairs; a delta equal to tolerance is accepted. `missing`, `duplicates`, `amountMismatches`, and `statusMismatches` include original row values. Use decimal strings to preserve input precision; the service supports up to 18 fractional digits.
- **Prompt-injection scan:** Flags Unicode tags and invisible controls, role spoofing, instruction overrides, hidden directives, unsafe shell expansion and bounty scam signals. It treats all submitted text as data and returns rule IDs, severity, and 1-based lines without copying the input.
- **Diff triage:** Scans added lines in a unified diff for possible secrets, merge conflicts, YAML indentation or scalar issues, JSON trailing commas, likely unhandled promises, interpolated SQL, and Solidity risks. It also parses full newly added JSON files. Findings include the new-side file and line, not the diff text or credential value. Both scanners are heuristic (not proof of safety) and return at most 256 findings with a `truncated` flag.

### Real payments

| Network | USDC asset | Recipient |
|---|---|---|
| Base Mainnet (`eip155:8453`) | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `0xe30a013ba2d32ce51481006ca5c06f6ede188024` |
| Solana Mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`) | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | `F4FVdS3sM7PF2kwxF4sd6deAMc73RX97Gs5xNTedjrpn` |

1. POST the intended request. The `402` advertises an x402 v2 offer in the base64 JSON `PAYMENT-REQUIRED` header and a legacy v1 offer in the JSON body (`base`/`solana` aliases).
2. Select an advertised `exact` requirement and sign it with an x402 client or wallet that supports that network and version. Retry with the same body and either `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1), not both.
3. The server verifies with the facilitator, runs the endpoint, then settles before returning the result and a base64 receipt in `PAYMENT-RESPONSE` (v2) or `X-PAYMENT-RESPONSE` (v1). Verification rejection returns `402`; replay returns `409`. A pending or unknown settlement returns `503`: reconcile any transaction before authorizing a replacement payment.

Inspect the challenge without paying:

```sh
curl -i http://127.0.0.1:3000/v1/qa/i18n-json \
  -H 'Content-Type: application/json' \
  -d '{"source":{"hi":"Hello"},"target":{"hi":"你好"}}'
```

Set `PUBLIC_ORIGIN` to your externally visible HTTPS origin. The CLI binds only to `127.0.0.1`, defaults to port `3000` (override with `PORT`) and uses `https://facilitator.ultravioletadao.xyz`. For another facilitator, set `FACILITATOR_URL` and set `SOLANA_FEE_PAYER` to the exact-scheme Solana sponsor advertised by its `/supported` route. `createX402MicroServer(options)` accepts a trusted `verifyAndSettle(context)` hook for tests or custom integration. The hook must verify the server’s requirements, settle, and return a receipt with `success`, `network`, and `transaction`; tests use mock payments, not real funds.

POST requests require uncompressed `application/json` with a UTF-8 object body. The body cap is 64 KiB, including streamed requests; the default payment header cap is 8 KiB. The server does not read files, invoke a shell, or forward analyzer inputs to the payment facilitator. Replay tracking is bounded and process-local; use shared durable replay tracking before deploying across instances. Run behind a TLS reverse proxy with rate limits, and review source and ledger confidentiality before exposing the service publicly.

### Public discovery

The v2 `PAYMENT-REQUIRED` header includes Bazaar input and output metadata. `/.well-known/x402` serves the corresponding registry records, so UVD Bazaar can verify that the origin attests to the terms. After configuring `PUBLIC_ORIGIN` and checking that it returns `402` for a JSON POST, submit the records to UVD Bazaar:

```sh
node --input-type=module - "$PUBLIC_ORIGIN" <<'JS'
const origin = new URL(process.argv[2]).origin;
if (!origin.startsWith("https://")) throw new Error("A public HTTPS origin is required");
const manifest = await fetch(`${origin}/.well-known/x402`, { redirect: "error" });
if (!manifest.ok) throw new Error(`Manifest HTTP ${manifest.status}`);
for (const resource of (await manifest.json()).resources) {
  if (new URL(resource.url).origin !== origin) throw new Error("Manifest origin mismatch");
  const res = await fetch("https://facilitator.ultravioletadao.xyz/discovery/register", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(resource),
    redirect: "error",
  });
  console.log(res.status, await res.text());
  if (!res.ok) process.exitCode = 1;
}
JS
```

Look up registered resources via UVD's `GET /discovery/resources` (listing and health updates may lag). Coinbase CDP Bazaar is separate and indexes after a successful CDP settlement. For a no-account preview, run `cloudflared tunnel --no-autoupdate --protocol http2 --url http://127.0.0.1:3000`, then start `npm start` with `PUBLIC_ORIGIN` set to the HTTPS URL printed by the tunnel. This URL changes on restart and has no uptime guarantee. Verify and register again if the URL changes; use a stable HTTPS origin for production.

## 2. SSE model failover (`sse_failover.mjs`)

`createFailoverSseStream({ models, openUpstream, ttftMs })` returns a web `ReadableStream<Uint8Array>`. Supply an `openUpstream(model, signal)` callback returning a streaming `Response`. The helper can switch models before a substantive content or tool delta after retryable failures or a first-token timeout. It does not restart after committing substantive output.

## 3. Localization QA (`i18n_qa.py`)

```sh
python3 i18n_qa.py locales/en.json zh-CN=locales/zh-CN.json fr=locales/fr.json \
  --glossary zh-CN=locales/zh-CN.glossary.json --format markdown
```

Compare nested locale files for placeholder counts (`{name}`, `{0}`, `%s`, `%(key)s`, `{{var}}`), HTML tag parity, CJK punctuation, and glossary terms. A glossary is a JSON object mapping a source phrase to its required translation. Omit `--format markdown` for JSON. Exit codes: `0` clean, `1` findings, `2` invalid input. The Python library exposes `audit(source, target, locale, glossary)`.

## 4. CSV reconciliation (`reconcile_csv.py`)

```sh
python3 reconcile_csv.py expected.csv actual.csv --key id --amount amount
```

The standalone script writes deterministic CSV differences to stdout using Python `Decimal`. It reports missing keys, duplicates, and exact amount mismatches. It accepts a UTF-8 BOM, trims IDs, and rejects blank IDs and nonfinite amounts. Use the HTTP endpoint for configurable tolerance and status comparison.

MIT licensed. The suite can also be run separately with `node --test *.test.mjs` and `python3 -m unittest discover -s . -p 'test_*.py'`.
