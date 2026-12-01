import test from "node:test";
import assert from "node:assert/strict";
import { createFailoverSseStream } from "./sse_failover.mjs";

function chunksToResponse(byteChunks, status = 200, delayMs = 0) {
  return new Response(
    new ReadableStream({
      async start(controller) {
        for (const chunk of byteChunks) {
          if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
          controller.enqueue(chunk instanceof Uint8Array ? chunk : new TextEncoder().encode(chunk));
        }
        controller.close();
      },
    }),
    { status, headers: { "content-type": "text/event-stream" } }
  );
}

async function readAllText(stream) {
  const reader = stream.getReader();
  const dec = new TextDecoder();
  let out = "";
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    out += dec.decode(value, { stream: true });
  }
  out += dec.decode();
  return out;
}

test("1. Role-only delta followed by 200 in-stream 502 error aborts primary and fails over cleanly", async () => {
  const calls = [];
  const aborted = [];

  const stream = createFailoverSseStream({
    models: ["model-a", "model-b"],
    openUpstream: async (model, signal) => {
      calls.push(model);
      signal.addEventListener("abort", () => aborted.push(model));
      if (model === "model-a") {
        return chunksToResponse([
          ": status queued\r\n\r\n",
          'data: {"choices":[{"delta":{"role":"assistant"}}]}\r\n\r\n',
          'data: {"error":{"message":"Network is busy. Run a node or wait.","code":502}}\r\n\r\n',
          "data: [DONE]\r\n\r\n",
        ]);
      }
      return chunksToResponse([
        'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"Hello"}}]}\n\n',
        "data: [DONE]\n\n",
      ]);
    },
  });

  const text = await readAllText(stream);
  assert.deepEqual(calls, ["model-a", "model-b"]);
  assert.deepEqual(aborted, ["model-a"]);
  assert.match(text, /^: status queued/);
  assert.ok(!text.includes("Network is busy"), "Primary error must not leak to client");
  assert.ok(text.includes('"content":"Hello"'));
  // Role-only delta from model-a was held and discarded; only model-b's role+content flushed.
  assert.equal(text.match(/"role":"assistant"/g)?.length, 1);
});

test("2. Split multi-byte UTF-8 and CRLF across arbitrary byte boundaries assemble without corruption", async () => {
  const fullEvent =
    'data: {"choices":[{"delta":{"content":"你好🚀"}}]}\r\n\r\ndata: [DONE]\r\n\r\n';
  const rawBytes = new TextEncoder().encode(fullEvent);
  // Slice inside multi-byte UTF-8 characters and between \r and \n
  const sliced = [];
  for (let i = 0; i < rawBytes.length; i += 3) {
    sliced.push(rawBytes.slice(i, i + 3));
  }

  const stream = createFailoverSseStream({
    models: ["model-utf8"],
    openUpstream: async () => chunksToResponse(sliced),
  });

  const text = await readAllText(stream);
  assert.ok(text.includes('"content":"你好🚀"'));
  assert.ok(text.endsWith("data: [DONE]\n\n"));
});

test("3. Failure AFTER first tool-call delta is committed does NOT fail over to a second model", async () => {
  const calls = [];
  const stream = createFailoverSseStream({
    models: ["model-a", "model-b"],
    openUpstream: async (model) => {
      calls.push(model);
      return chunksToResponse([
        'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"lookup"}}]}}]}\n\n',
        'data: {"error":{"message":"Upstream reset mid-generation","code":502}}\n\n',
        "data: [DONE]\n\n",
      ]);
    },
  });

  const text = await readAllText(stream);
  assert.deepEqual(calls, ["model-a"], "Must NOT open model-b once tool-call delta committed");
  assert.ok(text.includes('"tool_calls"'));
  assert.ok(text.includes("Upstream reset mid-generation"));
});

test("4. Non-retryable 400 content/context error does NOT waste latency failing over", async () => {
  const calls = [];
  const stream = createFailoverSseStream({
    models: ["model-a", "model-b"],
    openUpstream: async (model) => {
      calls.push(model);
      return chunksToResponse([
        'data: {"error":{"message":"maximum context length exceeded","code":400}}\n\n',
        "data: [DONE]\n\n",
      ]);
    },
  });

  const text = await readAllText(stream);
  assert.deepEqual(calls, ["model-a"]);
  assert.ok(text.includes("maximum context length exceeded"));
});

test("5. TTFT timeout despite keepalive comments aborts stalled primary and fails over", async () => {
  const calls = [];
  const stream = createFailoverSseStream({
    models: ["stalled-model", "fast-model"],
    ttftMs: 40,
    openUpstream: async (model, signal) => {
      calls.push(model);
      if (model === "stalled-model") {
        return new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(": keepalive\n\n"));
              signal.addEventListener("abort", () => {
                try {
                  controller.error(new Error("aborted"));
                } catch {}
              });
            },
          }),
          { status: 200, headers: { "content-type": "text/event-stream" } }
        );
      }
      return chunksToResponse([
        'data: {"choices":[{"delta":{"content":"Recovered"}}]}\n\n',
        "data: [DONE]\n\n",
      ]);
    },
  });

  const text = await readAllText(stream);
  assert.deepEqual(calls, ["stalled-model", "fast-model"]);
  assert.ok(text.includes(": keepalive"));
  assert.ok(text.includes('"content":"Recovered"'));
});
