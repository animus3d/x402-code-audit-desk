/**
 * Zero-dependency SSE LLM stream failover helper (Node 18+).
 *
 * Handles upstream OpenAI-compatible endpoints that return HTTP 200
 * `text/event-stream`, emit `: keepalive` comments or role-only deltas,
 * and then emit `data: {"error": ...}` before any real content/tool token.
 */

const RETRYABLE_CODES = new Set([408, 429, 500, 502, 503, 504]);

function isRetryableStreamError(errObj) {
  if (!errObj || typeof errObj !== "object") return true;
  const code = Number(errObj.code ?? errObj.status ?? NaN);
  if (!Number.isNaN(code)) {
    if (code >= 400 && code < 500 && code !== 408 && code !== 429) {
      return false;
    }
    return RETRYABLE_CODES.has(code) || code >= 500;
  }
  const msg = String(errObj.message ?? "").toLowerCase();
  if (
    msg.includes("context length") ||
    msg.includes("invalid_request") ||
    msg.includes("schema")
  ) {
    return false;
  }
  return true;
}

function hasSubstantiveDelta(parsed) {
  if (!parsed || !Array.isArray(parsed.choices) || parsed.choices.length === 0) {
    return false;
  }
  for (const choice of parsed.choices) {
    const delta = choice?.delta;
    if (!delta || typeof delta !== "object") continue;
    if (typeof delta.content === "string" && delta.content.length > 0) return true;
    if (typeof delta.reasoning_content === "string" && delta.reasoning_content.length > 0) return true;
    if (Array.isArray(delta.tool_calls) && delta.tool_calls.length > 0) return true;
    if (delta.function_call) return true;
  }
  return false;
}

/**
 * Streams from `models` in order, failing over ONLY before substantive output
 * (`content` or `tool_calls`) is committed to the downstream stream.
 *
 * @param {object} opts
 * @param {string[]} opts.models - Ordered model identifiers.
 * @param {(model: string, signal: AbortSignal) => Promise<Response>} opts.openUpstream
 * @param {number} [opts.ttftMs=15000] - Per-attempt time-to-first-token budget in ms.
 * @returns {ReadableStream<Uint8Array>}
 */
export function createFailoverSseStream({ models, openUpstream, ttftMs = 15000 }) {
  if (!Array.isArray(models) || models.length === 0) {
    throw new Error("models must be a non-empty array");
  }
  const encoder = new TextEncoder();

  return new ReadableStream({
    async start(controller) {
      for (let idx = 0; idx < models.length; idx++) {
        const model = models[idx];
        const isLastModel = idx === models.length - 1;
        const ac = new AbortController();
        let committed = false;
        let heldFrames = [];
        let ttftTimer = null;
        let timedOut = false;

        const armTtft = () => {
          ttftTimer = setTimeout(() => {
            timedOut = true;
            ac.abort(new Error("ttft_timeout"));
          }, ttftMs);
        };
        const clearTtft = () => {
          if (ttftTimer !== null) {
            clearTimeout(ttftTimer);
            ttftTimer = null;
          }
        };

        let reader = null;
        try {
          armTtft();
          const res = await openUpstream(model, ac.signal);
          if (!res.ok || !res.body) {
            clearTtft();
            ac.abort();
            const retryableHttp = RETRYABLE_CODES.has(res.status) || res.status >= 500;
            if (!isLastModel && retryableHttp) {
              continue;
            }
            const errPayload = JSON.stringify({
              error: { message: `Upstream HTTP ${res.status}`, code: res.status },
            });
            controller.enqueue(encoder.encode(`data: ${errPayload}\n\ndata: [DONE]\n\n`));
            controller.close();
            return;
          }

          reader = res.body.getReader();
          const decoder = new TextDecoder("utf-8", { fatal: false });
          let lineBuf = "";
          let dataLines = [];
          let rawEventLines = [];
          let switchUpstream = false;
          let stopAll = false;

          const processEvent = () => {
            if (rawEventLines.length === 0) return;
            const rawFrame = rawEventLines.join("\n") + "\n\n";
            const isCommentOnly = dataLines.length === 0;
            const joinedData = dataLines.join("\n").trim();
            rawEventLines = [];
            dataLines = [];

            if (isCommentOnly) {
              // Forward keepalive comments immediately so downstream proxies stay open.
              controller.enqueue(encoder.encode(rawFrame));
              return;
            }

            if (joinedData === "[DONE]") {
              clearTtft();
              for (const f of heldFrames) controller.enqueue(encoder.encode(f));
              heldFrames = [];
              controller.enqueue(encoder.encode(rawFrame));
              stopAll = true;
              return;
            }

            let parsed = null;
            try {
              parsed = JSON.parse(joinedData);
            } catch {
              // Malformed JSON before commitment: fail over if fallback exists.
              if (!committed && !isLastModel) {
                switchUpstream = true;
                return;
              }
            }

            if (!committed) {
              if (parsed && parsed.error && !hasSubstantiveDelta(parsed)) {
                clearTtft();
                if (!isLastModel && isRetryableStreamError(parsed.error)) {
                  switchUpstream = true;
                  return;
                }
                // Non-retryable 4xx error OR last model: flush held frames and pass error through.
                for (const f of heldFrames) controller.enqueue(encoder.encode(f));
                heldFrames = [];
                controller.enqueue(encoder.encode(rawFrame));
                return;
              }

              if (hasSubstantiveDelta(parsed)) {
                clearTtft();
                committed = true;
                for (const f of heldFrames) controller.enqueue(encoder.encode(f));
                heldFrames = [];
                controller.enqueue(encoder.encode(rawFrame));
                return;
              }

              // Role-only or metadata frame before first content/tool delta: hold until committed.
              heldFrames.push(rawFrame);
              return;
            }

            // Already committed: pass every frame straight through, never fail over.
            controller.enqueue(encoder.encode(rawFrame));
          };

          while (true) {
            const { value, done } = await reader.read();
            if (done) {
              lineBuf += decoder.decode();
              if (lineBuf.length > 0) {
                const clean = lineBuf.endsWith("\r") ? lineBuf.slice(0, -1) : lineBuf;
                rawEventLines.push(clean);
                if (clean.startsWith("data:")) dataLines.push(clean.slice(5).trimStart());
                lineBuf = "";
              }
              processEvent();
              break;
            }

            lineBuf += decoder.decode(value, { stream: true });
            let nlIdx;
            while ((nlIdx = lineBuf.indexOf("\n")) !== -1) {
              let line = lineBuf.slice(0, nlIdx);
              lineBuf = lineBuf.slice(nlIdx + 1);
              if (line.endsWith("\r")) line = line.slice(0, -1);

              if (line === "") {
                processEvent();
                if (switchUpstream || stopAll) break;
              } else {
                rawEventLines.push(line);
                if (line.startsWith("data:")) {
                  dataLines.push(line.slice(5).trimStart());
                }
              }
            }

            if (switchUpstream) {
              await reader.cancel().catch(() => {});
              ac.abort();
              break;
            }
            if (stopAll) {
              clearTtft();
              controller.close();
              return;
            }
          }

          clearTtft();
          if (switchUpstream) {
            continue;
          }

          if (!committed && !isLastModel) {
            // Upstream closed EOF with zero content deltas and no [DONE] — fail over.
            ac.abort();
            continue;
          }

          for (const f of heldFrames) controller.enqueue(encoder.encode(f));
          controller.close();
          return;
        } catch (err) {
          clearTtft();
          if (reader) await reader.cancel().catch(() => {});
          ac.abort();
          if (!committed && !isLastModel) {
            continue;
          }
          const code = timedOut ? 504 : 502;
          const msg = timedOut
            ? "Upstream time-to-first-token deadline exceeded"
            : String(err?.message || "Upstream stream interrupted");
          const errFrame = `data: ${JSON.stringify({ error: { message: msg, code } })}\n\ndata: [DONE]\n\n`;
          controller.enqueue(encoder.encode(errFrame));
          controller.close();
          return;
        }
      }
      controller.close();
    },
  });
}
