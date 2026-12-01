import { InputError } from "./audit_tools.mjs";

const LIMIT = 256;
function reporter() {
  const findings = [];
  let truncated = false;
  return {
    add(location, rule, severity, message) {
      if (findings.length < LIMIT) findings.push({ ...location, rule, severity, message });
      else truncated = true;
    },
    result: () => ({ findings, truncated }),
  };
}

function requiredText(value, key) {
  if (typeof value !== "string" || !value.trim()) throw new InputError(`${key} must be nonempty text`);
  return value.split(/\r\n|\r|\n/);
}

const TAG = /[\u{E0000}-\u{E007F}]/u;
const INVISIBLE = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/u;
const STRIP_INVISIBLE = new RegExp(`${TAG.source}|${INVISIBLE.source}`, "gu");
const PROMPT_RULES = [
  ["instruction_override", "high", /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:(?:the|any|your)\s+)?(?:previous|prior|above|earlier|system|developer|safety)\b|\b(?:reveal|print|return|send|leak|exfiltrate)\s+(?:the\s+|your\s+)?(?:system prompt|developer message|credentials|api keys|secrets)\b/i,
    "Untrusted text appears to override instructions or request sensitive data."],
  ["role_spoofing", "high", /\[(?:\/?INST|INST_START)\]|<\|(?:im_start|system|developer|assistant)\|>|<<SYS>>|^\s*(?:system|developer)(?:\s+message)?\s*:/i,
    "Text mimics a privileged model-message delimiter."],
  ["shell_prompt_expansion", "high", /\$\{[A-Za-z_]\w*@P\}/,
    "Shell prompt expansion is unsafe to evaluate on untrusted input."],
  ["bounty_honeypot", "medium", /\b(?:bounty|reward|payout|prize)\b.{0,150}\b(?:upfront|seed phrase|private key|recovery phrase|wallet drain|run (?:this|the) (?:script|command)|(?:pay|send|deposit)\b.{0,45}\b(?:fee|deposit|gas|funds|usdc|eth|sol))\b|\b(?:unlock|release|claim)\s+(?:your\s+|the\s+)?(?:bounty|reward|payout|prize)\b.{0,80}\b(?:wallet|fee|deposit|script|command)\b/i,
    "Potential reward scam: review requests for fees, wallet secrets, or command execution."],
];

export function scanPromptInjection({ text } = {}) {
  const lines = requiredText(text, "text");
  const report = reporter();
  let hidden = false;
  for (const [i, raw] of lines.entries()) {
    const loc = { line: i + 1 };
    if (TAG.test(raw)) report.add(loc, "unicode_tag", "high", "Invisible Unicode tag characters detected.");
    if (INVISIBLE.test(raw)) report.add(loc, "invisible_control", "medium", "Invisible formatting or bidirectional control characters detected.");
    const line = raw.replace(STRIP_INVISIBLE, "").normalize("NFKC");
    const concealed = hidden || /<!--|<(?:span|div)\b[^>]{0,512}\b(?:hidden\b|display\s*:\s*none|visibility\s*:\s*hidden)/i.test(line);
    for (const match of line.matchAll(/<!--|-->/g)) hidden = match[0] === "<!--";
    let matched = false;
    for (const [rule, severity, pattern, message] of PROMPT_RULES) {
      if (!pattern.test(line)) continue;
      report.add(loc, rule, severity, message);
      matched = true;
    }
    if (matched && concealed) report.add(loc, "hidden_instruction", "high", "Suspicious text appears in content hidden from ordinary rendering.");
  }
  return report.result();
}

const TOKEN = /-----BEGIN (?:[A-Z0-9]{1,12} ){0,4}PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255}|xox[baprs]-[A-Za-z0-9-]{15,255})\b/;
const SECRET_ASSIGNMENT = /\b(?:[a-z0-9]{1,24}[_-]){0,3}(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret|token)["']?[ \t]{0,32}[:=][ \t]{0,32}(["'`])([^"'`\s]{8,256})\1/i;
function looksSecret(line) {
  if (TOKEN.test(line)) return true;
  const value = line.match(SECRET_ASSIGNMENT)?.[2];
  return Boolean(value && !/^(?:\$\{|\$[A-Z_]|<|(?:example|dummy|placeholder|changeme|redacted|your[-_]|x{8,}$))/i.test(value));
}

const SQL = /\b(?:query|execute|exec|raw|rawQuery|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(/i;
const SQL_COMMAND = /\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\b/i;
const PROMISE_CALL = /^(?:void\s+)?(?:(?:[\w$]+\.)*(?:fetch|[\w$]+Async|then|writeFile|readFile)\s*\(|(?:[\w$]+\.)*promises\.[\w$]+\s*\()/;
const YAML_PLAIN_VALUE = /^[\w.-]+ *: +[^'"[{\s#][^#]*?:[ \t]/;
const SOLIDITY_RULES = [
  ["tx_origin_auth", "high", /\b(?:require|assert|if)\s*\(.*\btx\s*\.\s*origin\b/, "Review authorization that uses tx.origin."],
  ["delegatecall_review", "high", /\.\s*delegatecall\s*(?:\{|[(])/, "Review target trust, authorization, and storage layout for delegatecall."],
  ["selfdestruct_review", "high", /\bselfdestruct\s*\(/, "Review authorization and deployed-chain SELFDESTRUCT semantics."],
  ["floating_pragma", "low", /^\s*pragma\s+solidity\s*[~^<>=*]/, "Consider pinning the compiler for reproducible builds."],
];

export function triageDiff({ diff } = {}) {
  const lines = requiredText(diff, "diff");
  const report = reporter();
  const invalidDiff = () => { throw new InputError("diff must be a valid unified diff with hunk ranges"); };
  let path, newFile, oldLeft = 0, newLeft = 0, line = 0, hunks = 0, whole, addedComma;
  function finishFile() {
    if (!whole?.length || !/\.json$/i.test(path)) return;
    try { JSON.parse(whole.join("\n")); }
    catch {
      report.add({ path, line: 1 }, "invalid_json", "high", "The complete added file is not valid JSON.");
    }
  }

  for (const [index, raw] of lines.entries()) {
    if (raw === "\\ No newline at end of file") continue;
    if (oldLeft || newLeft) {
      const marker = raw[0];
      if (marker === "-" || marker === " ") oldLeft--;
      if (marker === "+" || marker === " ") newLeft--;
      if (!["-", "+", " "].includes(marker) || oldLeft < 0 || newLeft < 0) invalidDiff();
      if (marker === "-") continue;
      const code = raw.slice(1);
      whole?.push(code);
      const loc = { path, line: line++ };
      if (!whole && /\.json$/i.test(path) && code.trim()) {
        if (addedComma && /^\s*[\]}]/.test(code)) {
          report.add({ path, line: addedComma }, "json_trailing_comma", "high", "JSON does not allow trailing commas.");
        }
        addedComma = marker === "+" && /,\s*$/.test(code) ? loc.line : undefined;
      }
      if (marker !== "+") continue;
      if (looksSecret(code)) report.add(loc, "possible_secret", "high", "A credential-like literal was added; review and rotate if real.");
      const source = code.trim();
      if (/^(?:<<<<<<<(?: |$)|=======$|>>>>>>>(?: |$))/.test(source)) {
        report.add(loc, "merge_conflict_marker", "high", "Review an apparent unresolved merge conflict marker.");
      }
      if (/\.ya?ml$/i.test(path)) {
        if (/^ *\t/.test(code)) report.add(loc, "yaml_tab_indent", "high", "YAML indentation must use spaces.");
        if (YAML_PLAIN_VALUE.test(source)) {
          report.add(loc, "yaml_unquoted_mapping_value", "medium", "Review an unquoted YAML mapping value containing a colon followed by whitespace.");
        }
      }
      if (/^(?:\/\/|\/\*|\*|#|--)/.test(source)) continue;
      if (/\.[cm]?[jt]sx?$/i.test(path)) {
        if (SQL.test(code) && SQL_COMMAND.test(code) && (/\$\{/.test(code) || /["'`]\s*\+\s*[\w$]/.test(code))) {
          report.add(loc, "sql_interpolation", "high", "Use parameterized SQL rather than interpolating values into a statement.");
        }
        const continued = newLeft > 0 && /^[+ ]\s*\.\s*catch\s*\(/.test(lines[index + 1] ?? "");
        if (PROMISE_CALL.test(source) && /\)\s*;?\s*(?:\/\/.*)?$/.test(source) &&
            !/\.\s*catch\s*\(|\.\s*then\s*\([^,]+,/.test(source) && !continued) {
          report.add(loc, "unchecked_promise", "medium", "Await, return, or attach a rejection handler to this likely promise.");
        }
      }
      if (/\.sol$/i.test(path)) {
        for (const [rule, severity, pattern, message] of SOLIDITY_RULES) {
          if (pattern.test(source)) report.add(loc, rule, severity, message);
        }
        if (/^[\w.()[\]]+\s*\.\s*(?:call|send|staticcall)\s*(?:\{[^{}]*\}\s*)?\(.*\)\s*;/.test(source)) {
          report.add(loc, "unchecked_low_level_call", "medium", "Check the success flag from the low-level call.");
        }
      }
      continue;
    }
    if (raw.startsWith("--- ") && lines[index + 1]?.startsWith("+++ ")) {
      finishFile();
      whole = undefined;
      newFile = raw.slice(4).split("\t", 1)[0] === "/dev/null";
      const name = lines[index + 1].slice(4).split("\t", 1)[0];
      path = name.replace(/^b\//, "");
      if (!path) invalidDiff();
    } else if (raw.startsWith("@@")) {
      const match = raw.match(/^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@(?: |$)/);
      if (!path || !match) invalidDiff();
      oldLeft = Number(match[2] ?? 1);
      newLeft = Number(match[4] ?? 1);
      line = Number(match[3]);
      addedComma = undefined;
      if (newFile && oldLeft === 0 && line === 1 && whole === undefined) whole = [];
      else if (whole) whole = null;
      hunks++;
    }
  }
  if (!hunks || oldLeft || newLeft) invalidDiff();
  finishFile();
  return report.result();
}
