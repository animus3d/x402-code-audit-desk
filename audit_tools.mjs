export class InputError extends Error {}

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function solidityQuickscan({ source } = {}) {
  if (typeof source !== "string" || !source.trim()) throw new InputError("source must be nonempty Solidity text");
  const code = source.replace(/\/\/[^\r\n]*|\/\*[\s\S]*?\*\/|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'/g,
    (token) => token.replace(/[^\r\n]/g, " "));
  const offsets = [0];
  for (const match of code.matchAll(/\r\n|\r|\n/g)) offsets.push(match.index + match[0].length);
  const lineAt = (offset) => {
    let lo = 0, hi = offsets.length;
    while (lo + 1 < hi) {
      const mid = (lo + hi) >>> 1;
      if (offsets[mid] <= offset) lo = mid;
      else hi = mid;
    }
    return lo + 1;
  };
  const findings = [];
  const add = (index, rule, severity, message) => findings.push({ rule, severity, line: lineAt(index), message });
  const ends = new Map(), stack = [];
  for (const { 0: brace, index } of code.matchAll(/[{}]/g)) {
    if (brace === "{") stack.push(index);
    else if (stack.length) ends.set(stack.pop(), index);
  }
  for (const m of code.matchAll(/\bpragma\s+solidity\s+([^;]+);/g)) {
    if (!/^\s*=?\s*\d+\.\d+\.\d+\s*$/.test(m[1])) {
      add(m.index, "floating_pragma", "low", "Consider pinning the Solidity compiler version for reproducible builds.");
    }
  }
  for (const contract of code.matchAll(/\b(?:contract|library|interface)\s+\w+[^{};]*\{/g)) {
    const start = contract.index + contract[0].length;
    const end = ends.get(start - 1);
    if (end === undefined) continue;
    const state = new Set(), functions = [];
    for (let cursor = start; cursor < end;) {
      const next = /[;{]/g;
      next.lastIndex = cursor;
      const edge = next.exec(code);
      if (!edge || edge.index >= end) break;
      const head = code.slice(cursor, edge.index).trim();
      if (edge[0] === "{") {
        const close = ends.get(edge.index);
        if (close === undefined || close > end) break;
        if (/^(?:function|constructor|fallback|receive)\b/.test(head)) functions.push([head, edge.index + 1, close]);
        cursor = close + 1;
      } else {
        const declaration = head.split(/(?<![=<>!])=(?!=)/, 1)[0].trim();
        const name = declaration.match(/^.*\s+([A-Za-z_]\w*)$/s)?.[1];
        if (name && !/^(?:using|event|error|type|function|import)\b/.test(declaration)) state.add(name);
        cursor = edge.index + 1;
      }
    }
    for (const [head, bodyStart, bodyEnd] of functions) {
      const body = code.slice(bodyStart, bodyEnd);
      const accessHint = /\b(?:onlyOwner|onlyRole|onlyAdmin|auth)\b/.test(head) ||
        /\b(?:require|assert)\s*\([^;]*\bmsg\s*\.\s*sender\b[^;]*(?:==|!=)/.test(body) ||
        /\b(?:require|assert)\s*\([^;]*(?:==|!=)[^;]*\bmsg\s*\.\s*sender\b/.test(body);
      for (const auth of body.matchAll(/\b(?:require|assert|if)\s*\([^;{}]*?\btx\s*\.\s*origin\b/g)) {
        add(bodyStart + auth.index + auth[0].lastIndexOf("tx"), "tx_origin_auth", "high", "Use msg.sender rather than tx.origin for authorization.");
      }
      const updates = [...body.matchAll(/\b([A-Za-z_]\w*)\s*(?:\[[^\];]*\]\s*|\.\s*\w+\s*)*(?:=(?!=)|[+\-*/%&|^]=|\+\+|--)/g)]
        .filter((match) => state.has(match[1]));
      let update = 0, reportedOrder = false;
      for (const call of body.matchAll(/\.\s*(call|delegatecall|staticcall|send|transfer)\s*(?:\{[^{}]*\}\s*)?\(|\b(selfdestruct)\s*\(/g)) {
        const method = call[1] ?? call[2];
        const index = bodyStart + call.index;
        if (["delegatecall", "selfdestruct"].includes(method) && !accessHint && !/\b(?:private|internal)\b/.test(head)) {
          add(index, `unprotected_${method}`, "high", "Review external reachability and verify authorization explicitly.");
        }
        if (["call", "delegatecall", "staticcall", "send"].includes(method)) {
          const before = body.slice(0, call.index);
          const statement = before.slice(Math.max(before.lastIndexOf(";"), before.lastIndexOf("{"), before.lastIndexOf("}")) + 1);
          const assigned = statement.match(/(?:\(\s*(?:bool\s+)?([A-Za-z_]\w*)[^=]*?\)|\b([A-Za-z_]\w*))\s*=\s*(?![=])/);
          const result = assigned?.[1] ?? assigned?.[2];
          const checked = /\b(?:require|assert|if)\s*\(/.test(statement) ||
            (result && new RegExp(`\\b(?:require|assert|if)\\s*\\(\\s*!?\\s*${result}\\b`).test(body.slice(call.index)));
          if (!checked) add(index, "unchecked_low_level_call", "medium", "Check the success flag from the low-level call.");
        }
        while (updates[update]?.index <= call.index) update++;
        if (!reportedOrder && updates[update] && !["staticcall", "selfdestruct"].includes(method) && !/\bnonReentrant\b/.test(head)) {
          add(index, "external_call_before_state_update", "high", "Review checks-effects-interactions and reentrancy protection.");
          reportedOrder = true;
        }
      }
      if (/^(?:constructor\b|function\s+(?:set|initialize|update|transfer|change)[A-Z_])/.test(head)) {
        const params = head.slice(head.indexOf("(") + 1, head.indexOf(")"));
        for (const [, name] of params.matchAll(/\baddress\s+(?:payable\s+)?([A-Za-z_]\w*)/g)) {
          const assignment = new RegExp(`\\b([A-Za-z_]\\w*)\\s*=\\s*${name}\\s*;`).exec(body);
          const guard = new RegExp(`\\b${name}\\s*[!=]=\\s*address\\s*\\(\\s*0\\s*\\)|address\\s*\\(\\s*0\\s*\\)\\s*[!=]=\\s*${name}\\b`);
          if (assignment && state.has(assignment[1]) && !guard.test(body.slice(0, assignment.index))) {
            add(bodyStart + assignment.index, "missing_zero_address_check", "medium", `Validate ${name} before storing it as a contract address.`);
          }
        }
      }
    }
  }
  return { findings: findings.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule)) };
}

function nodes(value) {
  if (!object(value)) throw new InputError("source and target must be JSON objects");
  const result = new Map(), pending = [["", value, 0]];
  while (pending.length) {
    const [path, node, depth] = pending.pop();
    if (depth > 64) throw new InputError("localization exceeds maximum nesting depth");
    const children = object(node) || Array.isArray(node) ? Object.entries(node) : [];
    if (depth) result.set(path, node);
    for (const [key, child] of children) pending.push([`${path}/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`, child, depth + 1]);
  }
  return result;
}

const PLACEHOLDERS = /\{\{\s*([\w.-]+)\s*\}\}|\{[\w.-]+\}|%%|%(?:\([^)]+\))?(?:\d+\$)?[sdif]/g;
const TAGS = /<\s*(\/?)\s*([a-z][\w:-]*)\b(?:[^"'<>]|"[^"]*"|'[^']*')*>/gi;
const VOID_TAGS = new Set("area base br col embed hr img input link meta param source track wbr".split(" "));
function placeholders(text) {
  return [...text.matchAll(PLACEHOLDERS)].filter((m) => m[0] !== "%%")
    .map((m) => m[1] ? `{{${m[1]}}}` : m[0]).sort();
}
function tags(text) {
  return [...text.matchAll(TAGS)].map(([tag, close, raw]) => {
    const name = raw.toLowerCase();
    return close ? `/${name}` : VOID_TAGS.has(name) || /\/\s*>$/.test(tag) ? `${name}/` : name;
  });
}
export function qaI18n({ source, target } = {}) {
  const a = nodes(source), b = nodes(target), findings = [], blocked = new Set();
  const add = (path, rule, details) => findings.push({ path, rule, ...details });
  for (const path of [...new Set([...a.keys(), ...b.keys()])].sort()) {
    if (blocked.has(path.slice(0, path.lastIndexOf("/")))) { blocked.add(path); continue; }
    if (!a.has(path)) { add(path, "extra_key"); blocked.add(path); continue; }
    if (!b.has(path)) { add(path, "missing_key"); blocked.add(path); continue; }
    const expected = a.get(path), actual = b.get(path);
    const kind = (v) => v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
    if (kind(expected) !== kind(actual)) { add(path, "type_mismatch"); blocked.add(path); continue; }
    if (typeof expected !== "string") continue;
    if (expected.trim() && !actual.trim()) add(path, "empty_translation");
    if (expected.trim() && expected === actual) add(path, "untranslated");
    for (const [rule, tokens] of [["placeholder_mismatch", placeholders], ["html_tag_mismatch", tags]]) {
      const sourceTokens = tokens(expected), targetTokens = tokens(actual);
      if (JSON.stringify(sourceTokens) !== JSON.stringify(targetTokens)) {
        add(path, rule, { expected: sourceTokens, actual: targetTokens });
      }
    }
  }
  return { findings };
}

function parseCsv(input) {
  const text = input.replace(/^\uFEFF/, "");
  const rows = [];
  let row = [], field = "", state = "start";
  function pushField() { row.push(field); field = ""; state = "start"; }
  function pushRow() { pushField(); rows.push(row); row = []; }
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (state === "quoted") {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') state = "closed";
      else field += c;
    } else if (c === ",") pushField();
    else if (c === "\r" || c === "\n") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      pushRow();
    } else if (c === '"' && state === "start") state = "quoted";
    else if (state === "closed" || c === '"') throw new InputError("malformed CSV quoting");
    else { field += c; state = "plain"; }
  }
  if (state === "quoted") throw new InputError("unterminated quoted CSV field");
  if (row.length || state !== "start") pushRow();
  const columns = rows.shift()?.map((v) => v.trim());
  if (!columns?.length || columns.includes("") || new Set(columns).size !== columns.length) {
    throw new InputError("CSV requires unique nonempty column names");
  }
  return rows.flatMap((cells) => {
    if (cells.length === 1 && cells[0] === "") return [];
    if (cells.length !== columns.length) throw new InputError("CSV row has the wrong number of columns");
    return [Object.fromEntries(columns.map((key, index) => [key, cells[index]]))];
  });
}

const SCALE = 18n;
function atomic(value, label) {
  const match = (typeof value === "number" || typeof value === "string")
    && String(value).trim().match(/^([+-]?)(\d{1,30})(?:\.(\d{1,18}))?(?:e([+-]?\d{1,2}))?$/i);
  const exponent = match && Number(match[4] ?? 0);
  if (!match || Math.abs(exponent) > 30 || (typeof value === "number" && Math.abs(value) > Number.MAX_SAFE_INTEGER)) {
    throw new InputError(`${label} must be a decimal; use strings for exact input`);
  }
  const fraction = match[3] ?? "";
  let n = BigInt(match[2] + fraction);
  const shift = SCALE + BigInt(exponent - fraction.length);
  if (shift < 0n) {
    const divisor = 10n ** -shift;
    if (n % divisor !== 0n) throw new InputError(`${label} exceeds 18 decimal places`);
    n /= divisor;
  } else n *= 10n ** shift;
  return match[1] === "-" ? -n : n;
}
function decimal(value) {
  const digits = (value < 0n ? -value : value).toString().padStart(Number(SCALE) + 1, "0");
  const fraction = digits.slice(-Number(SCALE)).replace(/0+$/, "");
  return `${value < 0n ? "-" : ""}${digits.slice(0, -Number(SCALE))}${fraction ? `.${fraction}` : ""}`;
}

export function reconcileLedgers({ left, right, key = "id", amount = "amount", status = "status", tolerance = "0" } = {}) {
  if (![key, amount, status].every((v) => typeof v === "string" && v.trim()) ||
      new Set([key, amount, status]).size !== 3) throw new InputError("column names must be distinct nonempty strings");
  const allowed = atomic(tolerance, "tolerance");
  if (allowed < 0n) throw new InputError("tolerance cannot be negative");
  function index(input, label) {
    const rows = typeof input === "string" ? parseCsv(input) : input;
    if (!Array.isArray(rows)) throw new InputError(`${label} must be an array or CSV text`);
    const map = new Map();
    for (const [offset, row] of rows.entries()) {
      const ident = object(row) && Object.hasOwn(row, key) && row[key];
      if (!((typeof ident === "string" && ident.trim()) || (typeof ident === "number" && Number.isSafeInteger(ident)))) {
        throw new InputError(`${label} row ${offset + 1} needs a nonempty key`);
      }
      const id = String(ident).trim();
      const entry = {
        row,
        amount: atomic(Object.hasOwn(row, amount) ? row[amount] : undefined, `${label} row ${offset + 1} amount`),
        status: Object.hasOwn(row, status) ? row[status] : null,
      };
      if (entry.status !== null && typeof entry.status !== "string") throw new InputError("status must be a string or null");
      if (entry.status !== null) entry.status = entry.status.trim();
      if (!map.has(id)) map.set(id, []);
      map.get(id).push(entry);
    }
    return map;
  }
  const a = index(left, "left"), b = index(right, "right");
  const missing = [], amountMismatches = [], statusMismatches = [], duplicates = [];
  for (const key of [...new Set([...a.keys(), ...b.keys()])].sort()) {
    const l = a.get(key) ?? [], r = b.get(key) ?? [];
    const left = l.map((v) => v.row), right = r.map((v) => v.row);
    if (l.length > 1 || r.length > 1) duplicates.push({ key, left, right });
    if (!l.length || !r.length) missing.push({ key, missingFrom: l.length ? "right" : "left", left, right });
    if (l.length !== 1 || r.length !== 1) continue;
    const delta = l[0].amount - r[0].amount;
    if (delta > allowed || delta < -allowed) amountMismatches.push({ key, left: left[0], right: right[0], delta: decimal(delta) });
    if (l[0].status !== r[0].status) statusMismatches.push({ key, left: left[0], right: right[0] });
  }
  return { missing, amountMismatches, statusMismatches, duplicates };
}
