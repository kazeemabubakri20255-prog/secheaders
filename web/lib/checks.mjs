// Header and cookie checks for the web version.
// Mirrors src/secheaders/checks.py: same names, levels and scoring, so the CLI and the
// website grade a site identically. tests/fixtures/cases.json is checked by both test suites.

export const PASS = "pass";
export const WARN = "warn";
export const FAIL = "fail";
export const INFO = "info";

const PENALTY = { [FAIL]: 20, [WARN]: 7, [PASS]: 0, [INFO]: 0 };

const result = (name, level, detail, value = null) => ({ name, level, detail, value });

export function score(results) {
  const graded = results.filter((r) => r.level !== INFO);
  if (graded.length === 0) return 100;
  const lost = graded.reduce((sum, r) => sum + PENALTY[r.level], 0);
  return Math.max(0, 100 - lost);
}

export function grade(value) {
  for (const [threshold, letter] of [[90, "A"], [80, "B"], [70, "C"], [60, "D"]]) {
    if (value >= threshold) return letter;
  }
  return "F";
}

function hsts(value) {
  const name = "Strict-Transport-Security";
  if (value == null) return result(name, FAIL, "missing: browsers may use plain HTTP");
  let maxAge = 0;
  for (let part of value.toLowerCase().split(";")) {
    part = part.trim();
    if (part.startsWith("max-age=")) {
      const n = Number.parseInt(part.slice(8), 10);
      maxAge = Number.isNaN(n) ? 0 : n;
    }
  }
  if (maxAge === 0) return result(name, FAIL, "max-age is 0 or unparseable", value);
  if (maxAge < 15552000) {
    return result(name, WARN, `max-age ${maxAge}s is under the recommended 15552000s`, value);
  }
  return result(name, PASS, `max-age ${maxAge}s`, value);
}

function csp(value) {
  const name = "Content-Security-Policy";
  if (value == null) return result(name, FAIL, "missing: no policy restricting resource loading");
  const lowered = value.toLowerCase();
  if (lowered.includes("unsafe-inline") || lowered.includes("unsafe-eval")) {
    return result(name, WARN, "present but allows unsafe-inline/unsafe-eval", value);
  }
  return result(name, PASS, "present", value);
}

function xContentType(value) {
  const name = "X-Content-Type-Options";
  if (value == null) return result(name, FAIL, "missing: MIME sniffing is not disabled");
  if (value.trim().toLowerCase() !== "nosniff") return result(name, WARN, "present but not 'nosniff'", value);
  return result(name, PASS, "nosniff", value);
}

function frame(headers) {
  const name = "X-Frame-Options / CSP frame-ancestors";
  const xfo = headers["x-frame-options"];
  const policy = (headers["content-security-policy"] ?? "").toLowerCase();
  if (policy.includes("frame-ancestors")) return result(name, PASS, "controlled via CSP frame-ancestors", policy);
  if (xfo == null) return result(name, FAIL, "missing: page can be framed (clickjacking)");
  if (!["deny", "sameorigin"].includes(xfo.trim().toLowerCase())) {
    return result(name, WARN, "present but not DENY/SAMEORIGIN", xfo);
  }
  return result(name, PASS, xfo.trim(), xfo);
}

function referrer(value) {
  const name = "Referrer-Policy";
  if (value == null) return result(name, WARN, "missing: default referrer behaviour applies");
  if (["unsafe-url", "no-referrer-when-downgrade", ""].includes(value.trim().toLowerCase())) {
    return result(name, WARN, "present but leaks the referrer broadly", value);
  }
  return result(name, PASS, value.trim(), value);
}

function permissions(value) {
  const name = "Permissions-Policy";
  if (value == null) return result(name, WARN, "missing: browser features are not restricted");
  return result(name, PASS, "present", value);
}

function serverBanner(headers) {
  const out = [];
  for (const [h, label] of [["server", "Server"], ["x-powered-by", "X-Powered-By"]]) {
    const v = headers[h];
    if (v && /\d/.test(v)) out.push(result(label, WARN, "exposes software version", v));
    else if (v) out.push(result(label, INFO, "present", v));
  }
  return out;
}

/** headers: lowercased header name -> value */
export function checkHeaders(headers) {
  return [
    hsts(headers["strict-transport-security"]),
    csp(headers["content-security-policy"]),
    xContentType(headers["x-content-type-options"]),
    frame(headers),
    referrer(headers["referrer-policy"]),
    permissions(headers["permissions-policy"]),
    ...serverBanner(headers),
  ];
}

export function parseSetCookie(raw) {
  const parts = raw.split(";").map((p) => p.trim());
  const first = parts[0] ?? "";
  const cookie = { name: first.includes("=") ? first.split("=")[0].trim() : first, secure: false, httponly: false, samesite: null };
  for (const attr of parts.slice(1)) {
    const [key, ...rest] = attr.split("=");
    const low = key.trim().toLowerCase();
    if (low === "secure") cookie.secure = true;
    else if (low === "httponly") cookie.httponly = true;
    else if (low === "samesite") cookie.samesite = rest.join("=").trim();
  }
  return cookie;
}

export function checkCookie(c) {
  const n = `Cookie ${c.name}`;
  const out = [
    result(`${n}: Secure`, c.secure ? PASS : FAIL, c.secure ? "Secure set" : "missing Secure: may be sent over HTTP"),
    result(`${n}: HttpOnly`, c.httponly ? PASS : WARN, c.httponly ? "HttpOnly set" : "missing HttpOnly: readable from JavaScript"),
  ];
  if (c.samesite == null) out.push(result(`${n}: SameSite`, WARN, "missing SameSite"));
  else if (c.samesite.toLowerCase() === "none") out.push(result(`${n}: SameSite`, WARN, "SameSite=None", c.samesite));
  else out.push(result(`${n}: SameSite`, PASS, c.samesite, c.samesite));
  return out;
}

export function gradeResponse(headers, setCookies = []) {
  const results = checkHeaders(headers);
  for (const raw of setCookies) results.push(...checkCookie(parseSetCookie(raw)));
  const s = score(results);
  const summary = { fail: 0, warn: 0, pass: 0, info: 0 };
  for (const r of results) summary[r.level] += 1;
  return { score: s, grade: grade(s), summary, results };
}
