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

// ---- Content-Security-Policy analysis (mirrors parse_csp / csp_weaknesses in checks.py) ----
// Looks at the effective script and object sources, falling back to default-src as browsers do.
// Inline styles can't run code, so style-src 'unsafe-inline' is reported but not penalised.

const HASH_OR_NONCE = ["'nonce-", "'sha256-", "'sha384-", "'sha512-"];
const ANYWHERE = ["*", "http:", "https:", "data:"];

export function parseCsp(policy) {
  const out = {};
  for (const part of policy.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length && !(tokens[0].toLowerCase() in out)) {
      out[tokens[0].toLowerCase()] = tokens.slice(1).map((t) => t.toLowerCase());
    }
  }
  return out;
}

const effective = (policy, directive) => policy[directive] ?? policy["default-src"] ?? null;

export function cspWeaknesses(policy) {
  const found = {};
  const scripts = effective(policy, "script-src");
  if (scripts === null) {
    found["script-unrestricted"] = "no script-src or default-src, so scripts are unrestricted";
  } else {
    const strictDynamic = scripts.includes("'strict-dynamic'");
    const hashed = scripts.some((src) => HASH_OR_NONCE.some((p) => src.startsWith(p)));
    if (scripts.includes("'unsafe-inline'") && !hashed) {
      found["script-unsafe-inline"] = "script 'unsafe-inline' lets injected inline scripts run";
    }
    if (scripts.includes("'unsafe-eval'")) found["script-unsafe-eval"] = "script 'unsafe-eval' allows eval()";
    const wide = ANYWHERE.filter((a) => scripts.includes(a)).sort();
    if (wide.length && !strictDynamic) {
      found["script-anywhere"] = `script source ${wide[0]} allows scripts from any host`;
    }
  }
  const objects = effective(policy, "object-src");
  if (objects === null || ANYWHERE.some((a) => objects.includes(a))) {
    found["object-unrestricted"] = "object-src is unrestricted (set object-src 'none')";
  }
  return found;
}

function csp(headers) {
  const name = "Content-Security-Policy";
  const value = headers["content-security-policy"];
  if (value == null) {
    const reportOnly = headers["content-security-policy-report-only"];
    if (reportOnly != null) {
      return result(name, FAIL, "only Content-Security-Policy-Report-Only: violations are reported, not blocked", reportOnly);
    }
    return result(name, FAIL, "missing: no policy restricting resource loading");
  }
  // Several policies must all allow a resource, so a weakness counts only when every policy has it.
  const policies = value.split(",").filter((p) => p.trim()).map(parseCsp);
  if (!policies.length) return result(name, FAIL, "present but empty", value);
  let common = cspWeaknesses(policies[0]);
  for (const p of policies.slice(1)) {
    const other = cspWeaknesses(p);
    common = Object.fromEntries(Object.entries(common).filter(([k]) => k in other));
  }
  if (Object.keys(common).length) return result(name, WARN, Object.values(common).join("; "), value);
  if (policies.every((p) => (effective(p, "style-src") ?? []).includes("'unsafe-inline'"))) {
    return result(name, PASS, "scripts restricted; inline styles allowed (they can't run code)", value);
  }
  return result(name, PASS, "scripts restricted", value);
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

// Cross-origin isolation headers: reported, never graded (mirrors _coop / _corp in checks.py).
const COOP_VALUES = ["same-origin", "same-origin-allow-popups", "unsafe-none", "noopener-allow-popups"];
const CORP_VALUES = ["same-origin", "same-site", "cross-origin"];

function coop(value) {
  const name = "Cross-Origin-Opener-Policy";
  if (value == null) return result(name, INFO, "not set: pages this site opens can keep a reference to it");
  const v = value.split(";")[0].trim().toLowerCase();
  if (!COOP_VALUES.includes(v)) return result(name, INFO, "unrecognised value, browsers ignore it", value);
  if (v === "unsafe-none") return result(name, INFO, "unsafe-none: same as not setting it", value);
  return result(name, INFO, v, value);
}

function corp(value) {
  const name = "Cross-Origin-Resource-Policy";
  if (value == null) return result(name, INFO, "not set: any site may embed this response");
  const v = value.trim().toLowerCase();
  if (!CORP_VALUES.includes(v)) return result(name, INFO, "unrecognised value, browsers ignore it", value);
  return result(name, INFO, v, value);
}

// Mirrors _xxss in checks.py: a legacy header, reported but never graded.
function xxss(value) {
  const name = "X-XSS-Protection";
  if (value == null) return result(name, INFO, "not set (fine: modern browsers ignore it)");
  const v = value.trim();
  if (v === "0") return result(name, INFO, "0: legacy auditor disabled, as recommended", value);
  if (v.startsWith("1")) return result(name, INFO, "enables a legacy auditor; send 0 or remove it, and rely on CSP", value);
  return result(name, INFO, "unrecognised value, browsers ignore it", value);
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
    csp(headers),
    xContentType(headers["x-content-type-options"]),
    frame(headers),
    referrer(headers["referrer-policy"]),
    permissions(headers["permissions-policy"]),
    coop(headers["cross-origin-opener-policy"]),
    corp(headers["cross-origin-resource-policy"]),
    xxss(headers["x-xss-protection"]),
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
