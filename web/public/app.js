"use strict";

// Header values come from whatever site is scanned, so nothing from the API is ever inserted
// as HTML: every value is written with textContent.

const ORDER = { fail: 0, warn: 1, pass: 2, info: 3 };
const LABEL = { fail: "Fail", warn: "Warn", pass: "Pass", info: "Info" };

const $ = (id) => document.getElementById(id);
const form = $("scan-form");
const input = $("url");
const button = $("go");
const statusEl = $("status");
const report = $("report");

let lastResult = null;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function setStatus(message, kind = "") {
  statusEl.textContent = message;
  statusEl.dataset.kind = kind;
}

function render(data) {
  lastResult = data;
  const grade = $("grade");
  grade.textContent = data.grade;
  grade.dataset.grade = data.grade;

  $("report-title").textContent = data.url;
  $("meta").textContent = `HTTP ${data.status} · score ${data.score}/100 · grade ${data.grade}`;
  $("counts").textContent = `${data.summary.fail} fail · ${data.summary.warn} warn · ${data.summary.pass} pass`;

  const rows = $("rows");
  rows.replaceChildren();
  const sorted = [...data.results].sort((a, b) => ORDER[a.level] - ORDER[b.level]);
  for (const r of sorted) {
    const tr = document.createElement("tr");
    const level = el("td");
    level.append(el("span", LABEL[r.level], `badge ${r.level}`));
    const name = el("td", r.name, "check");
    const detail = el("td", null, "detail");
    detail.append(el("span", r.detail));
    if (r.value && r.value.trim() !== r.detail.trim()) detail.append(el("code", r.value, "value"));
    tr.append(level, name, detail);
    rows.append(tr);
  }
  report.hidden = false;
}

async function run(target) {
  const value = target.trim();
  if (!value) {
    setStatus("Enter a URL to check.", "error");
    input.focus();
    return;
  }
  button.disabled = true;
  setStatus(`Checking ${value}…`, "busy");
  report.hidden = true;

  const shareUrl = new URL(window.location.href);
  shareUrl.searchParams.set("url", value);
  history.replaceState(null, "", shareUrl);

  try {
    const res = await fetch(`/api/scan?url=${encodeURIComponent(value)}`);
    const data = await res.json().catch(() => ({ error: "the server returned an unreadable response" }));
    if (!res.ok) {
      setStatus(data.error ?? `request failed (${res.status})`, "error");
      return;
    }
    render(data);
    setStatus("");
  } catch {
    setStatus("Couldn't reach the scanner. Check your connection and try again.", "error");
  } finally {
    button.disabled = false;
  }
}

async function copy(text, done) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus(done);
  } catch {
    setStatus("Copy failed: your browser blocked clipboard access.", "error");
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  run(input.value);
});

$("copy-link").addEventListener("click", () => copy(window.location.href, "Link copied."));
$("copy-json").addEventListener("click", () => {
  if (lastResult) copy(JSON.stringify(lastResult, null, 2), "JSON copied.");
});

// Shareable links: /?url=example.com runs the check on load.
const initial = new URLSearchParams(window.location.search).get("url");
if (initial) {
  input.value = initial;
  run(initial);
} else {
  input.focus();
}
