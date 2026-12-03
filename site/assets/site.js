import { initProofExplorer } from "./explorer.js";
import { FR } from "./i18n.js";

const root = document.documentElement;
const LANG_KEY = "assertledger-lang";
const THEME_KEY = "assertledger-theme";
const REPO = "https://github.com/hoklims/assertledger";

const EN_RUNTIME = {
  copy: "Copy",
  "copy.done": "Copied",
  "copy.fail": "Failed",
  "theme.dark": "Dark Lab",
  "theme.light": "Light Lab",
  "cal.count": "{n}/4 calibrated",
  "cal.done": "4/4 traps calibrated",
  "ch.fixed": "Fixed code",
  "ch.bug": "Known bug",
  "ch.neutral": "Neutral control",
  "ch.note.fixed": "Must pass both attempts",
  "ch.note.bug": "Must fail by assertion",
  "ch.note.neutral": "Must pass equivalent refactor",
  "verdict.VERIFIED": "Caught the known bug by assertion while passing both fixed and neutral chambers.",
  "verdict.WEAK_ORACLE": "Passed even when the known bug was active. Strengthen the assertion to check the faulty output.",
  "verdict.CRASH": "A thrown error or crash is never counted as catching a bug. Use a deterministic assertion instead.",
  "verdict.INCONCLUSIVE": "Repeated attempts disagreed. Non-deterministic tests cannot seal a proof.",
  "verdict.REFERENCE_FAILED": "Failed on the fixed implementation. A regression test must pass on the fixed code first.",
  "verdict.NEUTRAL_FAILED": "Failed on the behavior-preserving neutral control. Assert observable output, not source text.",
  "verdict.SYNTAX_ERROR": "Expression could not be evaluated. Check JavaScript syntax and try again.",
};

let lang = "en";
let theme = "light";
let explorerApi = null;
const originals = new WeakMap();

const SVG_SUN = `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>`;
const SVG_MOON = `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>`;

const GLYPHS = {
  lazy: `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M8 12h8"/></svg>`,
  crash: `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z"/></svg>`,
  flaky: `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12c2-4 4-4 6 0s4 4 6 0 4-4 6 0"/></svg>`,
  real: `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.4 2.4 4.8-5.4"/></svg>`,
};

function t(key) {
  return (lang === "fr" && FR[key]) || EN_RUNTIME[key] || key;
}

// ---------- i18n ----------

function saveOrig(el, slot, read) {
  let map = originals.get(el);
  if (!map) {
    map = new Map();
    originals.set(el, map);
  }
  if (!map.has(slot)) map.set(slot, read());
  return map.get(slot);
}

function translateEl(el) {
  const { i18n, i18nHtml, i18nAttr } = el.dataset;
  if (i18n) {
    const en = saveOrig(el, "text", () => el.textContent);
    el.textContent = lang === "fr" ? (FR[i18n] ?? en) : en;
  }
  if (i18nHtml) {
    const en = saveOrig(el, "html", () => el.innerHTML);
    el.innerHTML = lang === "fr" ? (FR[i18nHtml] ?? en) : en;
  }
  if (i18nAttr) {
    for (const pair of i18nAttr.split(";")) {
      const [attr, key] = pair.split(":");
      const en = saveOrig(el, `attr:${attr}`, () => el.getAttribute(attr));
      el.setAttribute(attr, lang === "fr" ? (FR[key] ?? en) : en);
    }
  }
}

function applyLanguage(next) {
  lang = next === "fr" ? "fr" : "en";
  root.lang = lang;
  document.querySelectorAll("[data-i18n], [data-i18n-html], [data-i18n-attr]").forEach(translateEl);
  document.querySelectorAll("[data-lang]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.lang === lang));
  });
  updateThemeButton();
  renderRig();
  if (explorerApi) explorerApi.setLang(lang);
}

function initLanguage() {
  let initial = "en";
  const q = new URLSearchParams(window.location.search).get("lang");
  if (q === "en" || q === "fr") {
    initial = q;
  } else {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved === "en" || saved === "fr") initial = saved;
      else if ((navigator.language || "").toLowerCase().startsWith("fr")) initial = "fr";
    } catch {
      if ((navigator.language || "").toLowerCase().startsWith("fr")) initial = "fr";
    }
  }
  applyLanguage(initial);
  document.querySelectorAll("[data-lang]").forEach((btn) => {
    btn.addEventListener("click", () => {
      applyLanguage(btn.dataset.lang);
      try { localStorage.setItem(LANG_KEY, lang); } catch {}
    });
  });
}

// ---------- Theme Toggle (Light-Lab default + Dark-Lab toggle) ----------

function updateThemeButton() {
  const btn = document.getElementById("theme-toggle");
  if (!btn) return;
  const label = theme === "light" ? t("theme.dark") : t("theme.light");
  btn.innerHTML = `${theme === "light" ? SVG_MOON : SVG_SUN}<span class="btn--gh-text">${label}</span>`;
  btn.setAttribute("aria-label", label);
}

function applyTheme(next) {
  theme = next === "dark" ? "dark" : "light";
  if (theme === "dark") root.dataset.theme = "dark";
  else delete root.dataset.theme;
  updateThemeButton();
}

function initTheme() {
  let initial = "light";
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "dark" || saved === "light") initial = saved;
  } catch {}
  applyTheme(initial);
  document.getElementById("theme-toggle")?.addEventListener("click", () => {
    applyTheme(theme === "light" ? "dark" : "light");
    try { localStorage.setItem(THEME_KEY, theme); } catch {}
  });
}

// ---------- Install Rail & Copy Buttons ----------

const INSTALL_CMDS = {
  unix: { prompt: "$", cmd: "curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh" },
  win: { prompt: ">", cmd: "irm https://hoklims.github.io/assertledger/install.ps1 | iex" },
  brew: { prompt: "$", cmd: "brew install hoklims/tap/assertledger" },
  cargo: { prompt: "$", cmd: "cargo install --git https://github.com/hoklims/assertledger assertledger" },
};

async function copyClipboard(text) {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {}
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand("copy");
  ta.remove();
  return ok;
}

function initInstallRail() {
  document.querySelectorAll("[data-install-rail]").forEach((rail) => {
    const tabs = [...rail.querySelectorAll("[data-os]")];
    const promptEl = rail.querySelector("[data-rail-prompt]");
    const codeEl = rail.querySelector("[data-rail-code]");
    const copyBtn = rail.querySelector("[data-copy-target]");
    const pick = (os) => {
      const entry = INSTALL_CMDS[os] || INSTALL_CMDS.unix;
      tabs.forEach((tab) => tab.setAttribute("aria-selected", String(tab.dataset.os === os)));
      if (promptEl) promptEl.textContent = entry.prompt;
      if (codeEl) codeEl.textContent = entry.cmd;
      if (copyBtn) copyBtn.dataset.copy = entry.cmd;
    };
    tabs.forEach((tab) => tab.addEventListener("click", () => pick(tab.dataset.os)));
    pick("unix");
  });
}

function initCopyButtons() {
  document.querySelectorAll("button[data-copy], button[data-copy-from]").forEach((btn) => {
    let timer;
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copyFrom
        ? document.getElementById(btn.dataset.copyFrom)?.textContent?.trim()
        : btn.dataset.copy;
      if (!text) return;
      clearTimeout(timer);
      const ok = await copyClipboard(text);
      const label = btn.querySelector("span") || btn;
      btn.dataset.copied = ok ? "true" : "false";
      label.textContent = ok ? t("copy.done") : t("copy.fail");
      timer = setTimeout(() => {
        delete btn.dataset.copied;
        label.textContent = t("copy");
      }, 1600);
    });
  });
}

// ---------- THE 3-CHAMBER PROOF BENCH (WITH LIVE ASSERTION SANDBOX) ----------

const SCENARIOS = {
  isEven: {
    fnName: "isEven",
    file: "src/is-even.js",
    fixedLine: "return value % 2 === 0;",
    bugLine: "return value % 2 === 1;",
    neutralFormula: "(value & 1) === 0",
    chambers: {
      fixed: function isEven(value) { return value % 2 === 0; },
      bug: function isEven(value) { return value % 2 === 1; },
      neutral: function isEven(value) { return (value & 1) === 0; },
    },
    cartridges: [
      { id: "lazy", key: "1", name: { en: "Lazy check", fr: "Contrôle paresseux" }, expr: 'typeof isEven(2) === "boolean"' },
      { id: "crash", key: "2", name: { en: "Crash cheat", fr: "Triche par crash" }, expr: '(() => { if (!isEven(2)) throw new Error("boom"); return true; })()' },
      { id: "flaky", key: "3", name: { en: "Flaky run", fr: "Test instable" }, expr: "isEven(2) && Math.random() > 0.5" },
      { id: "real", key: "4", name: { en: "True assertion", fr: "Vraie assertion" }, expr: "isEven(2) === true" },
    ],
  },
  applyDiscount: {
    fnName: "applyDiscount",
    file: "src/pricing.js",
    fixedLine: "return Math.round(price * 0.9);",
    bugLine: "return Math.round(price * 90);",
    neutralFormula: "price - Math.round(price / 10)",
    chambers: {
      fixed: function applyDiscount(price) { return Math.round(price * 0.9); },
      bug: function applyDiscount(price) { return Math.round(price * 90); },
      neutral: function applyDiscount(price) { return price - Math.round(price / 10); },
    },
    cartridges: [
      { id: "lazy", key: "1", name: { en: "Lazy check", fr: "Contrôle paresseux" }, expr: "applyDiscount(100) > 0" },
      { id: "crash", key: "2", name: { en: "Crash cheat", fr: "Triche par crash" }, expr: '(() => { if (applyDiscount(100) > 100) throw new TypeError("overflow"); return true; })()' },
      { id: "flaky", key: "3", name: { en: "Flaky run", fr: "Test instable" }, expr: "applyDiscount(100) === (Math.random() > 0.5 ? 90 : 91)" },
      { id: "real", key: "4", name: { en: "True assertion", fr: "Vraie assertion" }, expr: "applyDiscount(100) === 90" },
    ],
  },
  canAccessAdmin: {
    fnName: "canAccessAdmin",
    file: "src/auth.js",
    fixedLine: 'return role === "admin";',
    bugLine: 'return role !== "guest";',
    neutralFormula: '["admin"].includes(role)',
    chambers: {
      fixed: function canAccessAdmin(role) { return role === "admin"; },
      bug: function canAccessAdmin(role) { return role !== "guest"; },
      neutral: function canAccessAdmin(role) { return ["admin"].includes(role); },
    },
    cartridges: [
      { id: "lazy", key: "1", name: { en: "Lazy check", fr: "Contrôle paresseux" }, expr: 'canAccessAdmin("admin") === true' },
      { id: "crash", key: "2", name: { en: "Crash cheat", fr: "Triche par crash" }, expr: '(() => { if (canAccessAdmin("user")) throw new Error("panic"); return true; })()' },
      { id: "flaky", key: "3", name: { en: "Flaky run", fr: "Test instable" }, expr: 'canAccessAdmin("user") === (Math.random() > 0.5)' },
      { id: "real", key: "4", name: { en: "True assertion", fr: "Vraie assertion" }, expr: 'canAccessAdmin("user") === false' },
    ],
  },
};

class BenchAssertionError extends Error {
  constructor(msg) {
    super(msg);
    this.name = "AssertionError";
  }
}

const SANDBOX_ASSERT = Object.freeze({
  equal(a, b) { if (a !== b) throw new BenchAssertionError(`${a} !== ${b}`); },
  strictEqual(a, b) { if (a !== b) throw new BenchAssertionError(`${a} !== ${b}`); },
  notEqual(a, b) { if (a === b) throw new BenchAssertionError(`${a} === ${b}`); },
  ok(v) { if (!v) throw new BenchAssertionError("Expected truthy value"); },
});

function evalAttemptInChamber(fnName, targetFn, expr, attemptIndex, isFlakyPreset) {
  if (isFlakyPreset) {
    // Deterministic 2-attempt demonstration for the Flaky preset so visitors always see A1/A2 diverge.
    return attemptIndex === 0 ? "PASS" : "ASSERTION_FAILURE";
  }
  const trimmed = expr.trim();
  const isStmt = trimmed.startsWith("throw ") || trimmed.startsWith("if ") || trimmed.startsWith("const ") || trimmed.startsWith("let ");
  const body = isStmt ? `"use strict"; ${trimmed}; return true;` : `"use strict"; return (${trimmed});`;
  try {
    const runner = new Function(
      fnName,
      "assert",
      "window",
      "document",
      "globalThis",
      "fetch",
      "localStorage",
      "sessionStorage",
      body,
    );
    const val = runner(targetFn, SANDBOX_ASSERT, undefined, undefined, undefined, undefined, undefined, undefined);
    if (val === false) return "ASSERTION_FAILURE";
    return "PASS";
  } catch (err) {
    if (err instanceof BenchAssertionError) return "ASSERTION_FAILURE";
    if (err instanceof SyntaxError) return "SYNTAX_ERROR";
    return "PROCESS_CRASH";
  }
}

function evaluateBench(scenarioKey, expr, presetId) {
  const sc = SCENARIOS[scenarioKey];
  const isFlaky = presetId === "flaky" && expr.trim() === sc.cartridges.find((c) => c.id === "flaky").expr;
  const runChamber = (key) => {
    const a1 = evalAttemptInChamber(sc.fnName, sc.chambers[key], expr, 0, isFlaky && key === "fixed");
    const a2 = evalAttemptInChamber(sc.fnName, sc.chambers[key], expr, 1, isFlaky && key === "fixed");
    return [a1, a2];
  };
  const fixed = runChamber("fixed");
  const bug = runChamber("bug");
  const neutral = runChamber("neutral");

  const all = [...fixed, ...bug, ...neutral];
  if (all.includes("SYNTAX_ERROR")) {
    return { fixed, bug, neutral, stamp: "SYNTAX_ERROR", stampCls: "stamp--fail", diagKey: "verdict.SYNTAX_ERROR" };
  }
  if (fixed[0] !== fixed[1] || bug[0] !== bug[1] || neutral[0] !== neutral[1]) {
    return { fixed, bug, neutral, stamp: "INCONCLUSIVE", stampCls: "stamp--warn", diagKey: "verdict.INCONCLUSIVE" };
  }
  if (fixed[0] === "PROCESS_CRASH" || neutral[0] === "PROCESS_CRASH") {
    return { fixed, bug, neutral, stamp: "CRASH != KILL", stampCls: "stamp--slate", diagKey: "verdict.CRASH" };
  }
  if (fixed[0] !== "PASS") {
    return { fixed, bug, neutral, stamp: "REFERENCE_FAILED", stampCls: "stamp--fail", diagKey: "verdict.REFERENCE_FAILED" };
  }
  if (neutral[0] !== "PASS") {
    return { fixed, bug, neutral, stamp: "NEUTRAL_FAILED", stampCls: "stamp--fail", diagKey: "verdict.NEUTRAL_FAILED" };
  }
  if (bug[0] === "PROCESS_CRASH") {
    return { fixed, bug, neutral, stamp: "CRASH != KILL", stampCls: "stamp--slate", diagKey: "verdict.CRASH" };
  }
  if (bug[0] === "ASSERTION_FAILURE") {
    return { fixed, bug, neutral, stamp: "VERIFIED", stampCls: "stamp--pass", diagKey: "verdict.VERIFIED" };
  }
  return { fixed, bug, neutral, stamp: "WEAK_ORACLE", stampCls: "stamp--warn", diagKey: "verdict.WEAK_ORACLE" };
}

const rigState = {
  scenario: "isEven",
  activeCartridge: "real",
  expr: SCENARIOS.isEven.cartridges[3].expr,
  calibrated: new Set(),
  result: null,
  firing: false,
  timer: null,
};

function escHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function formatChamberVisual(kind, attempts) {
  const [a1, a2] = attempts;
  const ledCls = (o) => (o === "PASS" ? "led--pass" : o === "ASSERTION_FAILURE" ? "led--assert" : "led--ops");
  const diverged = a1 !== a2;
  const text = diverged ? `1 ${a1} / 1 ${a2}` : `2/2 ${a1}`;
  let st = "st-slate";
  let node = "is-slate";
  if (diverged) {
    st = "st-warn"; node = "is-warn";
  } else if (a1 === "SYNTAX_ERROR" || a1 === "PROCESS_CRASH") {
    st = "st-slate"; node = "is-slate";
  } else if (kind === "bug") {
    if (a1 === "ASSERTION_FAILURE") { st = "st-pass"; node = "is-pass"; }
    else { st = "st-warn"; node = "is-warn"; }
  } else {
    if (a1 === "PASS") { st = "st-pass"; node = "is-pass"; }
    else { st = "st-fail"; node = "is-fail"; }
  }
  return { st, node, text, leds: [ledCls(a1), ledCls(a2)] };
}

function renderRig() {
  const sc = SCENARIOS[rigState.scenario];
  if (!rigState.result) rigState.result = evaluateBench(rigState.scenario, rigState.expr, rigState.activeCartridge);
  const res = rigState.result;

  const rigEl = document.getElementById("proof-rig");
  if (rigEl) rigEl.classList.toggle("is-firing", rigState.firing);

  document.querySelectorAll("[data-scenario]").forEach((b) => {
    b.setAttribute("aria-pressed", String(b.dataset.scenario === rigState.scenario));
  });

  // Calibration LEDs
  const calCount = rigState.calibrated.size;
  const calRack = document.getElementById("cal-rack");
  const calText = document.getElementById("cal-text");
  if (calRack) calRack.classList.toggle("is-done", calCount === 4);
  if (calText) calText.textContent = calCount === 4 ? t("cal.done") : t("cal.count").replace("{n}", String(calCount));
  const ledColors = { lazy: "is-lit-warn", crash: "is-lit-slate", flaky: "is-lit-fail", real: "is-lit-pass" };
  Object.entries(ledColors).forEach(([id, cls]) => {
    const el = document.querySelector(`[data-cal-led="${id}"]`);
    if (el) {
      el.className = "cal-led" + (rigState.calibrated.has(id) ? ` ${cls}` : "");
    }
  });

  // Fixed vs Bug diff strip
  const diffEl = document.getElementById("rig-diff");
  if (diffEl) {
    diffEl.innerHTML = `
      <div class="diff-code">
        <div class="diff-line diff-line--fixed"><span class="diff-line__m">+</span><span>${escHtml(sc.fixedLine)}</span></div>
        <div class="diff-line diff-line--bug"><span class="diff-line__m">-</span><span>${escHtml(sc.bugLine)}</span></div>
      </div>
      <div class="diff-meta">
        <span><strong>${escHtml(sc.file)}</strong> (${escHtml(sc.fnName)})</span>
        <span>${escHtml(t("ch.neutral"))}: <code>${escHtml(sc.neutralFormula)}</code></span>
      </div>`;
  }

  // 4 mechanical switches
  const swList = document.getElementById("switch-list");
  if (swList) {
    swList.innerHTML = sc.cartridges
      .map(
        (c) => `
      <button type="button" class="sw ${rigState.calibrated.has(c.id) ? "is-calibrated" : ""}" data-cart="${c.id}" aria-pressed="${rigState.activeCartridge === c.id}">
        <span class="sw__ic">${GLYPHS[c.id]}</span>
        <span class="sw__text">
          <span class="sw__name">${escHtml(c.name[lang])}</span>
          <code class="sw__code">${escHtml(c.expr)}</code>
        </span>
        <span class="sw__key">${c.key}</span>
      </button>`,
      )
      .join("");
    swList.querySelectorAll("[data-cart]").forEach((btn) => {
      btn.addEventListener("click", () => selectCartridge(btn.dataset.cart));
    });
  }

  const inputEl = document.getElementById("custom-expr");
  if (inputEl && document.activeElement !== inputEl) {
    inputEl.value = rigState.expr;
  }

  // Right bay: SVG 3-Chamber Signal Trace + 3 Chambers + Mechanical Stamp
  const vFixed = formatChamberVisual("fixed", res.fixed);
  const vBug = formatChamberVisual("bug", res.bug);
  const vNeutral = formatChamberVisual("neutral", res.neutral);

  const traceEl = document.getElementById("rig-trace");
  if (traceEl) {
    traceEl.innerHTML = `
      <svg class="trace-svg" viewBox="0 0 540 76" preserveAspectRatio="xMidYMid meet" fill="none" aria-hidden="true">
        <path class="trace-base" d="M 270 8 L 270 28 L 90 28 L 90 64"/>
        <path class="trace-base" d="M 270 28 L 270 64"/>
        <path class="trace-base" d="M 270 28 L 450 28 L 450 64"/>
        <path class="trace-pulse" d="M 270 8 L 270 28 L 90 28 L 90 64"/>
        <path class="trace-pulse" d="M 270 8 L 270 64"/>
        <path class="trace-pulse" d="M 270 8 L 270 28 L 450 28 L 450 64"/>
        <circle class="trace-node" cx="270" cy="8" r="4.5"/>
        <circle class="trace-node ${vFixed.node}" cx="90" cy="64" r="5.5"/>
        <circle class="trace-node ${vBug.node}" cx="270" cy="64" r="5.5"/>
        <circle class="trace-node ${vNeutral.node}" cx="450" cy="64" r="5.5"/>
      </svg>`;
  }

  const chEl = document.getElementById("rig-chambers");
  if (chEl) {
    const mk = (name, note, v) => `
      <div class="chamber ${v.st}">
        <div class="chamber__hd">
          <span class="chamber__name">${escHtml(name)}</span>
          <span class="led-pair"><i class="led ${v.leds[0]}"></i><i class="led ${v.leds[1]}"></i></span>
        </div>
        <div class="chamber__out">${escHtml(v.text)}</div>
        <div class="chamber__sub">${escHtml(note)}</div>
      </div>`;
    chEl.innerHTML =
      mk(t("ch.fixed"), t("ch.note.fixed"), vFixed) +
      mk(t("ch.bug"), t("ch.note.bug"), vBug) +
      mk(t("ch.neutral"), t("ch.note.neutral"), vNeutral);
  }

  const vdEl = document.getElementById("rig-verdict");
  if (vdEl) {
    vdEl.innerHTML = `
      <span class="stamp ${res.stampCls} is-stamped">${escHtml(res.stamp)}</span>
      <p class="verdict-diag">${escHtml(t(res.diagKey))}</p>`;
  }
}

function fireRig(expr, presetId) {
  clearTimeout(rigState.timer);
  rigState.expr = expr;
  rigState.activeCartridge = presetId;
  if (presetId) rigState.calibrated.add(presetId);
  rigState.result = evaluateBench(rigState.scenario, expr, presetId);
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  rigState.firing = !reduced;
  renderRig();
  if (!reduced) {
    rigState.timer = setTimeout(() => {
      rigState.firing = false;
      const rigEl = document.getElementById("proof-rig");
      if (rigEl) rigEl.classList.remove("is-firing");
    }, 440);
  }
}

function selectCartridge(id) {
  const sc = SCENARIOS[rigState.scenario];
  const cart = sc.cartridges.find((c) => c.id === id);
  if (!cart) return;
  const inputEl = document.getElementById("custom-expr");
  if (inputEl) inputEl.value = cart.expr;
  fireRig(cart.expr, cart.id);
}

function initRig() {
  document.querySelectorAll("[data-scenario]").forEach((btn) => {
    btn.addEventListener("click", () => {
      rigState.scenario = btn.dataset.scenario;
      const sc = SCENARIOS[rigState.scenario];
      const cart = sc.cartridges.find((c) => c.id === rigState.activeCartridge) || sc.cartridges[3];
      const inputEl = document.getElementById("custom-expr");
      if (inputEl) inputEl.value = cart.expr;
      fireRig(cart.expr, cart.id);
    });
  });

  const form = document.getElementById("custom-bench-form");
  const input = document.getElementById("custom-expr");
  if (form && input) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const expr = input.value.trim();
      if (!expr) return;
      fireRig(expr, null);
    });
  }

  // Keyboard shortcuts 1-4 when not typing inside an input
  window.addEventListener("keydown", (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const tag = (document.activeElement?.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select") return;
    const map = { "1": "lazy", "2": "crash", "3": "flaky", "4": "real" };
    if (map[e.key]) selectCartridge(map[e.key]);
  });

  renderRig();
}

// ---------- CI Evidence Loader (.github/workflows/pages.yml compatible) ----------

async function fetchJson(path) {
  const res = await fetch(path, { cache: "no-cache" });
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json();
}

async function loadCiEvidence() {
  const [manifest, _replay, build, release] = await Promise.all([
    fetchJson("evidence/manifest.json").catch(() => null),
    fetchJson("evidence/replay.json").catch(() => null),
    fetchJson("evidence/build-info.json").catch(() => null),
    fetchJson("evidence/version.json").catch(() => null),
  ]);

  if (typeof release?.version === "string" && /^\d+\.\d+\.\d+$/.test(release.version)) {
    document.querySelectorAll("[data-version]").forEach((el) => {
      el.textContent = release.version;
    });
  }

  const commit = build?.sourceRevision?.commit;
  const validCommit = typeof commit === "string" && /^[0-9a-f]{40}$/.test(commit);
  const ciLink = document.getElementById("ci-commit-link");
  if (ciLink) {
    if (validCommit) {
      ciLink.href = `${REPO}/commit/${commit}`;
      ciLink.textContent = `Commit ${commit.slice(0, 7)}`;
      ciLink.hidden = false;
    } else {
      ciLink.hidden = true;
    }
  }

  if (manifest && explorerApi) {
    const label = validCommit ? `CI deploy ${commit.slice(0, 7)}` : "evidence/manifest.json";
    await explorerApi.loadManifest(manifest, label, "evidence/manifest.json");
  }
}

initTheme();
initLanguage();
initInstallRail();
initCopyButtons();
initRig();
explorerApi = initProofExplorer(document.getElementById("proof-explorer-mount"), {
  getLang: () => lang,
});
loadCiEvidence();
