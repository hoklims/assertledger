import { initProofExplorer } from "./explorer.js";
import { FR } from "./i18n.js";

const root = document.documentElement;
const LANG_KEY = "assertledger-lang";
const THEME_KEY = "assertledger-theme";
const REPO = "https://github.com/hoklims/assertledger";

const EN_RUNTIME = {
  "copy": "Copy",
  "copy.done": "✓ Copied",
  "copy.fail": "Failed",
  "theme.toLight": "☀ Light",
  "theme.toDark": "☾ Dark",
  "arena.prompt": "Click any test card above to run it across all 3 worlds.",
  "arena.running": "Running across 3 worlds…",
  "arena.fixed": "Fixed Code",
  "arena.bug": "Known Bug",
  "arena.neutral": "Neutral Control",
  "arena.challenge": "Trap Challenge: {n}/4 discovered",
  "arena.win": "🏆 4/4 traps mastered — you think like AssertLedger!",
  "ev.ciLabel": "CI deploy proof",
};

let lang = "en";
let theme = "dark";
let explorerApi = null;
const originals = new WeakMap();

function t(key) {
  return (lang === "fr" && FR[key]) || EN_RUNTIME[key] || key;
}

// ---------- i18n ----------

function saveOriginal(el, slot, reader) {
  let map = originals.get(el);
  if (!map) {
    map = new Map();
    originals.set(el, map);
  }
  if (!map.has(slot)) map.set(slot, reader());
  return map.get(slot);
}

function translateElement(el) {
  const { i18n, i18nHtml, i18nAttr } = el.dataset;
  if (i18n) {
    const en = saveOriginal(el, "text", () => el.textContent);
    el.textContent = lang === "fr" ? (FR[i18n] ?? en) : en;
  }
  if (i18nHtml) {
    const en = saveOriginal(el, "html", () => el.innerHTML);
    el.innerHTML = lang === "fr" ? (FR[i18nHtml] ?? en) : en;
  }
  if (i18nAttr) {
    for (const pair of i18nAttr.split(";")) {
      const [attr, key] = pair.split(":");
      const en = saveOriginal(el, `attr:${attr}`, () => el.getAttribute(attr));
      el.setAttribute(attr, lang === "fr" ? (FR[key] ?? en) : en);
    }
  }
}

function applyLanguage(next) {
  lang = next === "fr" ? "fr" : "en";
  root.lang = lang;
  document.querySelectorAll("[data-i18n], [data-i18n-html], [data-i18n-attr]").forEach(translateElement);
  document.querySelectorAll("[data-lang]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.lang === lang));
  });
  updateThemeButton();
  renderArena();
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

// ---------- Theme Toggle (Dark default + Light toggle) ----------

function updateThemeButton() {
  const btn = document.getElementById("theme-toggle");
  if (!btn) return;
  btn.textContent = theme === "dark" ? t("theme.toLight") : t("theme.toDark");
}

function applyTheme(next) {
  theme = next === "light" ? "light" : "dark";
  root.dataset.theme = theme;
  updateThemeButton();
}

function initTheme() {
  let initial = "dark";
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "dark" || saved === "light") initial = saved;
  } catch {}
  applyTheme(initial);
  document.getElementById("theme-toggle")?.addEventListener("click", () => {
    applyTheme(theme === "dark" ? "light" : "dark");
    try { localStorage.setItem(THEME_KEY, theme); } catch {}
  });
}

// ---------- Copy Buttons & Install Switchers ----------

const INSTALL_CMDS = {
  unix: { prompt: "$", cmd: "curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh" },
  win: { prompt: ">", cmd: "irm https://hoklims.github.io/assertledger/install.ps1 | iex" },
  brew: { prompt: "$", cmd: "brew install hoklims/tap/assertledger" },
  cargo: { prompt: "$", cmd: "cargo install --git https://github.com/hoklims/assertledger assertledger" },
};

async function copyToClipboard(text) {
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

function initInstallSwitchers() {
  document.querySelectorAll("[data-install-group]").forEach((group) => {
    const tabs = [...group.querySelectorAll("[data-os]")];
    const promptEl = group.querySelector("[data-install-prompt]");
    const codeEl = group.querySelector("[data-install-code]");
    const copyBtn = group.querySelector("[data-copy-target]");
    const selectOs = (os) => {
      const entry = INSTALL_CMDS[os] || INSTALL_CMDS.unix;
      tabs.forEach((tab) => tab.setAttribute("aria-selected", String(tab.dataset.os === os)));
      if (promptEl) promptEl.textContent = entry.prompt;
      if (codeEl) codeEl.textContent = entry.cmd;
      if (copyBtn) copyBtn.dataset.copy = entry.cmd;
    };
    tabs.forEach((tab) => tab.addEventListener("click", () => selectOs(tab.dataset.os)));
    selectOs("unix");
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
      const ok = await copyToClipboard(text);
      const label = btn.querySelector("span") || btn;
      btn.dataset.copied = ok ? "true" : "false";
      label.textContent = ok ? t("copy.done") : t("copy.fail");
      timer = setTimeout(() => {
        delete btn.dataset.copied;
        label.textContent = t("copy");
      }, 1700);
    });
  });
}

// ---------- HERO PLAYABLE "BEAT THE BUG" 3-WORLDS ARENA ----------

const SCENARIOS = {
  isEven: {
    file: "src/is-even.js",
    fixedLine: "  return value % 2 === 0;",
    bugLine: "  return value % 2 === 1; // inverted parity bug",
    neutralHint: "(value & 1) === 0",
    header: "export function isEven(value) {",
    footer: "}",
    cards: [
      {
        id: "lazy",
        icon: "😴",
        title: { en: "The Lazy Test", fr: "Le test paresseux" },
        code: 'assert.equal(typeof isEven(2), "boolean")',
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-pass", "p-pass"], out: "PASS — missed!", st: "st-warn" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "WEAK_ORACLE",
        stampCls: "arena-stamp--weak",
        why: {
          en: "Passed even when the bug was live! Green everywhere proves nothing.",
          fr: "A réussi même avec le bug actif ! Vert partout ne prouve rien.",
        },
      },
      {
        id: "crash",
        icon: "💥",
        title: { en: "The Crash Cheat", fr: "La triche au crash" },
        code: 'if (!isEven(2)) throw new Error("boom")',
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-ops", "p-ops"], out: "PROCESS_CRASH", st: "st-ops" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "CRASH ≠ KILL",
        stampCls: "arena-stamp--crash",
        why: {
          en: "A crash or timeout never counts as catching a bug — only attributed assertions.",
          fr: "Un crash ou timeout ne compte jamais comme détection — seules les assertions attribuées comptent.",
        },
      },
      {
        id: "flaky",
        icon: "🎲",
        title: { en: "The Flaky Gambler", fr: "Le parieur instable" },
        code: "assert.equal(isEven(2) && Math.random() > 0.5, true)",
        worlds: {
          fixed: { pips: ["p-pass", "p-flaky"], out: "PASS · FAIL", st: "st-flaky" },
          bug: { pips: ["p-fail", "p-fail"], out: "ERR_ASSERTION", st: "st-ok" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "INCONCLUSIVE",
        stampCls: "arena-stamp--flaky",
        why: {
          en: "Unstable across 2 attempts — rejected! A passing retry never erases a failure.",
          fr: "Instable sur 2 tentatives — rejeté ! Une relance verte n'efface jamais un échec.",
        },
      },
      {
        id: "real",
        icon: "🎯",
        title: { en: "The Real Regression Test", fr: "Le vrai test de régression" },
        code: "assert.equal(isEven(2), true)",
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-fail", "p-fail"], out: "ERR_ASSERTION", st: "st-ok" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "VERIFIED · 100%",
        stampCls: "arena-stamp--verified",
        why: {
          en: "Red by assertion on the known bug, green on fixed & neutral worlds. Sealed!",
          fr: "Rouge par assertion sur le bug connu, vert sur le code corrigé et le contrôle neutre. Scellé !",
        },
      },
    ],
  },
  applyDiscount: {
    file: "src/pricing.js",
    fixedLine: "  return Math.round(price * 0.9);",
    bugLine: "  return Math.round(price * 90); // 100x decimal bug",
    neutralHint: "price - Math.round(price / 10)",
    header: "export function applyDiscount(price) {",
    footer: "}",
    cards: [
      {
        id: "lazy",
        icon: "😴",
        title: { en: "The Lazy Test", fr: "Le test paresseux" },
        code: "assert.ok(applyDiscount(100) > 0)",
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-pass", "p-pass"], out: "PASS (9000 > 0!)", st: "st-warn" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "WEAK_ORACLE",
        stampCls: "arena-stamp--weak",
        why: {
          en: "9000 is still > 0! Passed even with a 100x billing bug live.",
          fr: "9000 reste > 0 ! A réussi malgré un bug de facturation x100.",
        },
      },
      {
        id: "crash",
        icon: "💥",
        title: { en: "The Crash Cheat", fr: "La triche au crash" },
        code: "if (applyDiscount(100) > 100) process.exit(1)",
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-ops", "p-ops"], out: "PROCESS_CRASH", st: "st-ops" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "CRASH ≠ KILL",
        stampCls: "arena-stamp--crash",
        why: {
          en: "Killing the process is an operational crash, never a credited detection.",
          fr: "Tuer le processus est un crash opérationnel, jamais une détection créditée.",
        },
      },
      {
        id: "flaky",
        icon: "🎲",
        title: { en: "The Flaky Gambler", fr: "Le parieur instable" },
        code: "assert.equal(applyDiscount(100), Date.now() % 2 ? 90 : 91)",
        worlds: {
          fixed: { pips: ["p-pass", "p-flaky"], out: "PASS · FAIL", st: "st-flaky" },
          bug: { pips: ["p-fail", "p-fail"], out: "ERR_ASSERTION", st: "st-ok" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "INCONCLUSIVE",
        stampCls: "arena-stamp--flaky",
        why: {
          en: "Clock-dependent test diverged across attempts — rejected by STABILITY gate.",
          fr: "Ce test dépendant de l'horloge a divergé — rejeté par la gate STABILITY.",
        },
      },
      {
        id: "real",
        icon: "🎯",
        title: { en: "The Real Regression Test", fr: "Le vrai test de régression" },
        code: "assert.equal(applyDiscount(100), 90)",
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-fail", "p-fail"], out: "ERR_ASSERTION", st: "st-ok" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "VERIFIED · 100%",
        stampCls: "arena-stamp--verified",
        why: {
          en: "Pins the exact 10% discount across fixed & neutral worlds, catches the 100x bug cleanly!",
          fr: "Vérifie exactement les 10 % sur le code corrigé et le témoin neutre, attrape le bug x100 !",
        },
      },
    ],
  },
  canAccessAdmin: {
    file: "src/auth.js",
    fixedLine: '  return role === "admin";',
    bugLine: '  return role !== "guest"; // auth bypass bug',
    neutralHint: '["admin"].includes(role)',
    header: "export function canAccessAdmin(role) {",
    footer: "}",
    cards: [
      {
        id: "lazy",
        icon: "😴",
        title: { en: "The Lazy Test", fr: "Le test paresseux" },
        code: 'assert.equal(canAccessAdmin("admin"), true)',
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-pass", "p-pass"], out: "PASS — bypass missed!", st: "st-warn" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "WEAK_ORACLE",
        stampCls: "arena-stamp--weak",
        why: {
          en: "Only tested the happy path! Never checked that regular users are denied.",
          fr: "Ne teste que le cas nominal ! Ne vérifie jamais qu'un utilisateur simple est bloqué.",
        },
      },
      {
        id: "crash",
        icon: "💥",
        title: { en: "The Crash Cheat", fr: "La triche au crash" },
        code: 'if (canAccessAdmin("user")) for (;;) {}',
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-ops", "p-ops"], out: "TIMEOUT", st: "st-ops" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "CRASH ≠ KILL",
        stampCls: "arena-stamp--crash",
        why: {
          en: "Hanging on the bug triggers TIMEOUT — never credited as a regression catch.",
          fr: "Bloquer sur le bug déclenche un TIMEOUT — jamais crédité comme détection.",
        },
      },
      {
        id: "flaky",
        icon: "🎲",
        title: { en: "The Flaky Gambler", fr: "Le parieur instable" },
        code: 'assert.equal(canAccessAdmin("user"), Math.random() < 0.5)',
        worlds: {
          fixed: { pips: ["p-pass", "p-flaky"], out: "PASS · FAIL", st: "st-flaky" },
          bug: { pips: ["p-fail", "p-fail"], out: "ERR_ASSERTION", st: "st-ok" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "INCONCLUSIVE",
        stampCls: "arena-stamp--flaky",
        why: {
          en: "Non-deterministic outcomes across 2 attempts cannot seal a proof.",
          fr: "Des résultats non déterministes sur 2 tentatives ne peuvent pas sceller une preuve.",
        },
      },
      {
        id: "real",
        icon: "🎯",
        title: { en: "The Real Regression Test", fr: "Le vrai test de régression" },
        code: 'assert.equal(canAccessAdmin("user"), false)',
        worlds: {
          fixed: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
          bug: { pips: ["p-fail", "p-fail"], out: "ERR_ASSERTION", st: "st-ok" },
          neutral: { pips: ["p-pass", "p-pass"], out: "PASS (2/2)", st: "st-ok" },
        },
        stamp: "VERIFIED · 100%",
        stampCls: "arena-stamp--verified",
        why: {
          en: "Blocks the privilege escalation cleanly while staying green on equivalent refactors.",
          fr: "Bloque l'élévation de privilèges proprement tout en restant vert sur les refactors équivalents.",
        },
      },
    ],
  },
};

const arenaState = {
  scenario: "isEven",
  activeCard: "real",
  running: false,
  discovered: new Set(),
  runTimer: null,
};

function updateChallengeProgress() {
  const count = arenaState.discovered.size;
  const bar = document.getElementById("challenge-bar");
  const text = document.getElementById("challenge-text");
  const fill = document.getElementById("challenge-fill");
  const win = document.getElementById("challenge-win");
  if (text) text.textContent = t("arena.challenge").replace("{n}", String(count));
  if (fill) fill.style.width = `${(count / 4) * 100}%`;
  ["lazy", "crash", "flaky", "real"].forEach((id) => {
    const pip = document.querySelector(`[data-pip="${id}"]`);
    if (pip) pip.classList.toggle("is-found", arenaState.discovered.has(id));
  });
  if (bar) bar.classList.toggle("is-complete", count === 4);
  if (win) {
    win.hidden = count < 4;
    win.textContent = t("arena.win");
  }
}

function renderArena() {
  const sc = SCENARIOS[arenaState.scenario];
  const card = sc.cards.find((c) => c.id === arenaState.activeCard) || sc.cards[0];

  document.querySelectorAll("[data-scenario]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.scenario === arenaState.scenario));
  });

  const codeEl = document.getElementById("arena-code");
  if (codeEl) {
    codeEl.innerHTML = `
      <div class="bug-code__hd"><span>${sc.file}</span><span>neutral: <code>${sc.neutralHint}</code></span></div>
      <div class="bug-code__lines">
        <div class="code-line"><span class="code-line__n">1</span><span>${sc.header}</span></div>
        <div class="code-line code-line--ok"><span class="code-line__n">+</span><span>${sc.fixedLine}</span></div>
        <div class="code-line code-line--bug"><span class="code-line__n">-</span><span>${sc.bugLine}</span></div>
        <div class="code-line"><span class="code-line__n">3</span><span>${sc.footer}</span></div>
      </div>`;
  }

  const deck = document.getElementById("arena-deck");
  if (deck) {
    deck.innerHTML = sc.cards
      .map(
        (c) => `
      <button type="button" class="tcard ${c.id === arenaState.activeCard ? "is-selected" : ""} ${arenaState.discovered.has(c.id) ? "is-tested" : ""}" data-card="${c.id}">
        <span class="tcard__top"><span>${c.icon}</span><span>${c.title[lang]}</span></span>
        <code class="tcard__code">${c.code.replace(/</g, "&lt;")}</code>
      </button>`,
      )
      .join("");
    deck.querySelectorAll("[data-card]").forEach((btn) => {
      btn.addEventListener("click", () => runArenaCard(btn.dataset.card));
    });
  }

  const stage = document.getElementById("arena-stage");
  if (stage) {
    stage.classList.toggle("is-running", arenaState.running);
    const w = card.worlds;
    const lane = (label, data) => {
      if (arenaState.running) {
        return `<div class="wlane"><div class="wlane__hd"><span>${label}</span><span class="wlane__pips"><i></i><i></i></span></div><div class="wlane__out">running…</div></div>`;
      }
      return `<div class="wlane ${data.st}"><div class="wlane__hd"><span>${label}</span><span class="wlane__pips"><i class="${data.pips[0]}"></i><i class="${data.pips[1]}"></i></span></div><div class="wlane__out">${data.out}</div></div>`;
    };
    stage.innerHTML = `
      <div class="stage__beam" aria-hidden="true"></div>
      <div class="worlds-row">
        ${lane(t("arena.fixed"), w.fixed)}
        ${lane(t("arena.bug"), w.bug)}
        ${lane(t("arena.neutral"), w.neutral)}
      </div>
      <div class="stage__verdict">
        ${arenaState.running
          ? `<span class="pill pill--cyan">⚡ ${t("arena.running")}</span>`
          : `<span class="arena-stamp ${card.stampCls} is-pop">${card.stamp}</span><p class="stage__reason">${card.why[lang]}</p>`}
      </div>`;
  }

  updateChallengeProgress();
}

function runArenaCard(cardId) {
  clearTimeout(arenaState.runTimer);
  arenaState.activeCard = cardId;
  arenaState.discovered.add(cardId);
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced) {
    arenaState.running = false;
    renderArena();
    return;
  }
  arenaState.running = true;
  renderArena();
  arenaState.runTimer = setTimeout(() => {
    arenaState.running = false;
    renderArena();
  }, 430);
}

function initArena() {
  document.querySelectorAll("[data-scenario]").forEach((btn) => {
    btn.addEventListener("click", () => {
      arenaState.scenario = btn.dataset.scenario;
      arenaState.running = false;
      renderArena();
    });
  });
  renderArena();
}

// ---------- Evidence published by .github/workflows/pages.yml ----------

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

  if (manifest && explorerApi) {
    const commit = build?.sourceRevision?.commit;
    const suffix = typeof commit === "string" && /^[0-9a-f]{40}$/.test(commit) ? ` · ${commit.slice(0, 7)}` : "";
    await explorerApi.loadManifest(manifest, `evidence/manifest.json (CI${suffix})`, "evidence/manifest.json");
    const commitLink = document.getElementById("ci-commit-link");
    if (commitLink && suffix) {
      commitLink.href = `${REPO}/commit/${commit}`;
      commitLink.textContent = `CI commit ${commit.slice(0, 7)} ↗`;
      commitLink.hidden = false;
    }
  }
}

initTheme();
initLanguage();
initInstallSwitchers();
initCopyButtons();
initArena();
explorerApi = initProofExplorer(document.getElementById("proof-explorer-mount"), {
  getLang: () => lang,
});
loadCiEvidence();
