// AssertLedger Interactive Cryptographic Vault, Tamper Lab & Proof Explorer
// 100% client-side: UTF-16 ordinal canonical JSON + WebCrypto / Pure-JS SHA-256 fallback.

const EMPTY_SHA = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export const BUNDLED_SAMPLE_MANIFEST = (() => {
  const mkObs = (cid, wid, att, out, td, ctd, attr, ms, ec) => ({
    runId: `${cid || "control"}:${wid}:${att}`,
    candidateId: cid,
    worldId: wid,
    attempt: att,
    outcome: out,
    testsDiscovered: td,
    candidateTestsDiscovered: ctd,
    attributed: attr,
    durationMs: ms,
    exitCode: ec,
    stdoutDigest: EMPTY_SHA,
    stderrDigest: EMPTY_SHA,
  });
  const mkGates = (cid, tgtOk) => {
    const all = ["neutral-bitwise-equivalence", "reference", "target-parity-inversion"].flatMap(
      (w) => [1, 2].map((a) => `${cid}:${w}:${a}`),
    );
    return [
      { name: "COMPLETENESS", status: "PASSED", evidenceRunIds: all, reasonCodes: [] },
      { name: "STABILITY", status: "PASSED", evidenceRunIds: all, reasonCodes: [] },
      { name: "DISCOVERY", status: "PASSED", evidenceRunIds: all, reasonCodes: [] },
      { name: "REFERENCE", status: "PASSED", evidenceRunIds: [`${cid}:reference:1`, `${cid}:reference:2`], reasonCodes: [] },
      { name: "NEUTRAL", status: "PASSED", evidenceRunIds: [`${cid}:neutral-bitwise-equivalence:1`, `${cid}:neutral-bitwise-equivalence:2`], reasonCodes: [] },
      { name: "TARGET_STRENGTH", status: tgtOk ? "PASSED" : "FAILED", evidenceRunIds: [`${cid}:target-parity-inversion:1`, `${cid}:target-parity-inversion:2`], reasonCodes: tgtOk ? [] : ["TARGET_STRENGTH_INSUFFICIENT"] },
    ];
  };
  return {
    schemaVersion: "1.0.0",
    repositoryDigest: "sha256:c2bc0c14f30b015305d49ec47cf02c89fe7d9f679829ee34ce66d6ae1789b9db",
    evidenceContext: {
      engine: { name: "assertledger", version: "3.0.0" },
      adapter: {
        name: "node-test",
        version: "1.0.0",
        configuration: {
          baseTestFiles: ["tests/base.test.js"],
          kind: "node-test",
          profile: {
            capabilities: {
              attributesPerAssertionFailure: true,
              detectsCollectionFailure: false,
              detectsCompileFailure: false,
            },
            official: true,
            profileId: "node-test",
            profileVersion: "1.0.0",
            reporterDigest: "sha256:1ac7b13724d344a9dad8221e38e7c75eecda20344617c7a61083dff6eda0f2a1",
          },
          requestedExecutable: "node",
        },
      },
      execution: {
        isolation: "UNSANDBOXED",
        environmentAllowlist: ["PATH", "SystemRoot", "TEMP", "TMP", "WINDIR"],
        budgets: {
          maximumCandidateBytes: 16384,
          maximumCandidates: 4,
          maximumExecutions: 24,
          maximumOutputBytes: 65536,
          maximumRepositoryBytes: 100000000,
          maximumRepositoryFiles: 10000,
          maximumTotalCandidateBytes: 65536,
          maximumWorldOverlayBytes: 1000000,
          maximumWorlds: 4,
          timeoutMsPerExecution: 5000,
        },
        candidateRoots: ["tests/candidates"],
      },
      worlds: [
        { id: "neutral-bitwise-equivalence", provenance: "example:reviewed-equivalent", digest: "sha256:abd8b74b948d2eac341f36e8ef090cdc0361820661f7509fe762a0d737da8ca3" },
        { id: "reference", provenance: "example:correct-implementation", digest: "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945" },
        { id: "target-parity-inversion", provenance: "example:known-fault", digest: "sha256:6a93e57935248d86f174453617ea079842826d1cd08ea73ef76c2dd473e6165a" },
      ],
    },
    policy: {
      policyVersion: "1.0.0",
      requiredAttempts: 2,
      minimumTargetWeightPermille: 1000,
      maximumSelectedCandidates: 1,
      acceptedTargetOutcomes: ["ASSERTION_FAILURE"],
    },
    worlds: [
      { id: "neutral-bitwise-equivalence", kind: "NEUTRAL", required: true, weight: 0 },
      { id: "reference", kind: "REFERENCE", required: true, weight: 0 },
      { id: "target-parity-inversion", kind: "TARGET", required: true, weight: 1 },
    ],
    candidates: [
      { id: "strong", digest: "sha256:1a4d873324e1ab33fbe43945d55a65d5b8cb2d18e643ce615c82320ce8bc8a61", sizeBytes: 176, status: "ELIGIBLE", killedTargetIds: ["target-parity-inversion"], targetWeightKilled: 1, gates: mkGates("strong", true), reasonCodes: ["POLICY_SATISFIED"] },
      { id: "weak", digest: "sha256:cf01079f493e1bf31869db244cf90330cad233c2c749c2e3bfa8e832a9c254c4", sizeBytes: 194, status: "WEAK_ORACLE", killedTargetIds: [], targetWeightKilled: 0, gates: mkGates("weak", false), reasonCodes: ["TARGET_STRENGTH_INSUFFICIENT"] },
    ],
    observations: [
      mkObs(null, "neutral-bitwise-equivalence", 1, "PASS", 1, 0, false, 110, 0),
      mkObs(null, "neutral-bitwise-equivalence", 2, "PASS", 1, 0, false, 102, 0),
      mkObs(null, "reference", 1, "PASS", 1, 0, false, 107, 0),
      mkObs(null, "reference", 2, "PASS", 1, 0, false, 105, 0),
      mkObs(null, "target-parity-inversion", 1, "PASS", 1, 0, false, 104, 0),
      mkObs(null, "target-parity-inversion", 2, "PASS", 1, 0, false, 107, 0),
      mkObs("strong", "neutral-bitwise-equivalence", 1, "PASS", 2, 1, true, 114, 0),
      mkObs("strong", "neutral-bitwise-equivalence", 2, "PASS", 2, 1, true, 125, 0),
      mkObs("strong", "reference", 1, "PASS", 2, 1, true, 117, 0),
      mkObs("strong", "reference", 2, "PASS", 2, 1, true, 116, 0),
      mkObs("strong", "target-parity-inversion", 1, "ASSERTION_FAILURE", 2, 1, true, 121, 1),
      mkObs("strong", "target-parity-inversion", 2, "ASSERTION_FAILURE", 2, 1, true, 128, 1),
      mkObs("weak", "neutral-bitwise-equivalence", 1, "PASS", 2, 1, true, 123, 0),
      mkObs("weak", "neutral-bitwise-equivalence", 2, "PASS", 2, 1, true, 114, 0),
      mkObs("weak", "reference", 1, "PASS", 2, 1, true, 105, 0),
      mkObs("weak", "reference", 2, "PASS", 2, 1, true, 146, 0),
      mkObs("weak", "target-parity-inversion", 1, "PASS", 2, 1, true, 119, 0),
      mkObs("weak", "target-parity-inversion", 2, "PASS", 2, 1, true, 139, 0),
    ],
    decision: { status: "VERIFIED", selectedCandidateIds: ["strong"], reasonCodes: ["POLICY_SATISFIED"] },
    decisionDigest: "sha256:82d56f2505bff60033aeecc184f4ab841c30bc550a7e7ab0bf0c60bdf00c91f3",
    artifactDigest: "sha256:779745997f39bc5e09671e3267bf51f560dce08d3fe4d804a1b0ca0efad52489",
    adapter: { kind: "node-test" },
    isolation: { kind: "trusted-local", level: "UNSANDBOXED", acknowledgedUnsafeExecution: true },
    limitations: [
      "UNSANDBOXED trusted-local execution cannot safely contain hostile candidate code.",
      "Process-tree termination is best effort and depends on host operating-system facilities.",
    ],
  };
})();

const STR = {
  en: {
    vaultIntact: "VAULT INTACT · 4/4 SEALS VALID",
    vaultBroken: "TAMPERED · SEALS BROKEN",
    hackerLabel: "Hacker Controls:",
    hPromote: "Promote weak to VERIFIED",
    hTiming: "Change timing by +1 ms",
    hForge: "Forge fake ASSERTION_FAILURE",
    hRestore: "Restore authentic proof",
    tamperAlert: "FORGERY CAUGHT — Digest & deterministic replay mismatch!",
    sealValid: "VALID",
    sealBad: "TAMPERED",
    sSchema: "Schema",
    sDecision: "Decision Digest",
    sArtifact: "Artifact Digest",
    sSemantics: "Decision Semantics",
    expected: "Expected",
    computed: "Computed",
    manifestV: "Manifest",
    replayedV: "Replayed",
    matrixTitle: "3-Worlds Matrix",
    matrixHint: "Click any candidate or world cell to inspect gates & observations",
    candidate: "Candidate",
    kill: "Kill",
    worldREFERENCE: "Fixed code",
    worldTARGET: "Known bug",
    worldNEUTRAL: "Neutral control",
    controlRow: "Control baseline (no candidate)",
    selectedPill: "SELECTED",
    detected: "DETECTED",
    weakPlain: "Passed even when the bug was live!",
    opsPlain: "Operational error — never counted as a kill",
    unstablePlain: "Divergent attempts — flaky test",
    invalidPlain: "Failed on fixed code or neutral control",
    strongPlain: "Caught the bug cleanly; green everywhere else",
    caught: "Caught bug",
    missed: "Missed bug",
    falseAlarm: "False alarm",
    noCredit: "No credit",
    diverged: "Diverged",
    inspectorTitle: "Side-by-Side Bug ↔ Test Inspector",
    worldPane: "World & Fault Context",
    candPane: "Candidate Assessment",
    provenance: "Provenance",
    digest: "World Digest",
    gates: "6-Gate Deterministic Pipeline",
    obs: "Attempt Observations",
    selWorld: "Selected world",
    allWorlds: "All worlds",
    dropText: "Drop your own manifest.json here — 100% offline in your browser, zero network upload.",
    loadBtn: "Load manifest.json",
    sampleBtn: "Reset Sample",
    invalidJson: "Could not parse JSON manifest object.",
    nextAction: "Next action",
    explain: {
      POLICY_SATISFIED: ["Verified regression test.", "Green on fixed & neutral worlds; fails by attributed assertion on the known bug."],
      TARGET_STRENGTH_INSUFFICIENT: ["Weak oracle — missed the bug.", "Stayed green even with the bug active. Assert the exact faulty behavior."],
      NEUTRAL_NOT_GREEN: ["Brittle test — false alarm on neutral control.", "Assert observable outputs rather than internal implementation details."],
      REFERENCE_NOT_GREEN: ["Failed on fixed code.", "Fix test expectations so it passes reliably on the reference world."],
      OBSERVATIONS_DIVERGE: ["Flaky candidate.", "Repeated attempts disagreed. Remove randomness or timing assumptions."],
      CANDIDATE_EXECUTION_INCONCLUSIVE: ["Operational error (timeout / infra).", "Never credited as a kill. Remove infinite loops or check budgets."],
      CANDIDATE_DISCOVERY_INVALID: ["Discovery / attribution failure.", "Crashed or discovered no attributed candidate test."],
      CANDIDATE_EVIDENCE_INCOMPLETE: ["Incomplete evidence.", "Re-run verification to collect all required attempts."],
    },
  },
  fr: {
    vaultIntact: "COFFRE INTACT · 4/4 SCEAUX VALIDES",
    vaultBroken: "FALSIFIÉ · SCEAUX BRISÉS",
    hackerLabel: "Mode triche :",
    hPromote: "Promouvoir weak en VERIFIED",
    hTiming: "Décaler une durée de +1 ms",
    hForge: "Falsifier un ASSERTION_FAILURE",
    hRestore: "Restaurer la preuve authentique",
    tamperAlert: "TRICHE DÉTECTÉE — Empreintes SHA-256 et replay incohérents !",
    sealValid: "VALIDE",
    sealBad: "FALSIFIÉ",
    sSchema: "Schéma",
    sDecision: "Decision Digest",
    sArtifact: "Artifact Digest",
    sSemantics: "Sémantique",
    expected: "Attendu",
    computed: "Recalculé",
    manifestV: "Manifeste",
    replayedV: "Rejoué",
    matrixTitle: "Matrice des 3 mondes",
    matrixHint: "Clique sur un candidat ou une cellule pour inspecter ses gates et tentatives",
    candidate: "Candidat",
    kill: "Détection",
    worldREFERENCE: "Code corrigé",
    worldTARGET: "Bug connu",
    worldNEUTRAL: "Contrôle neutre",
    controlRow: "Témoin de contrôle (sans candidat)",
    selectedPill: "RETENU",
    detected: "DÉTECTÉ",
    weakPlain: "A réussi même avec le bug actif !",
    opsPlain: "Erreur opérationnelle — jamais comptée comme détection",
    unstablePlain: "Tentatives divergentes — test instable",
    invalidPlain: "Échec sur le code corrigé ou le contrôle neutre",
    strongPlain: "Attrape le bug proprement ; vert partout ailleurs",
    caught: "Bug attrapé",
    missed: "Bug manqué",
    falseAlarm: "Fausse alerte",
    noCredit: "Non crédité",
    diverged: "Divergence",
    inspectorTitle: "Inspecteur côte à côte Bug ↔ Test",
    worldPane: "Contexte du monde & défaut",
    candPane: "Évaluation du candidat",
    provenance: "Provenance",
    digest: "Empreinte du monde",
    gates: "Pipeline déterministe à 6 gates",
    obs: "Observations par tentative",
    selWorld: "Monde sélectionné",
    allWorlds: "Tous les mondes",
    dropText: "Dépose ton propre manifest.json ici — 100 % hors ligne dans ton navigateur, zéro envoi réseau.",
    loadBtn: "Charger manifest.json",
    sampleBtn: "Réinitialiser l'exemple",
    invalidJson: "Impossible de lire cet objet JSON de manifeste.",
    nextAction: "Action recommandée",
    explain: {
      POLICY_SATISFIED: ["Test de régression vérifié.", "Vert sur le code corrigé et le contrôle neutre ; échoue par assertion attribuée sur le bug."],
      TARGET_STRENGTH_INSUFFICIENT: ["Oracle faible — bug manqué.", "Est resté vert malgré le bug actif. Renforce l'assertion sur le comportement fautif."],
      NEUTRAL_NOT_GREEN: ["Test fragile — fausse alerte sur le contrôle neutre.", "Teste le comportement observable plutôt que l'implémentation interne."],
      REFERENCE_NOT_GREEN: ["Échec sur le code corrigé.", "Corrige les attentes du test pour qu'il passe sur la référence."],
      OBSERVATIONS_DIVERGE: ["Candidat instable.", "Les tentatives divergent. Supprime le hasard ou les dépendances temporelles."],
      CANDIDATE_EXECUTION_INCONCLUSIVE: ["Erreur opérationnelle (timeout / infra).", "Jamais comptée comme détection. Vérifie les boucles infinies et budgets."],
      CANDIDATE_DISCOVERY_INVALID: ["Échec de découverte / attribution.", "Plantage ou aucun test candidat attribué."],
      CANDIDATE_EVIDENCE_INCOMPLETE: ["Preuve incomplète.", "Relance la campagne pour collecter toutes les tentatives."],
    },
  },
};

function compareOrdinal(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function canonicalize(val) {
  if (val === null) return "null";
  const t = typeof val;
  if (t === "boolean") return val ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(val)) throw new TypeError("Canonical JSON requires finite numbers");
    return Object.is(val, -0) ? "0" : String(val);
  }
  if (t === "string") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalize).join(",") + "]";
  if (t === "object") {
    const keys = Object.keys(val).sort(compareOrdinal);
    const out = [];
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (val[k] === undefined) throw new TypeError("undefined in canonical JSON");
      out.push(JSON.stringify(k) + ":" + canonicalize(val[k]));
    }
    return "{" + out.join(",") + "}";
  }
  throw new TypeError("Unsupported canonical value");
}

function sha256PureHex(bytes) {
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
  ];
  let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
  const len = bytes.length;
  const paddedLen = (len + 9 + 63) & ~63;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(len / 0x20000000), false);
  view.setUint32(paddedLen - 4, (len << 3) >>> 0, false);
  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i-15]>>>7)|(w[i-15]<<25))^((w[i-15]>>>18)|(w[i-15]<<14))^(w[i-15]>>>3);
      const s1 = ((w[i-2]>>>17)|(w[i-2]<<15))^((w[i-2]>>>19)|(w[i-2]<<13))^(w[i-2]>>>10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7));
      const ch = (e & f) ^ ((~e) & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
    }
    h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
    h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
  }
  return [h0,h1,h2,h3,h4,h5,h6,h7].map((x) => x.toString(16).padStart(8, "0")).join("");
}

async function sha256Text(str) {
  const bytes = new TextEncoder().encode(str);
  if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function") {
    try {
      const digest = await crypto.subtle.digest("SHA-256", bytes);
      return {
        hash: "sha256:" + Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join(""),
        engine: "WebCrypto SHA-256",
      };
    } catch {
      // Fall back to pure-JS SHA-256
    }
  }
  return { hash: "sha256:" + sha256PureHex(bytes), engine: "Pure-JS SHA-256" };
}

const VALID_SCHEMAS = new Set(["1.0.0", "2.0.0", "3.0.0", "4.0.0", "5.0.0"]);
const VALID_OUTCOMES = new Set(["PASS","ASSERTION_FAILURE","COLLECTION_FAILURE","COMPILE_FAILURE","PROCESS_CRASH","TIMEOUT","INFRA_ERROR","NO_TEST_DISCOVERED"]);
const OPS_OUTCOMES = new Set(["TIMEOUT","PROCESS_CRASH","COMPILE_FAILURE","COLLECTION_FAILURE","INFRA_ERROR","NO_TEST_DISCOVERED","SYNTAX_ERROR","COLLECTION_ERROR"]);
const SHA_RE = /^sha256:[0-9a-f]{64}$/;

function compareObs(l, r) {
  const c = compareOrdinal(typeof l?.candidateId === "string" ? l.candidateId : "", typeof r?.candidateId === "string" ? r.candidateId : "");
  if (c !== 0) return c;
  const w = compareOrdinal(String(l?.worldId ?? ""), String(r?.worldId ?? ""));
  if (w !== 0) return w;
  const a = (Number(l?.attempt) || 0) - (Number(r?.attempt) || 0);
  if (a !== 0) return a;
  return compareOrdinal(String(l?.runId ?? ""), String(r?.runId ?? ""));
}

function checkSchema(m) {
  if (!m || typeof m !== "object" || Array.isArray(m)) return { ok: false, reason: "Manifest must be a JSON object" };
  if (!VALID_SCHEMAS.has(m.schemaVersion)) return { ok: false, reason: "Unsupported schemaVersion" };
  if (!SHA_RE.test(String(m.repositoryDigest || ""))) return { ok: false, reason: "Invalid repositoryDigest" };
  if (!m.evidenceContext || typeof m.evidenceContext !== "object") return { ok: false, reason: "Missing evidenceContext" };
  if (!m.policy || typeof m.policy !== "object") return { ok: false, reason: "Missing policy" };
  if (!Array.isArray(m.worlds) || !m.worlds.length) return { ok: false, reason: "Missing worlds[]" };
  if (!Array.isArray(m.candidates) || !m.candidates.length) return { ok: false, reason: "Missing candidates[]" };
  if (!Array.isArray(m.observations)) return { ok: false, reason: "Missing observations[]" };
  if (!m.decision || typeof m.decision !== "object") return { ok: false, reason: "Missing decision" };
  if (!SHA_RE.test(String(m.decisionDigest || ""))) return { ok: false, reason: "Invalid decisionDigest" };
  if (!SHA_RE.test(String(m.artifactDigest || ""))) return { ok: false, reason: "Invalid artifactDigest" };
  const kinds = new Set(m.worlds.filter((w) => w && w.required).map((w) => w.kind));
  if (!kinds.has("REFERENCE") || !kinds.has("TARGET") || !kinds.has("NEUTRAL")) {
    return { ok: false, reason: "Missing required REFERENCE/TARGET/NEUTRAL worlds" };
  }
  for (const o of m.observations) {
    if (!o || !VALID_OUTCOMES.has(o.outcome)) return { ok: false, reason: "Invalid outcome: " + String(o?.outcome) };
  }
  return { ok: true, reason: `Schema v${m.schemaVersion} · ${(m.observations || []).length} observations` };
}

function decisionProjection(m) {
  const worlds = [...m.worlds].sort((a, b) => compareOrdinal(a.id, b.id));
  const candidates = [...m.candidates].sort((a, b) => compareOrdinal(a.id, b.id));
  const observations = [...m.observations].sort(compareObs).map((o) => {
    const c = { ...o };
    delete c.durationMs; delete c.exitCode; delete c.stdoutDigest; delete c.stderrDigest;
    return c;
  });
  return {
    schemaVersion: m.schemaVersion,
    repositoryDigest: m.repositoryDigest,
    evidenceContext: m.evidenceContext,
    policy: m.policy,
    worlds,
    candidates,
    observations,
    decision: m.decision,
  };
}

function replaySemantics(m) {
  try {
    const reqAtt = m.policy.requiredAttempts;
    const worlds = [...m.worlds].sort((a, b) => compareOrdinal(a.id, b.id));
    const candidates = [...m.candidates].sort((a, b) => compareOrdinal(a.id, b.id));
    const obs = [...m.observations].sort(compareObs);
    const runsFor = (cid, wid) => obs.filter((o) => o.candidateId === cid && o.worldId === wid);
    const isComplete = (runs) => {
      if (runs.length !== reqAtt) return false;
      const s = new Set(runs.map((r) => r.attempt));
      if (s.size !== reqAtt) return false;
      for (let i = 1; i <= reqAtt; i++) if (!s.has(i)) return false;
      return true;
    };
    const isStable = (runs) => isComplete(runs) && runs.every((r) => r.outcome === runs[0].outcome);
    const isInc = (out) => out === "TIMEOUT" || out === "INFRA_ERROR";
    const sortedIds = (runs) => runs.map((r) => r.runId).sort(compareOrdinal);
    const notRun = (name) => ({ name, status: "NOT_RUN", evidenceRunIds: [], reasonCodes: ["PREREQUISITE_GATE_FAILED"] });

    const controlsOk = worlds.every((w) => {
      const r = runsFor(null, w.id);
      return isStable(r) && r.every((x) => x.outcome === "PASS" && x.candidateTestsDiscovered === 0 && !x.attributed);
    });
    const allTargets = worlds.filter((w) => w.kind === "TARGET");
    const totalWeight = allTargets.reduce((acc, w) => acc + w.weight, 0);

    const assessed = candidates.map((cand) => {
      const wr = worlds.map((w) => [w, runsFor(cand.id, w.id)]);
      const allRuns = wr.flatMap(([, r]) => r).sort(compareObs);
      const gates = [];
      const complete = wr.every(([, r]) => isComplete(r));
      gates.push({ name: "COMPLETENESS", status: complete ? "PASSED" : "FAILED", evidenceRunIds: sortedIds(allRuns), reasonCodes: complete ? [] : ["CANDIDATE_EVIDENCE_INCOMPLETE"] });
      if (!complete) {
        ["STABILITY", "DISCOVERY", "REFERENCE", "NEUTRAL", "TARGET_STRENGTH"].forEach((n) => gates.push(notRun(n)));
        return { id: cand.id, digest: cand.digest, sizeBytes: cand.sizeBytes, status: "INCONCLUSIVE", killedTargetIds: [], targetWeightKilled: 0, gates, reasonCodes: ["CANDIDATE_EVIDENCE_INCOMPLETE"] };
      }
      const stable = wr.every(([, r]) => isStable(r));
      gates.push({ name: "STABILITY", status: stable ? "PASSED" : "FAILED", evidenceRunIds: sortedIds(allRuns), reasonCodes: stable ? [] : ["OBSERVATIONS_DIVERGE"] });
      if (!stable) {
        ["DISCOVERY", "REFERENCE", "NEUTRAL", "TARGET_STRENGTH"].forEach((n) => gates.push(notRun(n)));
        return { id: cand.id, digest: cand.digest, sizeBytes: cand.sizeBytes, status: "UNSTABLE", killedTargetIds: [], targetWeightKilled: 0, gates, reasonCodes: ["OBSERVATIONS_DIVERGE"] };
      }
      const undisc = allRuns.filter((r) => !(r.candidateTestsDiscovered >= 1 && r.attributed));
      const discOk = undisc.length === 0;
      const discInc = !discOk && undisc.every((r) => isInc(r.outcome));
      const discReason = discInc ? "CANDIDATE_EXECUTION_INCONCLUSIVE" : "CANDIDATE_DISCOVERY_INVALID";
      gates.push({ name: "DISCOVERY", status: discOk ? "PASSED" : "FAILED", evidenceRunIds: sortedIds(allRuns), reasonCodes: discOk ? [] : [discReason] });
      if (!discOk) {
        ["REFERENCE", "NEUTRAL", "TARGET_STRENGTH"].forEach((n) => gates.push(notRun(n)));
        return { id: cand.id, digest: cand.digest, sizeBytes: cand.sizeBytes, status: discInc ? "INCONCLUSIVE" : "INVALID", killedTargetIds: [], targetWeightKilled: 0, gates, reasonCodes: [discReason] };
      }
      const refRuns = wr.filter(([w]) => w.kind === "REFERENCE").flatMap(([, r]) => r);
      const refOk = refRuns.every((r) => r.outcome === "PASS");
      gates.push({ name: "REFERENCE", status: refOk ? "PASSED" : "FAILED", evidenceRunIds: sortedIds(refRuns), reasonCodes: refOk ? [] : ["REFERENCE_NOT_GREEN"] });

      const neuRuns = wr.filter(([w]) => w.kind === "NEUTRAL").flatMap(([, r]) => r);
      const neuOk = neuRuns.every((r) => r.outcome === "PASS");
      gates.push({ name: "NEUTRAL", status: neuOk ? "PASSED" : "FAILED", evidenceRunIds: sortedIds(neuRuns), reasonCodes: neuOk ? [] : ["NEUTRAL_NOT_GREEN"] });

      const killedWorlds = wr.filter(([w, r]) => w.kind === "TARGET" && r.every((x) => x.attributed && x.outcome === "ASSERTION_FAILURE")).map(([w]) => w);
      const killedIds = killedWorlds.map((w) => w.id).sort(compareOrdinal);
      const weightKilled = killedWorlds.reduce((a, w) => a + w.weight, 0);
      const reqKilled = allTargets.filter((w) => w.required).every((w) => killedIds.includes(w.id));
      const threshMet = totalWeight > 0 && weightKilled * 1000 >= totalWeight * m.policy.minimumTargetWeightPermille;
      const targetOk = reqKilled && threshMet;
      const tgtRuns = wr.filter(([w]) => w.kind === "TARGET").flatMap(([, r]) => r);
      const tgtInc = tgtRuns.some((r) => isInc(r.outcome));
      gates.push({ name: "TARGET_STRENGTH", status: targetOk ? "PASSED" : "FAILED", evidenceRunIds: sortedIds(tgtRuns), reasonCodes: targetOk ? [] : [tgtInc ? "CANDIDATE_EXECUTION_INCONCLUSIVE" : "TARGET_STRENGTH_INSUFFICIENT"] });

      const execInc = allRuns.some((r) => isInc(r.outcome));
      const status = execInc ? "INCONCLUSIVE" : !refOk || !neuOk ? "INVALID" : targetOk ? "ELIGIBLE" : "WEAK_ORACLE";
      const reasonCodes = execInc ? ["CANDIDATE_EXECUTION_INCONCLUSIVE"] : !refOk ? ["REFERENCE_NOT_GREEN"] : !neuOk ? ["NEUTRAL_NOT_GREEN"] : targetOk ? ["POLICY_SATISFIED"] : ["TARGET_STRENGTH_INSUFFICIENT"];
      return { id: cand.id, digest: cand.digest, sizeBytes: cand.sizeBytes, status, killedTargetIds: killedIds, targetWeightKilled: weightKilled, gates, reasonCodes };
    });

    const selected = [];
    if (controlsOk && m.policy.maximumSelectedCandidates > 0) {
      const rem = assessed.filter((a) => a.status === "ELIGIBLE").map((a) => ({ ...a }));
      const cov = new Set();
      while (selected.length < m.policy.maximumSelectedCandidates && rem.length > 0) {
        rem.sort((l, r) => {
          const lm = l.killedTargetIds.filter((id) => !cov.has(id)).length;
          const rm = r.killedTargetIds.filter((id) => !cov.has(id)).length;
          if (rm !== lm) return rm - lm;
          if (l.sizeBytes !== r.sizeBytes) return l.sizeBytes - r.sizeBytes;
          const d = compareOrdinal(l.digest, r.digest);
          return d !== 0 ? d : compareOrdinal(l.id, r.id);
        });
        const best = rem.shift();
        if (best.killedTargetIds.every((id) => cov.has(id))) break;
        selected.push(best.id);
        best.killedTargetIds.forEach((id) => cov.add(id));
      }
    }
    const hasInc = assessed.some((c) => c.status === "UNSTABLE" || c.status === "INCONCLUSIVE");
    const status = !controlsOk ? "INCONCLUSIVE" : selected.length > 0 ? "VERIFIED" : hasInc ? "INCONCLUSIVE" : "REJECTED";
    const reasonCodes = !controlsOk ? ["CONTROL_EVIDENCE_INVALID"] : selected.length > 0 ? ["POLICY_SATISFIED"] : hasInc ? ["CANDIDATE_EVIDENCE_INCONCLUSIVE"] : ["NO_ELIGIBLE_CANDIDATE"];
    const replayedDecision = { status, selectedCandidateIds: selected, reasonCodes };

    const normCand = (list) =>
      [...list]
        .map((c) => ({
          id: c.id, digest: c.digest, sizeBytes: c.sizeBytes, status: c.status,
          killedTargetIds: c.killedTargetIds, targetWeightKilled: c.targetWeightKilled,
          gates: c.gates, reasonCodes: c.reasonCodes,
        }))
        .sort((a, b) => compareOrdinal(a.id, b.id));

    return {
      ok: canonicalize({ candidates: assessed, decision: replayedDecision }) === canonicalize({ candidates: normCand(m.candidates), decision: m.decision }),
      replayedDecision,
    };
  } catch (e) {
    return { ok: false, replayedDecision: { status: "ENGINE_ERROR", selectedCandidateIds: [], reasonCodes: [String(e)] } };
  }
}

export async function verifyAllRails(m) {
  const schema = checkSchema(m);
  let dec = { ok: false, recorded: m?.decisionDigest || "—", computed: "—", engine: "" };
  let art = { ok: false, recorded: m?.artifactDigest || "—", computed: "—", engine: "" };
  try {
    const dRes = await sha256Text(canonicalize(decisionProjection(m)));
    dec = { ok: dRes.hash === m.decisionDigest, recorded: m.decisionDigest || "—", computed: dRes.hash, engine: dRes.engine };
  } catch {}
  try {
    const copy = { ...m };
    delete copy.artifactDigest;
    const aRes = await sha256Text(canonicalize(copy));
    art = { ok: aRes.hash === m.artifactDigest, recorded: m.artifactDigest || "—", computed: aRes.hash, engine: aRes.engine };
  } catch {}
  const sem = schema.ok ? replaySemantics(m) : { ok: false, replayedDecision: null };
  return {
    valid: schema.ok && dec.ok && art.ok && sem.ok,
    schema,
    decisionDigest: dec,
    artifactDigest: art,
    semantics: sem,
    cryptoEngine: dec.engine || art.engine || "Pure-JS SHA-256",
  };
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const shortHash = (h) => (typeof h === "string" && h.length > 26 ? `${h.slice(0, 19)}…${h.slice(-8)}` : String(h ?? "—"));
const clone = (v) => JSON.parse(JSON.stringify(v));

const SHIELD_OK_SVG = `<svg class="shield-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`;
const SHIELD_BAD_SVG = `<svg class="shield-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>`;

function orderedWorlds(m) {
  const rank = { REFERENCE: 0, TARGET: 1, NEUTRAL: 2 };
  return [...(m.worlds || [])].sort((a, b) => (rank[a.kind] ?? 9) - (rank[b.kind] ?? 9) || compareOrdinal(a.id, b.id));
}

export function initProofExplorer(mount, options = {}) {
  if (!mount) return null;
  const state = {
    lang: options.getLang ? options.getLang() : "en",
    original: null,
    working: null,
    sourceLabel: "examples/node-test (bundled)",
    downloadUrl: null,
    tamperLog: [],
    selectedCandId: null,
    selectedWorldId: null,
    obsScope: "world",
    rails: null,
    errorMsg: "",
  };
  const t = (k) => (STR[state.lang] && STR[state.lang][k]) || STR.en[k] || k;

  async function loadManifest(obj, sourceLabel, downloadUrl) {
    state.original = clone(obj);
    state.working = clone(obj);
    state.sourceLabel = sourceLabel || "local manifest.json";
    if (downloadUrl !== undefined) state.downloadUrl = downloadUrl;
    state.tamperLog = [];
    state.errorMsg = "";
    const ws = orderedWorlds(obj);
    state.selectedCandId = obj.candidates?.[0]?.id ?? null;
    state.selectedWorldId = (ws.find((w) => w.kind === "TARGET") || ws[0])?.id ?? null;
    await recompute();
  }

  async function recompute() {
    if (state.working) state.rails = await verifyAllRails(state.working);
    render();
  }

  function hack(mode) {
    if (!state.working) return;
    const m = state.working;
    if (mode === "promoteWeak") {
      const weak = (m.candidates || []).find((c) => c.status !== "ELIGIBLE") || m.candidates?.[m.candidates.length - 1];
      if (weak) {
        weak.status = "ELIGIBLE";
        if (!m.decision.selectedCandidateIds.includes(weak.id)) {
          m.decision.selectedCandidateIds = [...m.decision.selectedCandidateIds, weak.id];
        }
        m.decision.status = "VERIFIED";
        state.tamperLog.push(`promoted "${weak.id}" → VERIFIED`);
      }
    } else if (mode === "timing") {
      const obs = (m.observations || []).find((o) => typeof o.durationMs === "number") || m.observations?.[0];
      if (obs) {
        obs.durationMs = (typeof obs.durationMs === "number" ? obs.durationMs : 100) + 1;
        state.tamperLog.push(`${obs.runId}.durationMs → ${obs.durationMs}ms`);
      }
    } else if (mode === "forgeAssert") {
      const tgt = new Set((m.worlds || []).filter((w) => w.kind === "TARGET").map((w) => w.id));
      const weakObs = (m.observations || []).filter((o) => o.candidateId === "weak" && tgt.has(o.worldId));
      if (weakObs.length) {
        weakObs.forEach((o) => { o.outcome = "ASSERTION_FAILURE"; });
        state.tamperLog.push(`weak@TARGET: PASS → ASSERTION_FAILURE`);
      } else {
        const obs = (m.observations || []).find((o) => o.candidateId !== null && tgt.has(o.worldId)) || m.observations?.[0];
        if (obs) {
          const prev = obs.outcome;
          obs.outcome = prev === "PASS" ? "ASSERTION_FAILURE" : "PASS";
          state.tamperLog.push(`${obs.runId}: ${prev} → ${obs.outcome}`);
        }
      }
    }
    recompute();
  }

  function restore() {
    if (!state.original) return;
    state.working = clone(state.original);
    state.tamperLog = [];
    recompute();
  }

  function summarizeCell(world, runs) {
    const req = state.working?.policy?.requiredAttempts || runs.length || 1;
    if (!runs.length) return { cls: "px-cell--ops", tally: `0/${req}`, note: t("noCredit"), dots: [] };
    const counts = {};
    let dSum = 0, dCnt = 0;
    for (const r of runs) {
      counts[r.outcome] = (counts[r.outcome] || 0) + 1;
      if (typeof r.durationMs === "number") { dSum += r.durationMs; dCnt++; }
    }
    const outs = Object.keys(counts);
    const avg = dCnt ? `${Math.round(dSum / dCnt)}ms` : "";
    const dots = runs.map((r) => (r.outcome === "PASS" ? "pass" : r.outcome === "ASSERTION_FAILURE" ? "fail" : "void"));
    if (outs.length > 1) return { cls: "px-cell--ops", tally: outs.map((o) => `${counts[o]} ${o}`).join(" · "), note: t("diverged"), avg, dots };
    const out = outs[0];
    const tally = `${runs.length}/${req} ${out}`;
    if (OPS_OUTCOMES.has(out)) return { cls: "px-cell--ops", tally, note: t("noCredit"), avg, dots };
    if (world.kind === "TARGET") {
      if (out === "ASSERTION_FAILURE" && runs.every((r) => r.attributed)) return { cls: "px-cell--ok", tally, note: t("caught"), avg, dots };
      if (out === "PASS") return { cls: "px-cell--warn", tally, note: t("missed"), avg, dots };
      return { cls: "px-cell--ops", tally, note: t("noCredit"), avg, dots };
    }
    if (out === "PASS") return { cls: "px-cell--ok", tally, note: "", avg, dots };
    return { cls: "px-cell--bad", tally, note: world.kind === "NEUTRAL" ? t("falseAlarm") : "Failed", avg, dots };
  }

  function candBadge(c, selIds, runs) {
    if (selIds.includes(c.id)) return { cls: "pill--emerald", label: t("selectedPill"), plain: t("strongPlain") };
    if (c.status === "ELIGIBLE") return { cls: "pill--emerald", label: t("detected"), plain: t("strongPlain") };
    if (c.status === "WEAK_ORACLE") return { cls: "pill--amber", label: "WEAK_ORACLE", plain: t("weakPlain") };
    if (runs.some((r) => OPS_OUTCOMES.has(r.outcome)) || c.status === "INCONCLUSIVE") return { cls: "pill--slate", label: c.status, plain: t("opsPlain") };
    if (c.status === "UNSTABLE") return { cls: "pill--violet", label: "UNSTABLE", plain: t("unstablePlain") };
    return { cls: "pill--crimson", label: c.status || "INVALID", plain: t("invalidPlain") };
  }

  async function handleFile(file) {
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not object");
      await loadManifest(parsed, file.name, null);
    } catch {
      state.errorMsg = t("invalidJson");
      render();
    }
  }

  function render() {
    const m = state.working;
    const r = state.rails;
    if (!m || !r) return;
    const ws = orderedWorlds(m);
    const selIds = m.decision?.selectedCandidateIds || [];
    const totalWeight = ws.filter((w) => w.kind === "TARGET").reduce((a, w) => a + (w.weight || 0), 0);
    const ctxW = new Map((m.evidenceContext?.worlds || []).map((w) => [w.id, w]));
    const selCand = (m.candidates || []).find((c) => c.id === state.selectedCandId) || m.candidates?.[0];
    const selWorld = ws.find((w) => w.id === state.selectedWorldId) || ws[0];
    const broken = state.tamperLog.length > 0 || !r.valid;

    const headCols = ws.map((w) => {
      const ctx = ctxW.get(w.id);
      return `<th>
        <span class="px-wkind px-wkind--${esc(w.kind)}">${esc(w.kind)} · ${esc(t("world" + w.kind))}</span>
        <span class="px-wid">${esc(w.id)}</span>
        <span class="px-wprov">${esc(ctx?.provenance || "")}</span>
      </th>`;
    }).join("");

    const rows = (m.candidates || []).map((c) => {
      const cRuns = (m.observations || []).filter((o) => o.candidateId === c.id);
      const b = candBadge(c, selIds, cRuns);
      const pm = totalWeight > 0 ? Math.round(((c.targetWeightKilled || 0) * 1000) / totalWeight) : 0;
      const cells = ws.map((w) => {
        const s = summarizeCell(w, cRuns.filter((o) => o.worldId === w.id));
        const active = selCand?.id === c.id && selWorld?.id === w.id ? "is-active" : "";
        return `<td data-px-cand="${esc(c.id)}" data-px-world="${esc(w.id)}">
          <div class="px-cell ${s.cls} ${active}">
            <div class="px-cell__top">
              <span class="px-dots">${s.dots.map((d) => `<i data-o="${d}"></i>`).join("")}</span>
              <span class="px-cell__tally">${esc(s.tally)}</span>
            </div>
            <div class="px-cell__sub"><span>${esc(s.note)}</span><span>${esc(s.avg || "")}</span></div>
          </div>
        </td>`;
      }).join("");
      return `<tr class="${selCand?.id === c.id ? "is-row-active" : ""}" data-px-cand="${esc(c.id)}">
        <td>
          <div class="px-cand">
            <div class="px-cand__top"><strong>${esc(c.id)}</strong> <span class="pill ${b.cls}">${esc(b.label)}</span></div>
            <div class="px-cand__plain">${esc(b.plain)}</div>
            <div class="px-cand__meta">${esc(c.sizeBytes ?? 0)} B · ${esc(shortHash(c.digest))}</div>
          </div>
        </td>
        ${cells}
        <td class="mono"><strong>${(c.killedTargetIds || []).length}/${ws.filter((w) => w.kind === "TARGET").length}</strong><div style="font-size:11px;color:var(--ink-3)">${pm}‰</div></td>
      </tr>`;
    }).join("");

    const ctrlCells = ws.map((w) => {
      const s = summarizeCell({ ...w, kind: "REFERENCE" }, (m.observations || []).filter((o) => o.candidateId === null && o.worldId === w.id));
      return `<td><div class="px-cell ${s.cls}" style="opacity:.82">
        <div class="px-cell__top"><span class="px-dots">${s.dots.map((d) => `<i data-o="${d}"></i>`).join("")}</span><span class="px-cell__tally">${esc(s.tally)}</span></div>
        <div class="px-cell__sub"><span>control</span><span>${esc(s.avg || "")}</span></div>
      </div></td>`;
    }).join("");

    let inspectorHtml = "";
    if (selCand && selWorld) {
      const cw = ctxW.get(selWorld.id);
      const cObs = (m.observations || []).filter((o) => o.candidateId === selCand.id && (state.obsScope === "all" || o.worldId === selWorld.id));
      const rc = selCand.reasonCodes?.[0] || "POLICY_SATISFIED";
      const ex = (STR[state.lang].explain[rc]) || STR.en.explain[rc] || [rc, ""];

      inspectorHtml = `
        <div class="sub-card">
          <div class="sub-card__hd">
            <span class="sub-card__title">${esc(t("inspectorTitle"))}</span>
            <div class="scenario-pills">
              ${ws.map((w) => `<button type="button" class="scenario-pill" aria-pressed="${w.id === selWorld.id}" data-px-world="${esc(w.id)}">${esc(w.kind)}: ${esc(w.id)}</button>`).join("")}
            </div>
          </div>
          <div class="px-split">
            <div class="px-pane">
              <div class="px-pane__hd"><span>${esc(t("worldPane"))}</span><span class="px-wkind px-wkind--${esc(selWorld.kind)}">${esc(selWorld.kind)}</span></div>
              <dl class="px-kv">
                <div><dt>ID</dt><dd>${esc(selWorld.id)}</dd></div>
                <div><dt>${esc(t("provenance"))}</dt><dd>${esc(cw?.provenance || "—")}</dd></div>
                <div><dt>${esc(t("digest"))}</dt><dd title="${esc(cw?.digest || "")}">${esc(shortHash(cw?.digest))}</dd></div>
              </dl>
              ${Array.isArray(selWorld.files) && selWorld.files.length
                ? selWorld.files.map((f) => `<div class="code-panel"><div class="code-panel__hd">${esc(f.path)}</div><pre><code>${esc(f.content)}</code></pre></div>`).join("")
                : ""}
            </div>
            <div class="px-pane">
              <div class="px-pane__hd">
                <span>${esc(t("candPane"))}: <code>${esc(selCand.id)}</code></span>
                <span class="pill ${selIds.includes(selCand.id) ? "pill--emerald" : selCand.status === "WEAK_ORACLE" ? "pill--amber" : "pill--slate"}">${esc(selCand.status)}</span>
              </div>
              <div class="px-explain"><strong>${esc(ex[0])}</strong><span>${esc(t("nextAction"))}: ${esc(ex[1])}</span></div>
              <div class="px-gates">
                ${(selCand.gates || []).map((g) => `<div class="px-gate px-gate--${esc(g.status)}"><strong>${esc(g.name)}</strong><span>${esc(g.status)}${g.reasonCodes?.length ? " · " + esc(g.reasonCodes[0]) : ""}</span></div>`).join("")}
              </div>
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
                <span class="sub-card__title">${esc(t("obs"))}</span>
                <div class="seg">
                  <button type="button" data-px-scope="world" aria-pressed="${state.obsScope === "world"}">${esc(t("selWorld"))}</button>
                  <button type="button" data-px-scope="all" aria-pressed="${state.obsScope === "all"}">${esc(t("allWorlds"))}</button>
                </div>
              </div>
              <div class="px-obs-wrap">
                <table class="px-obs">
                  <thead><tr><th>World</th><th>#</th><th>Outcome</th><th>Exit</th><th>ms</th><th>Attr</th><th>Tests</th></tr></thead>
                  <tbody>${cObs.map((o) => `<tr>
                    <td>${esc(o.worldId)}</td><td>${esc(o.attempt)}</td>
                    <td><code>${esc(o.outcome)}</code></td><td>${esc(o.exitCode ?? "—")}</td>
                    <td>${esc(o.durationMs ?? "—")}</td><td>${o.attributed ? "✓" : "✗"}</td>
                    <td>${esc(o.candidateTestsDiscovered)}/${esc(o.testsDiscovered)}</td>
                  </tr>`).join("")}</tbody>
                </table>
              </div>
            </div>
          </div>
        </div>`;
    }

    mount.innerHTML = `
      <div class="vault-shell" data-px-dropzone>
        <div class="vault-top">
          <div class="vault-top__left">
            <span class="pill ${r.valid ? "pill--emerald" : "pill--crimson"}">${esc(r.valid ? t("vaultIntact") : t("vaultBroken"))}</span>
            <span class="pill pill--slate">${esc(m.decision?.status || "UNKNOWN")}</span>
            <span class="mono" style="font-size:12px;color:var(--ink-3)">${esc(state.sourceLabel)} · ${esc(r.cryptoEngine)}</span>
          </div>
          <div class="vault-top__right">
            ${state.downloadUrl ? `<a class="btn btn--sm" href="${esc(state.downloadUrl)}" download="manifest.json">↓ manifest.json</a>` : ""}
            <button type="button" class="btn btn--sm" id="px-btn-sample">${esc(t("sampleBtn"))}</button>
          </div>
        </div>

        <div class="hacker-bar">
          <span class="hacker-bar__label">${esc(t("hackerLabel"))}</span>
          <button type="button" class="btn btn--sm btn--crimson" data-px-hack="promoteWeak">🕵️ ${esc(t("hPromote"))}</button>
          <button type="button" class="btn btn--sm" data-px-hack="timing">⏱️ ${esc(t("hTiming"))}</button>
          <button type="button" class="btn btn--sm" data-px-hack="forgeAssert">🎭 ${esc(t("hForge"))}</button>
          <button type="button" class="btn btn--sm btn--emerald" id="px-restore" ${state.tamperLog.length ? "" : "disabled"}>↩️ ${esc(t("hRestore"))}</button>
        </div>

        ${state.errorMsg ? `<div class="tamper-alert" role="alert">${esc(state.errorMsg)}</div>` : ""}
        ${broken ? `<div class="tamper-alert" role="alert">
          <span>🚨 ${esc(t("tamperAlert"))} ${state.tamperLog.length ? `<code>[${esc(state.tamperLog[state.tamperLog.length - 1])}]</code>` : ""}</span>
          ${state.tamperLog.length ? `<button type="button" class="btn btn--sm btn--emerald" id="px-restore-alert">↩️ ${esc(t("hRestore"))}</button>` : ""}
        </div>` : ""}

        <div class="shields-grid">
          <div class="shield-card ${r.schema.ok ? "" : "is-bad"}">
            <div class="shield-card__hd">
              <span class="shield-card__title">${r.schema.ok ? SHIELD_OK_SVG : SHIELD_BAD_SVG} ${esc(t("sSchema"))}</span>
              <span class="pill ${r.schema.ok ? "pill--emerald" : "pill--crimson"}">${esc(r.schema.ok ? t("sealValid") : t("sealBad"))}</span>
            </div>
            <div class="hash-diff"><span class="${r.schema.ok ? "is-ok" : "is-bad"}">${esc(r.schema.reason)}</span></div>
          </div>

          <div class="shield-card ${r.decisionDigest.ok ? "" : "is-bad"}">
            <div class="shield-card__hd">
              <span class="shield-card__title">${r.decisionDigest.ok ? SHIELD_OK_SVG : SHIELD_BAD_SVG} ${esc(t("sDecision"))}</span>
              <span class="pill ${r.decisionDigest.ok ? "pill--emerald" : "pill--crimson"}">${esc(r.decisionDigest.ok ? t("sealValid") : t("sealBad"))}</span>
            </div>
            <div class="hash-diff">
              <div><strong>${esc(t("expected"))}:</strong> ${esc(shortHash(r.decisionDigest.recorded))}</div>
              <div class="${r.decisionDigest.ok ? "is-ok" : "is-bad"}"><strong>${esc(t("computed"))}:</strong> ${esc(shortHash(r.decisionDigest.computed))}</div>
            </div>
          </div>

          <div class="shield-card ${r.artifactDigest.ok ? "" : "is-bad"}">
            <div class="shield-card__hd">
              <span class="shield-card__title">${r.artifactDigest.ok ? SHIELD_OK_SVG : SHIELD_BAD_SVG} ${esc(t("sArtifact"))}</span>
              <span class="pill ${r.artifactDigest.ok ? "pill--emerald" : "pill--crimson"}">${esc(r.artifactDigest.ok ? t("sealValid") : t("sealBad"))}</span>
            </div>
            <div class="hash-diff">
              <div><strong>${esc(t("expected"))}:</strong> ${esc(shortHash(r.artifactDigest.recorded))}</div>
              <div class="${r.artifactDigest.ok ? "is-ok" : "is-bad"}"><strong>${esc(t("computed"))}:</strong> ${esc(shortHash(r.artifactDigest.computed))}</div>
            </div>
          </div>

          <div class="shield-card ${r.semantics.ok ? "" : "is-bad"}">
            <div class="shield-card__hd">
              <span class="shield-card__title">${r.semantics.ok ? SHIELD_OK_SVG : SHIELD_BAD_SVG} ${esc(t("sSemantics"))}</span>
              <span class="pill ${r.semantics.ok ? "pill--emerald" : "pill--crimson"}">${esc(r.semantics.ok ? t("sealValid") : t("sealBad"))}</span>
            </div>
            <div class="hash-diff">
              <div><strong>${esc(t("manifestV"))}:</strong> ${esc(m.decision?.status)} [${esc((m.decision?.selectedCandidateIds || []).join(", "))}]</div>
              <div class="${r.semantics.ok ? "is-ok" : "is-bad"}"><strong>${esc(t("replayedV"))}:</strong> ${esc(r.semantics.replayedDecision?.status || "INVALID")} [${esc((r.semantics.replayedDecision?.selectedCandidateIds || []).join(", "))}]</div>
            </div>
          </div>
        </div>

        <div class="sub-card">
          <div class="sub-card__hd">
            <span class="sub-card__title">${esc(t("matrixTitle"))}</span>
            <span style="font-size:12px;color:var(--ink-3)">${esc(t("matrixHint"))}</span>
          </div>
          <div class="matrix-scroll">
            <table class="px-matrix">
              <thead><tr><th>${esc(t("candidate"))}</th>${headCols}<th>${esc(t("kill"))}</th></tr></thead>
              <tbody>
                ${rows}
                <tr class="px-ctrl-row">
                  <td><strong>${esc(t("controlRow"))}</strong></td>
                  ${ctrlCells}
                  <td class="mono" style="font-size:11px;color:var(--ink-3)">baseline</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        ${inspectorHtml}

        <div class="dropzone">
          <span>📂 ${esc(t("dropText"))}</span>
          <div>
            <input type="file" id="px-file-input" accept=".json,application/json" hidden />
            <button type="button" class="btn btn--sm btn--primary" id="px-btn-load">${esc(t("loadBtn"))}</button>
          </div>
        </div>
      </div>`;

    mount.querySelector("#px-btn-load")?.addEventListener("click", () => mount.querySelector("#px-file-input")?.click());
    mount.querySelector("#px-file-input")?.addEventListener("change", (e) => { handleFile(e.target.files?.[0]); e.target.value = ""; });
    mount.querySelector("#px-btn-sample")?.addEventListener("click", () => loadManifest(BUNDLED_SAMPLE_MANIFEST, "examples/node-test (bundled)", state.downloadUrl));
    mount.querySelectorAll("[data-px-hack]").forEach((b) => b.addEventListener("click", () => hack(b.dataset.pxHack)));
    mount.querySelector("#px-restore")?.addEventListener("click", restore);
    mount.querySelector("#px-restore-alert")?.addEventListener("click", restore);
    mount.querySelectorAll("[data-px-cand]").forEach((el) => el.addEventListener("click", () => {
      state.selectedCandId = el.dataset.pxCand;
      if (el.dataset.pxWorld) state.selectedWorldId = el.dataset.pxWorld;
      render();
    }));
    mount.querySelectorAll("[data-px-world]").forEach((el) => {
      if (!el.dataset.pxCand) el.addEventListener("click", () => { state.selectedWorldId = el.dataset.pxWorld; render(); });
    });
    mount.querySelectorAll("[data-px-scope]").forEach((el) => el.addEventListener("click", () => { state.obsScope = el.dataset.pxScope; render(); }));

    const dz = mount.querySelector("[data-px-dropzone]");
    if (dz) {
      dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("is-dragover"); });
      dz.addEventListener("dragleave", () => dz.classList.remove("is-dragover"));
      dz.addEventListener("drop", (e) => {
        e.preventDefault();
        dz.classList.remove("is-dragover");
        const f = e.dataTransfer?.files?.[0];
        if (f) handleFile(f);
      });
    }
  }

  loadManifest(BUNDLED_SAMPLE_MANIFEST, "examples/node-test (bundled)", null);

  return {
    loadManifest,
    setLang(next) {
      state.lang = next === "fr" ? "fr" : "en";
      render();
    },
  };
}
