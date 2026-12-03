// AssertLedger Split Forensic Tamper Bench & Offline Proof Ledger.
// Exact UTF-16 ordinal canonical JSON + WebCrypto / Pure-JS SHA-256 fallback.
// Zero emojis, zero external requests.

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
    intact: "4 of 4 seals intact",
    broken: "Tamper detected",
    restore: "Restore proof",
    download: "Download manifest.json",
    sheetTitle: "Live proof fields",
    sheetHint: "Click any highlighted value below to alter the in-memory manifest and observe the four seals respond.",
    clickPromote: "Click to forge VERIFIED",
    clickFake: "Click to fake ASSERTION_FAILURE",
    clickTiming: "Click to add +1 ms",
    clickFlip: "Click to flip verdict",
    forgedTag: "Forged",
    tamperSummary: "Mismatch detected against sealed SHA-256 digests.",
    sSchema: "Schema",
    sDecision: "Decision Digest",
    sArtifact: "Artifact Digest",
    sSemantics: "Semantics",
    sealOk: "INTACT",
    sealBad: "BROKEN",
    expected: "Expected",
    computed: "Computed",
    manifestV: "Manifest",
    replayedV: "Replayed",
    colCand: "Candidate",
    colKill: "Target kill",
    colStatus: "Status",
    wREFERENCE: "Fixed code",
    wTARGET: "Known bug",
    wNEUTRAL: "Neutral control",
    ctrlRow: "Control baseline (no candidate)",
    drawerWorld: "World provenance and digest",
    drawerCand: "Candidate gates and observations",
    provenance: "Provenance",
    worldDigest: "Digest",
    dropText: "Drop any local manifest.json here. Verification runs 100% offline in your browser.",
    chooseFile: "Choose file",
    resetSample: "Reset sample",
    invalidJson: "Could not parse JSON manifest object.",
    nextAction: "Next action",
    explain: {
      POLICY_SATISFIED: ["Verified regression test.", "Passes fixed and neutral worlds consistently; fails by attributed assertion on the known bug."],
      TARGET_STRENGTH_INSUFFICIENT: ["Weak oracle.", "Passed even when the known bug was active. Assert the faulty output directly."],
      NEUTRAL_NOT_GREEN: ["Brittle test.", "Failed on an equivalent rewrite. Assert observable outputs instead of source internals."],
      REFERENCE_NOT_GREEN: ["Failed on fixed code.", "Fix test expectations so it passes reliably on the reference world."],
      OBSERVATIONS_DIVERGE: ["Unstable candidate.", "Attempts disagreed. Remove randomness or timing dependence."],
      CANDIDATE_EXECUTION_INCONCLUSIVE: ["Operational error.", "Timeouts and infrastructure errors are never counted as detections."],
      CANDIDATE_DISCOVERY_INVALID: ["Discovery invalid.", "The candidate crashed or registered no attributed test case."],
      CANDIDATE_EVIDENCE_INCOMPLETE: ["Incomplete evidence.", "Re-run verification to collect all required attempts."],
    },
  },
  fr: {
    intact: "4 sceaux sur 4 intacts",
    broken: "Falsification détectée",
    restore: "Restaurer la preuve",
    download: "Télécharger manifest.json",
    sheetTitle: "Champs de preuve en direct",
    sheetHint: "Cliquez sur une valeur encadrée ci-dessous pour modifier le manifeste en mémoire et observer les quatre sceaux.",
    clickPromote: "Cliquer pour forger VERIFIED",
    clickFake: "Cliquer pour simuler ASSERTION_FAILURE",
    clickTiming: "Cliquer pour ajouter +1 ms",
    clickFlip: "Cliquer pour inverser le verdict",
    forgedTag: "Falsifié",
    tamperSummary: "Incohérence détectée avec les empreintes SHA-256 scellées.",
    sSchema: "Schéma",
    sDecision: "Decision Digest",
    sArtifact: "Artifact Digest",
    sSemantics: "Sémantique",
    sealOk: "INTACT",
    sealBad: "BRISÉ",
    expected: "Attendu",
    computed: "Recalculé",
    manifestV: "Manifeste",
    replayedV: "Rejoué",
    colCand: "Candidat",
    colKill: "Détection",
    colStatus: "Statut",
    wREFERENCE: "Code corrigé",
    wTARGET: "Bug connu",
    wNEUTRAL: "Contrôle neutre",
    ctrlRow: "Témoin de contrôle (sans candidat)",
    drawerWorld: "Provenance et empreinte du monde",
    drawerCand: "Gates et observations du candidat",
    provenance: "Provenance",
    worldDigest: "Empreinte",
    dropText: "Déposez un fichier manifest.json local ici. La vérification tourne 100 % hors ligne dans votre navigateur.",
    chooseFile: "Choisir un fichier",
    resetSample: "Réinitialiser",
    invalidJson: "Impossible de lire cet objet JSON de manifeste.",
    nextAction: "Action recommandée",
    explain: {
      POLICY_SATISFIED: ["Test de régression vérifié.", "Passe sur le code corrigé et le contrôle neutre ; échoue par assertion attribuée sur le bug connu."],
      TARGET_STRENGTH_INSUFFICIENT: ["Oracle faible.", "A réussi même avec le bug actif. Vérifiez directement le comportement fautif."],
      NEUTRAL_NOT_GREEN: ["Test fragile.", "A échoué sur une réécriture équivalente. Testez la sortie observable, pas l'implémentation."],
      REFERENCE_NOT_GREEN: ["Échec sur le code corrigé.", "Corrigez les attentes du test pour qu'il passe sur la référence."],
      OBSERVATIONS_DIVERGE: ["Candidat instable.", "Les tentatives divergent. Supprimez le hasard ou la dépendance au temps."],
      CANDIDATE_EXECUTION_INCONCLUSIVE: ["Erreur opérationnelle.", "Les timeouts et erreurs infra ne comptent jamais comme détections."],
      CANDIDATE_DISCOVERY_INVALID: ["Découverte invalide.", "Le candidat a planté ou n'a attribué aucun test."],
      CANDIDATE_EVIDENCE_INCOMPLETE: ["Preuve incomplète.", "Relancez la vérification pour collecter toutes les tentatives."],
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
        engine: "WebCrypto",
      };
    } catch {
      // Fallback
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
  return { ok: true, reason: `v${m.schemaVersion} (${(m.observations || []).length} observations)` };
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
  let dec = { ok: false, recorded: m?.decisionDigest || "-", computed: "-", engine: "" };
  let art = { ok: false, recorded: m?.artifactDigest || "-", computed: "-", engine: "" };
  try {
    const dRes = await sha256Text(canonicalize(decisionProjection(m)));
    dec = { ok: dRes.hash === m.decisionDigest, recorded: m.decisionDigest || "-", computed: dRes.hash, engine: dRes.engine };
  } catch {}
  try {
    const copy = { ...m };
    delete copy.artifactDigest;
    const aRes = await sha256Text(canonicalize(copy));
    art = { ok: aRes.hash === m.artifactDigest, recorded: m.artifactDigest || "-", computed: aRes.hash, engine: aRes.engine };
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
const clone = (v) => JSON.parse(JSON.stringify(v));

const SVG_LOCK_OK = `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><path d="m9.5 16 1.7 1.7 3.3-3.4"/></svg>`;
const SVG_LOCK_BAD = `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.4-2"/><path d="m10 14 4 4"/><path d="m14 14-4 4"/></svg>`;

function renderCharDiffHash(expected, computed) {
  const a = String(expected || "");
  const b = String(computed || "");
  if (a === b) return `<span class="hash-match">${esc(b)}</span>`;
  let idx = 0;
  while (idx < a.length && idx < b.length && a[idx] === b[idx]) idx++;
  const same = b.slice(0, idx);
  const diff = b.slice(idx);
  return `${esc(same)}<span class="hash-diff-char">${esc(diff)}</span>`;
}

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
    sourceLabel: "examples/node-test",
    downloadUrl: null,
    forgedFields: new Set(),
    lastAction: "",
    selectedCandId: null,
    selectedWorldId: null,
    rails: null,
    errorMsg: "",
  };
  const t = (k) => (STR[state.lang] && STR[state.lang][k]) || STR.en[k] || k;

  async function loadManifest(obj, sourceLabel, downloadUrl) {
    state.original = clone(obj);
    state.working = clone(obj);
    state.sourceLabel = sourceLabel || "local manifest.json";
    if (downloadUrl !== undefined) state.downloadUrl = downloadUrl;
    state.forgedFields.clear();
    state.lastAction = "";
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

  function getSpecimens(m) {
    const weakCand = (m.candidates || []).find((c) => c.id === "weak") || (m.candidates || []).find((c) => c.status !== "ELIGIBLE") || m.candidates?.[m.candidates.length - 1];
    const targetIds = new Set((m.worlds || []).filter((w) => w.kind === "TARGET").map((w) => w.id));
    const weakTargetObs = (m.observations || []).find((o) => o.candidateId === weakCand?.id && targetIds.has(o.worldId))
      || (m.observations || []).find((o) => o.candidateId !== null && targetIds.has(o.worldId))
      || m.observations?.[0];
    const timedObs = (m.observations || []).find((o) => o.candidateId === "strong" && typeof o.durationMs === "number")
      || (m.observations || []).find((o) => typeof o.durationMs === "number")
      || m.observations?.[0];
    return { weakCand, weakTargetObs, timedObs };
  }

  function tamperField(kind) {
    if (!state.working) return;
    const m = state.working;
    const { weakCand, weakTargetObs, timedObs } = getSpecimens(m);
    if (kind === "promoteWeak" && weakCand) {
      weakCand.status = "ELIGIBLE";
      if (!m.decision.selectedCandidateIds.includes(weakCand.id)) {
        m.decision.selectedCandidateIds = [...m.decision.selectedCandidateIds, weakCand.id];
      }
      state.forgedFields.add("promoteWeak");
      state.lastAction = `candidates.${weakCand.id}.status = ELIGIBLE`;
    } else if (kind === "fakeObs" && weakTargetObs) {
      weakTargetObs.outcome = weakTargetObs.outcome === "PASS" ? "ASSERTION_FAILURE" : "PASS";
      state.forgedFields.add("fakeObs");
      state.lastAction = `${weakTargetObs.runId}.outcome = ${weakTargetObs.outcome}`;
    } else if (kind === "nudgeTiming" && timedObs) {
      timedObs.durationMs = (typeof timedObs.durationMs === "number" ? timedObs.durationMs : 100) + 1;
      state.forgedFields.add("nudgeTiming");
      state.lastAction = `${timedObs.runId}.durationMs = ${timedObs.durationMs} ms`;
    } else if (kind === "flipDecision") {
      m.decision.status = m.decision.status === "VERIFIED" ? "REJECTED" : "VERIFIED";
      state.forgedFields.add("flipDecision");
      state.lastAction = `decision.status = ${m.decision.status}`;
    }
    recompute();
  }

  function restore() {
    if (!state.original) return;
    state.working = clone(state.original);
    state.forgedFields.clear();
    state.lastAction = "";
    recompute();
  }

  function summarizeCell(world, runs) {
    const req = state.working?.policy?.requiredAttempts || runs.length || 1;
    if (!runs.length) return { cls: "cell-badge--ops", text: `0/${req} MISSING`, dots: [] };
    const counts = {};
    for (const r of runs) counts[r.outcome] = (counts[r.outcome] || 0) + 1;
    const outs = Object.keys(counts);
    const dots = runs.map((r) => (r.outcome === "PASS" ? "led--pass" : r.outcome === "ASSERTION_FAILURE" ? "led--assert" : "led--ops"));
    if (outs.length > 1) return { cls: "cell-badge--ops", text: outs.map((o) => `${counts[o]} ${o}`).join(" / "), dots };
    const out = outs[0];
    const text = `${runs.length}/${req} ${out}`;
    if (OPS_OUTCOMES.has(out)) return { cls: "cell-badge--ops", text, dots };
    if (world.kind === "TARGET") {
      if (out === "ASSERTION_FAILURE" && runs.every((r) => r.attributed)) return { cls: "cell-badge--pass", text, dots };
      if (out === "PASS") return { cls: "cell-badge--warn", text, dots };
      return { cls: "cell-badge--ops", text, dots };
    }
    if (out === "PASS") return { cls: "cell-badge--pass", text, dots };
    return { cls: "cell-badge--fail", text, dots };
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
    const ctxW = new Map((m.evidenceContext?.worlds || []).map((w) => [w.id, w]));
    const totalWeight = ws.filter((w) => w.kind === "TARGET").reduce((a, w) => a + (w.weight || 0), 0);
    const { weakCand, weakTargetObs, timedObs } = getSpecimens(m);
    const broken = state.forgedFields.size > 0 || !r.valid;

    const selCand = (m.candidates || []).find((c) => c.id === state.selectedCandId) || m.candidates?.[0];
    const selWorld = ws.find((w) => w.id === state.selectedWorldId) || ws[0];

    const tableHeads = ws.map((w) => `<th>${esc(t("w" + w.kind))}<div class="mono" style="font-size:11px;font-weight:400">${esc(w.id)}</div></th>`).join("");
    const tableRows = (m.candidates || []).map((c) => {
      const cRuns = (m.observations || []).filter((o) => o.candidateId === c.id);
      const pm = totalWeight > 0 ? Math.round(((c.targetWeightKilled || 0) * 1000) / totalWeight) : 0;
      const cells = ws.map((w) => {
        const s = summarizeCell(w, cRuns.filter((o) => o.worldId === w.id));
        return `<td data-ev-cand="${esc(c.id)}" data-ev-world="${esc(w.id)}">
          <span class="cell-badge ${s.cls}">
            <span class="led-pair">${s.dots.map((d) => `<i class="led ${d}"></i>`).join("")}</span>
            <span>${esc(s.text)}</span>
          </span>
        </td>`;
      }).join("");
      const stCls = selIds.includes(c.id) || c.status === "ELIGIBLE" ? "cell-badge--pass" : c.status === "WEAK_ORACLE" ? "cell-badge--warn" : "cell-badge--fail";
      return `<tr class="${selCand?.id === c.id ? "is-active" : ""}" data-ev-cand="${esc(c.id)}">
        <td class="mono"><strong>${esc(c.id)}</strong><div style="font-size:11px;color:var(--muted)">${esc(c.sizeBytes)} B</div></td>
        ${cells}
        <td class="mono tabular">${(c.killedTargetIds || []).length}/${ws.filter((w) => w.kind === "TARGET").length} (${pm}‰)</td>
        <td><span class="cell-badge ${stCls}">${esc(selIds.includes(c.id) ? "SELECTED" : c.status)}</span></td>
      </tr>`;
    }).join("");

    const ctrlCells = ws.map((w) => {
      const s = summarizeCell({ ...w, kind: "REFERENCE" }, (m.observations || []).filter((o) => o.candidateId === null && o.worldId === w.id));
      return `<td><span class="cell-badge ${s.cls}">${esc(s.text)}</span></td>`;
    }).join("");

    let drawerHtml = "";
    if (selCand && selWorld) {
      const cw = ctxW.get(selWorld.id);
      const cObs = (m.observations || []).filter((o) => o.candidateId === selCand.id);
      const rc = selCand.reasonCodes?.[0] || "POLICY_SATISFIED";
      const ex = (STR[state.lang].explain[rc]) || STR.en.explain[rc] || [rc, ""];
      drawerHtml = `
        <div class="drawer">
          <div class="drawer__col">
            <div class="drawer__hd">${esc(t("drawerWorld"))} (${esc(selWorld.id)})</div>
            <div class="mono" style="font-size:12px;color:var(--muted)">${esc(t("provenance"))}: <strong style="color:var(--ink)">${esc(cw?.provenance || "-")}</strong></div>
            <div class="hash-strip"><strong>${esc(t("worldDigest"))}:</strong> ${esc(cw?.digest || "-")}</div>
            <div style="font-size:13.5px;color:var(--muted)"><strong style="color:var(--ink)">${esc(ex[0])}</strong> ${esc(ex[1])}</div>
          </div>
          <div class="drawer__col">
            <div class="drawer__hd">${esc(t("drawerCand"))} (${esc(selCand.id)})</div>
            <div class="gate-strip">
              ${(selCand.gates || []).map((g) => `<div class="gate-item gate-item--${esc(g.status)}"><strong>${esc(g.name)}</strong><span>${esc(g.status)}${g.reasonCodes?.length ? " (" + esc(g.reasonCodes[0]) + ")" : ""}</span></div>`).join("")}
            </div>
            <div style="overflow-x:auto">
              <table class="obs-mini">
                <thead><tr><th>World</th><th>Att</th><th>Outcome</th><th>Exit</th><th>ms</th><th>Attr</th><th>Tests</th></tr></thead>
                <tbody>${cObs.map((o) => `<tr>
                  <td>${esc(o.worldId)}</td><td>${esc(o.attempt)}</td><td>${esc(o.outcome)}</td>
                  <td>${esc(o.exitCode ?? "-")}</td><td>${esc(o.durationMs ?? "-")}</td>
                  <td>${o.attributed ? "yes" : "no"}</td><td>${esc(o.candidateTestsDiscovered)}/${esc(o.testsDiscovered)}</td>
                </tr>`).join("")}</tbody>
              </table>
            </div>
          </div>
        </div>`;
    }

    mount.innerHTML = `
      <div class="forensic" data-dropzone>
        <div class="forensic__bar">
          <div class="forensic__status">
            <span class="status-lamp ${r.valid ? "" : "is-broken"}"></span>
            <span>${esc(r.valid ? t("intact") : t("broken"))}</span>
            <span style="color:var(--muted);font-weight:400">(${esc(state.sourceLabel)}, ${esc(r.cryptoEngine)})</span>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            ${state.downloadUrl ? `<a class="btn" href="${esc(state.downloadUrl)}" download="manifest.json">${esc(t("download"))}</a>` : ""}
            <button type="button" class="btn ${broken ? "btn--cobalt" : ""}" id="btn-restore-proof" ${state.forgedFields.size ? "" : "disabled"}>${esc(t("restore"))}</button>
          </div>
        </div>

        <div class="forensic__split">
          <div class="sheet-pane">
            <div>
              <div class="sheet-title">${esc(t("sheetTitle"))}</div>
              <p class="sheet-hint">${esc(t("sheetHint"))}</p>
            </div>

            <div class="specimen-list">
              ${weakCand ? `<div class="specimen">
                <span class="specimen__path">candidates.${esc(weakCand.id)}.status</span>
                <button type="button" class="specimen__btn ${state.forgedFields.has("promoteWeak") ? "is-forged" : ""}" data-tamper="promoteWeak">
                  <span>${esc(weakCand.status)}</span>
                  <span class="specimen__act">${esc(state.forgedFields.has("promoteWeak") ? t("forgedTag") : t("clickPromote"))}</span>
                </button>
              </div>` : ""}
              ${weakTargetObs ? `<div class="specimen">
                <span class="specimen__path">${esc(weakTargetObs.runId)}.outcome</span>
                <button type="button" class="specimen__btn ${state.forgedFields.has("fakeObs") ? "is-forged" : ""}" data-tamper="fakeObs">
                  <span>${esc(weakTargetObs.outcome)}</span>
                  <span class="specimen__act">${esc(state.forgedFields.has("fakeObs") ? t("forgedTag") : t("clickFake"))}</span>
                </button>
              </div>` : ""}
              ${timedObs ? `<div class="specimen">
                <span class="specimen__path">${esc(timedObs.runId)}.durationMs</span>
                <button type="button" class="specimen__btn ${state.forgedFields.has("nudgeTiming") ? "is-forged" : ""}" data-tamper="nudgeTiming">
                  <span>${esc(timedObs.durationMs ?? 100)} ms</span>
                  <span class="specimen__act">${esc(state.forgedFields.has("nudgeTiming") ? "+1 ms" : t("clickTiming"))}</span>
                </button>
              </div>` : ""}
              <div class="specimen">
                <span class="specimen__path">decision.status</span>
                <button type="button" class="specimen__btn ${state.forgedFields.has("flipDecision") ? "is-forged" : ""}" data-tamper="flipDecision">
                  <span>${esc(m.decision?.status)}</span>
                  <span class="specimen__act">${esc(state.forgedFields.has("flipDecision") ? t("forgedTag") : t("clickFlip"))}</span>
                </button>
              </div>
            </div>

            ${state.errorMsg ? `<div class="tamper-note" role="alert">${esc(state.errorMsg)}</div>` : ""}
            ${broken ? `<div class="tamper-note" role="alert">
              <span>${esc(t("tamperSummary"))}${state.lastAction ? ` (${esc(state.lastAction)})` : ""}</span>
            </div>` : ""}
          </div>

          <div class="seals-pane">
            <div class="seal-row ${r.schema.ok ? "" : "is-broken"}">
              <div class="seal-row__hd">
                <span class="seal-row__name">${r.schema.ok ? SVG_LOCK_OK : SVG_LOCK_BAD} ${esc(t("sSchema"))}</span>
                <span class="seal-tag">${esc(r.schema.ok ? t("sealOk") : t("sealBad"))}</span>
              </div>
              <div class="hash-strip"><span class="${r.schema.ok ? "hash-match" : ""}">${esc(r.schema.reason)}</span></div>
            </div>

            <div class="seal-row ${r.decisionDigest.ok ? "" : "is-broken"}">
              <div class="seal-row__hd">
                <span class="seal-row__name">${r.decisionDigest.ok ? SVG_LOCK_OK : SVG_LOCK_BAD} ${esc(t("sDecision"))}</span>
                <span class="seal-tag">${esc(r.decisionDigest.ok ? t("sealOk") : t("sealBad"))}</span>
              </div>
              <div class="hash-strip">
                <div><strong>${esc(t("expected"))}:</strong> ${esc(r.decisionDigest.recorded)}</div>
                <div><strong>${esc(t("computed"))}:</strong> ${renderCharDiffHash(r.decisionDigest.recorded, r.decisionDigest.computed)}</div>
              </div>
            </div>

            <div class="seal-row ${r.artifactDigest.ok ? "" : "is-broken"}">
              <div class="seal-row__hd">
                <span class="seal-row__name">${r.artifactDigest.ok ? SVG_LOCK_OK : SVG_LOCK_BAD} ${esc(t("sArtifact"))}</span>
                <span class="seal-tag">${esc(r.artifactDigest.ok ? t("sealOk") : t("sealBad"))}</span>
              </div>
              <div class="hash-strip">
                <div><strong>${esc(t("expected"))}:</strong> ${esc(r.artifactDigest.recorded)}</div>
                <div><strong>${esc(t("computed"))}:</strong> ${renderCharDiffHash(r.artifactDigest.recorded, r.artifactDigest.computed)}</div>
              </div>
            </div>

            <div class="seal-row ${r.semantics.ok ? "" : "is-broken"}">
              <div class="seal-row__hd">
                <span class="seal-row__name">${r.semantics.ok ? SVG_LOCK_OK : SVG_LOCK_BAD} ${esc(t("sSemantics"))}</span>
                <span class="seal-tag">${esc(r.semantics.ok ? t("sealOk") : t("sealBad"))}</span>
              </div>
              <div class="hash-strip">
                <div><strong>${esc(t("manifestV"))}:</strong> ${esc(m.decision?.status)} [${esc((m.decision?.selectedCandidateIds || []).join(", "))}]</div>
                <div><strong>${esc(t("replayedV"))}:</strong> <span class="${r.semantics.ok ? "hash-match" : "hash-diff-char"}">${esc(r.semantics.replayedDecision?.status || "INVALID")} [${esc((r.semantics.replayedDecision?.selectedCandidateIds || []).join(", "))}]</span></div>
              </div>
            </div>
          </div>
        </div>

        <div class="evidence-table-wrap">
          <table class="ev-table">
            <thead>
              <tr>
                <th>${esc(t("colCand"))}</th>
                ${tableHeads}
                <th>${esc(t("colKill"))}</th>
                <th>${esc(t("colStatus"))}</th>
              </tr>
            </thead>
            <tbody>
              ${tableRows}
              <tr class="ev-ctrl">
                <td>${esc(t("ctrlRow"))}</td>
                ${ctrlCells}
                <td class="mono">-</td>
                <td class="mono">PASS</td>
              </tr>
            </tbody>
          </table>
        </div>

        ${drawerHtml}

        <div class="drop-strip">
          <span>${esc(t("dropText"))}</span>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <input type="file" id="ev-file-input" accept=".json,application/json" hidden />
            <button type="button" class="btn" id="ev-btn-choose">${esc(t("chooseFile"))}</button>
            <button type="button" class="btn" id="ev-btn-reset">${esc(t("resetSample"))}</button>
          </div>
        </div>
      </div>`;

    mount.querySelectorAll("[data-tamper]").forEach((b) => b.addEventListener("click", () => tamperField(b.dataset.tamper)));
    mount.querySelector("#btn-restore-proof")?.addEventListener("click", restore);
    mount.querySelectorAll("[data-ev-cand]").forEach((el) => el.addEventListener("click", () => {
      state.selectedCandId = el.dataset.evCand;
      if (el.dataset.evWorld) state.selectedWorldId = el.dataset.evWorld;
      render();
    }));
    mount.querySelector("#ev-btn-choose")?.addEventListener("click", () => mount.querySelector("#ev-file-input")?.click());
    mount.querySelector("#ev-file-input")?.addEventListener("change", (e) => { handleFile(e.target.files?.[0]); e.target.value = ""; });
    mount.querySelector("#ev-btn-reset")?.addEventListener("click", () => loadManifest(BUNDLED_SAMPLE_MANIFEST, "examples/node-test", state.downloadUrl));

    const dz = mount.querySelector("[data-dropzone]");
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

  loadManifest(BUNDLED_SAMPLE_MANIFEST, "examples/node-test", null);

  return {
    loadManifest,
    setLang(next) {
      state.lang = next === "fr" ? "fr" : "en";
      render();
    },
  };
}
