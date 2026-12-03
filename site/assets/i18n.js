// French translations for AssertLedger showcase. English lives in index.html.
export const FR = {
  "meta.title": "AssertLedger — Ton test est au vert. A-t-il vraiment attrapé le bug ?",
  "meta.description":
    "Joue avec l'arène des 3 mondes, essaie de falsifier une preuve SHA-256 scellée, et connecte AssertLedger à ton terminal, ta CI ou ton agent IA en 2 minutes. 100 % Pure Rust.",
  skip: "Aller au contenu",
  "brand.aria": "Accueil AssertLedger",
  "nav.aria": "Navigation principale",
  "nav.play": "Jouer",
  "nav.tamper": "Tamper Lab",
  "nav.ship": "Démarrer",
  "nav.why": "Pourquoi Rust",
  "lang.aria": "Langue",

  copy: "Copier",
  "copy.done": "✓ Copié",
  "copy.fail": "Échec",
  "theme.toLight": "☀ Clair",
  "theme.toDark": "☾ Sombre",

  "hero.title": "Ton test est au vert. A-t-il vraiment attrapé le bug ?",
  "hero.lede":
    "AssertLedger exécute chaque test candidat sur le Code Corrigé, le Bug Connu et un Contrôle Neutre — puis scelle une preuve cryptographique rejouable hors ligne.",

  "arena.aria": "Arène interactive des 3 mondes",
  "arena.title": "Arène des 3 mondes",
  "arena.pick": "Clique sur une carte de test pour la lancer dans les 3 mondes :",
  "arena.prompt": "Clique sur une carte de test ci-dessus pour la lancer dans les 3 mondes.",
  "arena.running": "Exécution dans les 3 mondes…",
  "arena.fixed": "Code Corrigé",
  "arena.bug": "Bug Connu",
  "arena.neutral": "Contrôle Neutre",
  "arena.challenge": "Défi Pièges : {n}/4 découverts",
  "arena.win": "🏆 4/4 pièges déjoués — tu penses comme AssertLedger !",

  "tamper.eyebrow": "Coffre cryptographique · Replay hors ligne",
  "tamper.title": "Ne nous crois pas sur parole. Essaie de tricher.",
  "tamper.sub":
    "Chaque manifeste est scellé par deux empreintes SHA-256 canoniques et un replay déterministe à 6 gates. Clique sur un bouton de triche — ou dépose ton propre manifest.json — et observe les sceaux casser en direct.",
  "tamper.cliTip": "CLI : assertledger view manifest.json --open",

  "ship.eyebrow": "Prêt en 2 minutes",
  "ship.title": "Un seul binaire pour ton terminal, ton agent IA et la CI.",
  "ship.sub":
    "Zéro dépendance à l'exécution. Empreintes vérifiées. Serveur MCP en lecture seule par défaut.",
  "ship.termTitle": "Installation en 1 ligne",
  "ship.termSub":
    "Installe le binaire autonome sur macOS, Linux ou Windows avec contrôle SHA-256 automatique.",
  "ship.releases": "GitHub Releases ↗",
  "ship.mcpTitle": "Agents IA · MCP en 1 clic",
  "ship.mcpLock": "37 outils lecture seule",
  "ship.mcpSub":
    "Laisse ton agent inspecter le dépôt, rejouer les preuves et expliquer les refus — l'exécution reste verrouillée derrière un opt-in explicite.",
  "ship.add1Click": "1 clic ↗",
  "ship.ciTitle": "GitHub Action · Résumé de preuve sur tes PR",
  "ship.prHeading": "GitHub Actions · Résumé du job",
  "ship.prCand": "Candidat",
  "ship.prFixed": "Corrigé",
  "ship.prBug": "Bug connu",
  "ship.prNeutral": "Neutre",
  "ship.prVerdict": "Statut",

  "why.eyebrow": "Architecture du moteur",
  "why.title": "Écrit en Rust pur pour la vitesse et la certitude.",
  "stat.speedTitle": "CLI 25× plus rapide à chaud",
  "stat.speedDesc":
    "Binaire natif sans coût de démarrage Node.js. Replays hors ligne et diagnostics instantanés.",
  "stat.safeTitle": "#![forbid(unsafe_code)]",
  "stat.safeDesc":
    "Sûreté mémoire sur les 12 crates du workspace avec exécution argv stricte (zéro commande shell).",
  "stat.mcpTitle": "MCP lecture seule par défaut",
  "stat.mcpDesc":
    "Sûr immédiatement pour Claude Code, Cursor, VS Code et Codex. L'exécution exige un opt-in explicite.",
  "stat.offTitle": "Replay déterministe hors ligne",
  "stat.offDesc":
    "Zéro IA dans le verdict, zéro dépendance à l'horloge, zéro CDN dans le Proof Explorer autonome.",

  "limits.label": "Limites explicites :",
  "limits.text":
    "Aucun LLM dans le verdict · trusted-local est NON SANDBOXÉ (utilise --container-image pour du code non fiable) · Le replay prouve l'intégrité, pas l'identité de l'auteur.",
  "limits.link": "Modèle de sécurité ↗",

  "foot.aria": "Liens du projet",
  "foot.releases": "Releases",
  "foot.docs": "Docs",
  "foot.changelog": "Changelog",
  "foot.security": "Sécurité",
};
