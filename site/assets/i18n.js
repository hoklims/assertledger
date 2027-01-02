// French translations for AssertLedger Metrology Proof Bench.
// English lives in index.html. Zero emojis.
export const FR = {
  "meta.title": "AssertLedger : Votre test passe. Prouvez qu'il attrape le bug.",
  "meta.description":
    "AssertLedger exécute les mêmes octets de test sur le code corrigé, le bug connu et un contrôle neutre, puis scelle une preuve SHA-256 déterministe rejouable hors ligne.",
  skip: "Aller au contenu",
  "brand.aria": "Accueil AssertLedger",
  "nav.aria": "Navigation principale",
  "nav.bench": "Banc",
  "nav.tamper": "Tamper Lab",
  "nav.showcase": "Vitrine",
  "nav.install": "Installation",
  "lang.aria": "Langue",

  copy: "Copier",
  "copy.done": "Copié",
  "copy.fail": "Échec",
  "theme.dark": "Labo sombre",
  "theme.light": "Labo clair",

  "hero.title": "Votre test passe. Prouvez qu'il attrape le bug.",
  "hero.sub":
    "AssertLedger exécute les mêmes octets de test sur le code corrigé, le bug connu et un contrôle neutre, puis scelle une preuve SHA-256 déterministe rejouable hors ligne.",
  "install.tabsAria": "Méthodes d'installation",

  "rig.aria": "Banc de preuve à 3 chambres",
  "rig.cartAria": "Cartouches de bugs",
  "rig.bugLabel": "Cartouche de bug",
  "rig.selectLabel": "Sélecteur de cartouche de test",
  "rig.keysHint": "Touches 1 à 4",
  "rig.customLabel": "Écrivez votre propre assertion",
  "rig.runBtn": "Lancer le banc",
  "rig.customHelp":
    "Exécute votre expression JavaScript dans un bac à sable isolé sur les trois chambres. Essayez typeof, throw new Error(\"boom\") ou String(isEven).includes(\"% 2\").",

  "cal.count": "{n}/4 calibrés",
  "cal.done": "4/4 pièges calibrés",
  "ch.fixed": "Code corrigé",
  "ch.bug": "Bug connu",
  "ch.neutral": "Contrôle neutre",
  "ch.note.fixed": "Doit réussir aux 2 tentatives",
  "ch.note.bug": "Doit échouer par assertion",
  "ch.note.neutral": "Doit passer la réécriture équivalente",

  "verdict.VERIFIED":
    "A détecté le bug connu par assertion tout en réussissant sur le code corrigé et le contrôle neutre.",
  "verdict.WEAK_ORACLE":
    "A réussi même avec le bug actif. Renforcez l'assertion pour vérifier la sortie fautive.",
  "verdict.CRASH":
    "Une exception levée ou un plantage ne compte jamais comme détection. Utilisez une assertion déterministe.",
  "verdict.INCONCLUSIVE":
    "Les tentatives répétées ont divergé. Un test non déterministe ne peut pas sceller une preuve.",
  "verdict.REFERENCE_FAILED":
    "Échec sur le code corrigé. Un test de régression doit d'abord passer sur l'implémentation de référence.",
  "verdict.NEUTRAL_FAILED":
    "Échec sur le contrôle neutre équivalent. Vérifiez le comportement observable plutôt que le texte source.",
  "verdict.SYNTAX_ERROR":
    "Expression impossible à évaluer. Vérifiez la syntaxe JavaScript et relancez le banc.",

  "tamper.title": "Essayez de falsifier la preuve.",
  "tamper.showcaseLink": "Preuve réelle (vitrine)",
  "tamper.lead":
    "Chaque manifeste est scellé par des empreintes SHA-256 canoniques UTF-16 et un replay pur à 6 gates. Cliquez sur une valeur encadrée pour la falsifier, ou déposez votre propre manifest.json local.",

  "spec.title": "Installez, connectez un agent ou branchez la CI.",
  "spec.lead":
    "AssertLedger est livré en binaire Rust autonome avec 6 adaptateurs natifs fail-closed (node:test, bun:test, vitest, jest, cargo-test, pytest), contrôle SHA-256, provenance SLSA, boucle quotidienne sans friction (<code>check --changed --neutral auto</code>) et serveur MCP en lecture seule par défaut.",
  "spec.leftTitle": "Installation et provenance",
  "spec.leftDesc":
    "Les deux scripts vérifient SHA256SUMS.txt avant d'installer le binaire. Contrôlez les attestations de build avec le CLI GitHub.",
  "spec.slsaLabel": "Vérifier l'attestation SLSA de la release",
  "spec.rightTitle": "Connecter votre agent de code",
  "spec.rightDesc":
    "Le serveur MCP expose 37 outils en lecture seule et des cartes de preuve MCP Apps par défaut, et les hooks consultatifs ne bloquent jamais votre travail. L'exécution de candidats exige un opt-in explicite.",
  "spec.cursor": "Installer dans Cursor",
  "spec.vscode": "Installer dans VS Code",
  "spec.plugLabel": "Plug & Play (auto-détection MCP, skills, hooks consultatifs)",
  "spec.briefLabel": "Verdict en 5 lignes (sans jargon, --lang fr|en)",
  "spec.viewLabel": "Ouvrir un rapport Proof Explorer autonome (Vue simple)",
  "spec.bounds":
    "<strong>Limites explicites :</strong> Aucun modèle dans la boucle de verdict. L'exécution locale <code>trusted-local</code> n'est pas sandboxée ; utilisez <code>--container-image</code> pour du code non fiable. Le replay prouve l'intégrité et la cohérence, pas l'identité du producteur.",

  "foot.aria": "Liens du projet",
  "foot.releases": "Releases",
  "foot.docs": "Documentation",
  "foot.security": "Sécurité",
};
