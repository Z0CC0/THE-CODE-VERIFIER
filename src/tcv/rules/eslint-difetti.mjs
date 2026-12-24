// Configurazione di ESLint usata da THE CODE VERIFIER per i progetti che non ne hanno una propria
// (e per i progetti non fidati, perche' quella del progetto e' codice del progetto).
// Solo regole che trovano difetti veri, nessuna di stile; nessuna che vuole conoscere le variabili
// globali (no-undef), perche' senza la configurazione del progetto non si sa se il codice gira
// in Node o nel browser.
const errore = "error";   // difetto quasi certo
const avviso = "warn";    // probabile, da guardare

export default [
  {
    files: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx"],
    ignores: ["**/*.min.js", "**/dist/**", "**/build/**", "**/vendor/**", "**/third_party/**", "**/coverage/**"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    linterOptions: { reportUnusedDisableDirectives: "off" },
    rules: {
      "no-dupe-keys": errore,
      "no-duplicate-case": errore,
      "no-dupe-else-if": errore,
      "no-dupe-class-members": errore,
      "no-dupe-args": errore,
      "no-const-assign": errore,
      "no-func-assign": errore,
      "no-class-assign": errore,
      "no-import-assign": errore,
      "no-unsafe-finally": errore,
      "no-unsafe-negation": errore,
      "no-unsafe-optional-chaining": errore,
      "use-isnan": errore,
      "valid-typeof": errore,
      "getter-return": errore,
      "no-setter-return": errore,
      "no-self-compare": errore,
      "no-compare-neg-zero": errore,
      "no-constant-binary-expression": errore,
      "no-loss-of-precision": errore,
      "no-obj-calls": errore,
      "no-new-native-nonconstructor": errore,
      "no-async-promise-executor": errore,
      "no-invalid-regexp": errore,
      "for-direction": errore,
      "require-yield": errore,
      "no-unreachable": avviso,
      "no-ex-assign": avviso,
      "no-unreachable-loop": avviso,
      "no-self-assign": avviso,
      "no-sparse-arrays": avviso,
      "no-fallthrough": avviso,
      "no-cond-assign": avviso,
      "no-useless-backreference": avviso,
      "no-misleading-character-class": avviso,
      "no-empty-pattern": avviso,
      "no-unused-private-class-members": avviso,
    },
  },
  {
    files: ["**/*.cjs"],
    languageOptions: { sourceType: "commonjs" },
  },
];
