import js from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      "**/.next/**",
      "**/next-env.d.ts",
      "**/.output/**",
      "**/.wxt/**",
      "**/.expo/**",
      "**/.wrangler/**",
      "apps/mobile/android/**",
      "apps/mobile/ios/**",
      "apps/desktop/src-tauri/**",
      "apps/desktop/apple-extensions/**",

      "**/dist/**",
      "**/.terraform/**",
      "**/node_modules/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  { files: ["**/*.{js,mjs,ts}"], languageOptions: { globals: globals.node } },
  {
    files: ["**/*.cjs"],
    languageOptions: { globals: globals.node, sourceType: "commonjs" },
    rules: { "@typescript-eslint/no-require-imports": "off" },
  },
  {
    files: [
      "apps/extension/**/*.{js,ts,tsx}",
      "packages/ui/**/*.{ts,tsx}",
    ],
    languageOptions: { globals: globals.browser },
  },
  {
    files: ["apps/mobile/**/*.{js,ts,tsx}"],
    languageOptions: { globals: { ...globals.browser, ...globals.node } },
  },
  {
    files: ["apps/desktop/**/*.{js,ts,tsx}"],
    languageOptions: { globals: { ...globals.browser, ...globals.node } },
  },
);
