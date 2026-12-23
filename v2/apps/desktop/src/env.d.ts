/// <reference types="vite/client" />

declare module "*.template.html?dc" {
  import type { ReactNode } from "react";
  /** The compiled template (scripts/dc/compile.mjs). */
  const render: (vals: Record<string, any>) => ReactNode[];
  export const bindings: string[];
  export default render;
}

declare module "virtual:dc-pseudo.css";

/** The git commit (short sha) this bundle was built from, or `unknown`; inlined by vite.config.ts `define`. */
declare const __CREDMGR_BUILD_COMMIT__: string;
/** The app's version (src-tauri/tauri.conf.json), inlined the same way: what the running broker's version is compared with (ADR-192). */
declare const __CREDMGR_VERSION__: string;
