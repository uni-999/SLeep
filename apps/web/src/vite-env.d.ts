/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Organization the workspace shows (X-Organization-ID), "org-demo" by default. */
  readonly VITE_ORGANIZATION_ID?: string;
  /** Where the API is served, "/api" (the Caddy route) by default. */
  readonly VITE_API_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
