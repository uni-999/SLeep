/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Where the API is served, "/api" (the Caddy route) by default. */
  readonly VITE_API_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
