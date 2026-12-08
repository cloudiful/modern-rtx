/// <reference types="vite/client" />

interface ImportMetaEnv {
  /**
   * Optional explicit opt-in LAN origin for the demo client, for example
   * `http://203.0.113.13:1420`. Must be an exact canonical `http`/`https`
   * origin; it is honoured only when it also matches the page's own origin.
   * Not a secret.
   */
  readonly VITE_DEMO_LAN_ORIGIN?: string
}
