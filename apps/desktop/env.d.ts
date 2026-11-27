/// <reference types="vite/client" />

interface ImportMetaEnv {
  /**
   * Optional explicit opt-in LAN origin for the demo client, for example
   * `http://203.0.113.13:1420`. Must be an exact canonical `http`/`https`
   * origin; it is honoured only when it also matches the page's own origin.
   * Not a secret.
   */
  readonly VITE_DEMO_LAN_ORIGIN?: string
  /**
   * Fixed RTX server host for this deployment. A malformed value is ignored
   * and the built-in default is used. Not a secret.
   */
  readonly VITE_RTX_DEFAULT_HOST?: string
  /** Fixed RTX server port for this deployment. Not a secret. */
  readonly VITE_RTX_DEFAULT_PORT?: string
}
