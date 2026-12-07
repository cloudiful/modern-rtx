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
   * RTX server host for this deployment. Required for real-server mode: a
   * missing or malformed value leaves the build without a host, and sign-in
   * stays disabled. Not a secret.
   */
  readonly MODERN_RTX_HOST?: string
  /** Fixed RTX server port for this deployment. Not a secret. */
  readonly MODERN_RTX_PORT?: string
}
