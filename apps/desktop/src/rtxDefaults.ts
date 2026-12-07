/**
 * The one RTX server this deployment talks to.
 *
 * The host and port are build-time constants, not user settings: a malformed
 * override is ignored instead of failing the build or letting the UI point at
 * an arbitrary address. There is no built-in host, so a build without a valid
 * `MODERN_RTX_HOST` has no RTX server and cannot sign in.
 */

/** Empty, because no host is built in; a valid build override replaces it. */
export const FALLBACK_RTX_HOST = ''

/** Fixed RTX server port for this deployment. */
export const FALLBACK_RTX_PORT = 8000

function isBareHost(value: string): boolean {
  return (
    value.length > 0 &&
    !/[\s\u0000-\u001f\u007f]/.test(value) &&
    !value.includes('://') &&
    !value.includes('/') &&
    !value.includes('?') &&
    !value.includes('#') &&
    !value.includes('@') &&
    !value.includes('\\') &&
    !value.includes('\0')
  )
}

function parsePort(value: string | undefined): number | null {
  if (value === undefined) return null
  const text = value.trim()
  if (!/^\d+$/.test(text)) return null
  const port = Number(text)
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) return null
  return port
}

function hostFromBuild(value: string | undefined): string {
  if (value === undefined) return FALLBACK_RTX_HOST
  return isBareHost(value) ? value : FALLBACK_RTX_HOST
}

/** RTX host, from `MODERN_RTX_HOST` when it is a bare host. */
export const RTX_DEFAULT_HOST = hostFromBuild(import.meta.env.MODERN_RTX_HOST)

/** RTX port, from `MODERN_RTX_PORT` when it is a whole port number. */
export const RTX_DEFAULT_PORT = parsePort(import.meta.env.MODERN_RTX_PORT) ?? FALLBACK_RTX_PORT

/** The configured server as `host:port`, with an empty host when none is configured. */
export const RTX_DEFAULT_SERVER = `${RTX_DEFAULT_HOST}:${RTX_DEFAULT_PORT}`

/**
 * Parses a provided host/port pair, falling back per value.
 *
 * Exposed for tests; the module-level constants are what the application uses.
 */
export function resolveRtxDefaults(host: string | undefined, port: string | undefined): {
  host: string
  port: number
} {
  return { host: hostFromBuild(host), port: parsePort(port) ?? FALLBACK_RTX_PORT }
}
