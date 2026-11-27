/**
 * The one RTX server this deployment talks to.
 *
 * The host and port are build-time constants, not user settings: a malformed
 * override is ignored and the built-in default is used instead of failing the
 * build or letting the UI point at an arbitrary address.
 */

/** Fixed RTX server host for this deployment. */
export const FALLBACK_RTX_HOST = '10.1.0.2'

/** Fixed RTX server port for this deployment. */
export const FALLBACK_RTX_PORT = 8000

function isBareHost(value: string): boolean {
  return (
    value.length > 0 &&
    value === value.trim() &&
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

/** RTX host, from `VITE_RTX_DEFAULT_HOST` when it is a bare host. */
export const RTX_DEFAULT_HOST = hostFromBuild(import.meta.env.VITE_RTX_DEFAULT_HOST)

/** RTX port, from `VITE_RTX_DEFAULT_PORT` when it is a whole port number. */
export const RTX_DEFAULT_PORT = parsePort(import.meta.env.VITE_RTX_DEFAULT_PORT) ?? FALLBACK_RTX_PORT

/** The fixed server as shown to the user, `host:port`. */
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
