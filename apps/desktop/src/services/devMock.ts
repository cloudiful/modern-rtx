/**
 * Detection and controls for the development-only mock server.
 *
 * The mock is a separate loopback binary that serves the same API with fixed
 * synthetic accounts, a sentinel password and no RTX connection. None of these
 * functions run against a production server: detection answers `null` when the
 * dev routes do not exist, and the UI then shows the normal sign-in surface.
 */

import { parseEndpoint } from './endpoint'

export const DEV_MOCK_SENTINEL_PASSWORD = 'dev-mock-sentinel'

export interface DevMockAccount {
  user_id: string
  display_name: string
}

export interface DevMockInfo {
  mode: 'dev-mock'
  sentinel_password: string
  accounts: DevMockAccount[]
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>

function fetcher(fetchImpl?: FetchLike): FetchLike {
  return fetchImpl ?? (globalThis.fetch.bind(globalThis) as FetchLike)
}

/**
 * Detect the dev mock, if this endpoint is one.
 *
 * Any failure is "not the mock": a production server answers 404 and the UI
 * keeps its normal sign-in experience.
 */
export async function detectDevMock(
  endpoint: string,
  fetchImpl?: FetchLike,
): Promise<DevMockInfo | null> {
  // Apply the same endpoint policy as every other call *before* any request:
  // an invalid, non-root-path, or non-loopback (without the explicit LAN
  // opt-in) URL produces no fetch at all. `parseEndpoint` also canonicalizes
  // the origin, so a trailing slash never becomes a double slash.
  let origin: string
  try {
    origin = parseEndpoint(endpoint).http
  } catch {
    return null
  }
  try {
    // A redirect could send an allowed loopback origin to any other target.
    // Refuse to follow one at all, so a redirected disallowed host is never
    // contacted.
    const response = await fetcher(fetchImpl)(`${origin}/v1/dev/info`, {
      redirect: 'error',
    })
    if (!response.ok) return null
    const body = (await response.json()) as Partial<DevMockInfo>
    if (body.mode !== 'dev-mock' || !Array.isArray(body.accounts)) return null
    return body as DevMockInfo
  } catch {
    return null
  }
}

export interface DevIncomingRequest {
  peer: string
  text: string
  with_image?: boolean
  with_file?: boolean
}

async function devPost(
  endpoint: string,
  token: string,
  path: string,
  payload: unknown,
  fetchImpl?: FetchLike,
): Promise<unknown> {
  const response = await fetcher(fetchImpl)(`${endpoint}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload),
  })
  const text = await response.text()
  const body = text ? (JSON.parse(text) as unknown) : undefined
  if (!response.ok) {
    const detail =
      typeof body === 'object' && body !== null && 'message' in body
        ? String((body as { message: unknown }).message)
        : `HTTP ${response.status}`
    throw new Error(detail)
  }
  return body
}

/** Inject a simulated incoming text, image or file for the signed-in account. */
export async function injectDevIncoming(
  endpoint: string,
  token: string,
  request: DevIncomingRequest,
  fetchImpl?: FetchLike,
): Promise<void> {
  await devPost(endpoint, token, '/v1/dev/incoming', request, fetchImpl)
}

/** Set the signed-in account's simulated RTX connection flag. */
export async function setDevConnection(
  endpoint: string,
  token: string,
  connected: boolean,
  fetchImpl?: FetchLike,
): Promise<void> {
  await devPost(endpoint, token, '/v1/dev/connection', { connected }, fetchImpl)
}

export type DevTextFault = 'refused_receipt' | 'reply_timeout' | 'forced_close'

/**
 * Queue one simulated legacy send failure for the next directory-peer send, or
 * clear it with `null`.
 *
 * The server consumes it only when a send actually reaches the loopback peer, so
 * a native dev-to-dev message never spends it.
 */
export async function setDevFault(
  endpoint: string,
  token: string,
  fault: DevTextFault | null,
  fetchImpl?: FetchLike,
): Promise<void> {
  await devPost(endpoint, token, '/v1/dev/fault', { fault: fault ?? 'none' }, fetchImpl)
}

export type DevAttachmentFault =
  | 'upload_refused'
  | 'upload_drop'
  | 'download_refused'
  | 'download_truncate'
  | 'download_size_mismatch'
  | 'download_delay'

/**
 * Queue one simulated loopback file-service failure, or clear it with `null`.
 *
 * Upload faults are consumed only by an upload that reaches the synthetic
 * port-8003 peer; download faults only by an inbound descriptor download.
 * Native dev-to-dev attachments never spend one.
 */
export async function setDevAttachmentFault(
  endpoint: string,
  token: string,
  fault: DevAttachmentFault | null,
  fetchImpl?: FetchLike,
): Promise<void> {
  await devPost(
    endpoint,
    token,
    '/v1/dev/attachment-fault',
    { fault: fault ?? 'none' },
    fetchImpl,
  )
}

export type DevDirectoryScenario =  | 'seeded'
  | 'empty'
  | 'refused'
  | 'truncated'
  | 'delayed'

export interface DevDirectoryRequest {
  scenario: DevDirectoryScenario
  members?: number
  departments?: number
}

export interface DevDirectoryResult {
  scenario: DevDirectoryScenario
  members: number
  departments: number
  status: {
    state: string
    failure_code?: string
    member_count: number
    department_count: number
  }
}

/**
 * Select the synthetic directory fixture/scenario and start one real sync.
 *
 * The server applies the same coalescing cooldown as any other refresh, so a
 * call made immediately after a completed sync may return the current status
 * without starting a second transfer.
 */
export async function setDevDirectory(
  endpoint: string,
  token: string,
  request: DevDirectoryRequest,
  fetchImpl?: FetchLike,
): Promise<DevDirectoryResult> {
  return (await devPost(
    endpoint,
    token,
    '/v1/dev/directory',
    request,
    fetchImpl,
  )) as DevDirectoryResult
}
