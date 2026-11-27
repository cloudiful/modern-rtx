import { describe, expect, it } from 'vitest'

import { contactRoute, outcomeHint, outcomeLabel, routeLabel } from './outcomes'
import type { GatewayOutcome, User } from './types'

/**
 * Every outcome the server can return.
 *
 * The annotation is the guard: if the backend gains a variant and the generated
 * types pick it up, this object stops type-checking until the label below is
 * added, so a new outcome can never ship with no UI wording.
 */
const ALL_OUTCOMES: Record<GatewayOutcome, true> = {
  not_applicable: true,
  simulated: true,
  unavailable: true,
  unreachable: true,
  connection_lost: true,
  not_encodable: true,
  accepted: true,
  refused: true,
  prelude_refused: true,
  image_upload_failed: true,
  file_upload_failed: true,
  pending: true,
  unrecognised_reply: true,
  reply_timeout: true,
  delivery_not_implemented: true,
  received: true,
}

/** The exact wording each outcome gets on a legacy route. */
const EXPECTED: Record<GatewayOutcome, string> = {
  // Not produced on a legacy route; the fallback wording keeps the badge honest.
  not_applicable: '旧服务器',
  simulated: '模拟回执',
  unavailable: '网关不可用',
  unreachable: '服务器不可达',
  connection_lost: '连接已断开',
  not_encodable: '无法发送',
  accepted: '服务器已接受',
  refused: '发送被拒绝',
  prelude_refused: '连接前校验被拒绝',
  image_upload_failed: '图片上传失败',
  file_upload_failed: '文件上传失败',
  pending: '结果未知',
  unrecognised_reply: '回应无法识别',
  reply_timeout: '等待回应超时',
  delivery_not_implemented: '未发送（旧记录）',
  received: '已收到',
}

describe('outcome labels', () => {
  it('gives every gateway outcome a short, non-empty label', () => {
    for (const outcome of Object.keys(ALL_OUTCOMES) as GatewayOutcome[]) {
      const label = outcomeLabel('legacy_gateway', outcome)
      expect(label.length, outcome).toBeGreaterThan(0)
      expect(label.length, outcome).toBeLessThanOrEqual(12)
      expect(label, outcome).toBe(EXPECTED[outcome])
    }
  })

  it('never presents acceptance as delivery or as a read receipt', () => {
    const label = outcomeLabel('legacy_gateway', 'accepted')
    expect(label).not.toMatch(/已送达|已读|收到/)
    expect(label).toBe('服务器已接受')
    // The caveat is not lost: it is the tooltip for the same badge.
    expect(outcomeHint('legacy_gateway', 'accepted')).toMatch(/不代表对方收到或读过/)
  })

  it('presents an unresolved dispatch as unknown, not as accepted', () => {
    const label = outcomeLabel('legacy_gateway', 'pending')
    expect(label).toBe('结果未知')
    expect(label).not.toMatch(/已接受|已送达|已发送/)
    expect(outcomeHint('legacy_gateway', 'pending')).toMatch(/不会自动重发/)
  })

  it('distinguishes a refused prelude from a refused chat frame', () => {
    const refused = outcomeLabel('legacy_gateway', 'refused')
    const prelude = outcomeLabel('legacy_gateway', 'prelude_refused')
    expect(prelude).not.toBe(refused)
    // The prelude refusal is about the login exchange before the chat frame,
    // so the label must not claim the message itself was refused.
    expect(prelude).not.toMatch(/发送被拒绝/)
    expect(prelude).toMatch(/校验/)
  })

  it('does not leak internal gateway vocabulary into user labels', () => {
    for (const outcome of ['prelude_refused', 'reply_timeout'] as GatewayOutcome[]) {
      const label = outcomeLabel('legacy_gateway', outcome)
      expect(label).not.toMatch(/prelude|前置帧|回包|未实现/)
    }
  })

  it('keeps the simulated receipt clearly simulated', () => {
    expect(outcomeLabel('legacy_gateway', 'simulated')).toMatch(/模拟/)
    expect(outcomeLabel('legacy_gateway', 'simulated')).not.toMatch(/已接受|已送达/)
  })

  it('labels a native route as the local service regardless of outcome', () => {
    expect(outcomeLabel('native', 'not_applicable')).toBe('本服务内')
    expect(outcomeHint('native', 'accepted')).toBeUndefined()
  })
})

describe('route labels', () => {
  it('labels a non-native route as the old server, never as simulated', () => {
    expect(routeLabel('native')).toBe('本服务内')
    expect(routeLabel('legacy_gateway')).toBe('旧服务器')
    expect(routeLabel('legacy_inbound')).toBe('旧服务器')
    expect(routeLabel('legacy_gateway')).not.toMatch(/模拟/)
  })

  it('derives the route from native enrollment', () => {
    const enrolled: User = {
      user_id: 'lisi',
      display_name: 'Lisi',
      realm: 'rtx',
      native_enrolled: true,
    }
    const legacy: User = {
      user_id: 'peer-account',
      display_name: 'peer-account',
      realm: 'rtx',
      native_enrolled: false,
    }
    expect(contactRoute(enrolled)).toBe('native')
    expect(contactRoute(legacy)).toBe('legacy_gateway')
  })
})
