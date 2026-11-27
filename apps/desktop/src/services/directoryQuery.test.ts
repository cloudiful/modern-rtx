import { describe, expect, it } from 'vitest'

import { DirectoryQueryCoordinator } from './directoryQuery'

describe('DirectoryQueryCoordinator', () => {
  it('aborts the previous request when a newer one starts', () => {
    const coordinator = new DirectoryQueryCoordinator()
    const first = coordinator.start()
    expect(first.signal.aborted).toBe(false)
    const second = coordinator.start()
    expect(first.signal.aborted).toBe(true)
    expect(second.signal.aborted).toBe(false)
  })

  it('drops every generation but the newest', () => {
    const coordinator = new DirectoryQueryCoordinator()
    const first = coordinator.start()
    const second = coordinator.start()
    expect(coordinator.isCurrent(first.generation)).toBe(false)
    expect(coordinator.isCurrent(second.generation)).toBe(true)
  })

  it('invalidates the running request on cancel', () => {
    const coordinator = new DirectoryQueryCoordinator()
    const request = coordinator.start()
    coordinator.cancel()
    expect(request.signal.aborted).toBe(true)
    expect(coordinator.isCurrent(request.generation)).toBe(false)
  })
})
