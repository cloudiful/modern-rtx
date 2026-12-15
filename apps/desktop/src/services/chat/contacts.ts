import { ApiError } from '../nativeAdapter'
import { describeError } from './errors'

export async function mutateContact(
  request: () => Promise<unknown>,
  conflict: string,
  service: {
    generation: () => number
    update: (patch: { error: string }) => void
    refreshSidebar: () => void
    isUnauthorized: (cause: unknown) => boolean
    expire: () => Promise<void>
  },
): Promise<boolean> {
  const gen = service.generation()
  try {
    await request()
    if (gen !== service.generation()) return false
    service.update({ error: '' })
    service.refreshSidebar()
    return true
  } catch (cause) {
    if (gen !== service.generation()) return false
    if (service.isUnauthorized(cause)) {
      void service.expire()
      return false
    }
    service.update({
      error:
        cause instanceof ApiError && cause.status === 409
          ? conflict
          : describeError(cause),
    })
    return false
  }
}
