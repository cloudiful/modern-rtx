import { outcomeCopy } from '../copy'
import type { GatewayOutcome, Route, User } from './types'

/** The route the server selects for messages to this contact. */
export function contactRoute(contact: User): Route {
  return contact.native_enrolled ? 'native' : 'legacy_gateway'
}

/** Label for a route, used for the per-contact route badge. */
export function routeLabel(route: Route): string {
  if (route === 'native') return outcomeCopy.routeNative
  return outcomeCopy.routeLegacy
}

/**
 * The caveat behind a short outcome label, for a `title` tooltip.
 *
 * Only acceptance and an unresolved dispatch need one: every other label
 * already says what happened.
 */
export function outcomeHint(route: Route, outcome: GatewayOutcome): string | undefined {
  if (route !== 'native' && outcome === 'accepted') return outcomeCopy.acceptedHint
  if (route !== 'native' && outcome === 'pending') return outcomeCopy.pendingHint
  return undefined
}

/**
 * Label for a stored message outcome.
 *
 * The label always reflects the server's canonical record: a simulated gateway
 * receipt is never presented as a legacy delivery, and an accepted legacy
 * frame is never presented as a message the human peer received or read.
 * Chinese wording keeps the same limit: `accepted` says the old server accepted
 * the frame, not that anybody received or read it.
 */
export function outcomeLabel(route: Route, outcome: GatewayOutcome): string {
  if (route === 'native') return outcomeCopy.routeNative
  if (outcome === 'unavailable') return outcomeCopy.gatewayUnavailable
  if (outcome === 'unreachable') return outcomeCopy.unreachable
  if (outcome === 'connection_lost') return outcomeCopy.connectionLost
  if (outcome === 'not_encodable') return outcomeCopy.notEncodable
  if (outcome === 'accepted') return outcomeCopy.accepted
  if (outcome === 'refused') return outcomeCopy.refused
  if (outcome === 'prelude_refused') return outcomeCopy.preludeRefused
  if (outcome === 'image_upload_failed') return outcomeCopy.imageUploadFailed
  if (outcome === 'file_upload_failed') return outcomeCopy.fileUploadFailed
  if (outcome === 'pending') return outcomeCopy.pending
  if (outcome === 'unrecognised_reply') return outcomeCopy.unrecognisedReply
  if (outcome === 'reply_timeout') return outcomeCopy.replyTimeout
  if (outcome === 'received') return outcomeCopy.received
  if (outcome === 'delivery_not_implemented') return outcomeCopy.deliveryNotImplemented
  if (outcome === 'simulated') return outcomeCopy.simulated
  return outcomeCopy.routeLegacy
}
