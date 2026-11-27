# Documentation index

This index covers the documentation shipped with the exported source tree. It is
split into running the project, native behavior, and the legacy wire
specifications. The legacy specifications describe the codecs implemented in
this repository; they do not claim interoperability with a real RTX deployment.

## Running and development

- [`../README.md`](../README.md) — quick start and project overview.
- [`../README.zh-CN.md`](../README.zh-CN.md) — 中文快速开始。
- [`development.md`](development.md) — prerequisites, dependency install, offline
  preconditions, tests and troubleshooting.
- [`dev-mock.md`](dev-mock.md) — the no-RTX development mock: accounts, loopback
  8000/8003/8010 paths, faults, persistence and omissions.
- [`dev-backend.md`](dev-backend.md) — Windows backend rebuild/restart helper.
- [`../STATUS.md`](../STATUS.md) — current implementation status and limitations.

## Native behavior

- [`native-architecture.md`](native-architecture.md) — components and trust
  boundary.
- [`persistence.md`](persistence.md) — message, session and directory store.
- [`image-storage.md`](image-storage.md) — attachment bytes and backup rules.
- [`live-messaging.md`](live-messaging.md) — outbound/inbound live messaging
  behavior on the legacy path.
- [`live-chat-frame.md`](live-chat-frame.md) — the `0x0c00`/`0x0c01` chat frame
  as implemented.
- [`info-server-8010.md`](info-server-8010.md) — the 8010 info-server client
  behavior in this repository.
- [`legacy-server-handshake.md`](legacy-server-handshake.md) — the loopback
  legacy LOGIN simulator.
- [`module-probe-endpoint.md`](module-probe-endpoint.md) — optional module-RPC
  probe endpoint.

## Native protocol

- [`../protocol/native-protocol.md`](../protocol/native-protocol.md) — HTTP and
  WebSocket protocol v1.
- [`../protocol/native-openapi.json`](../protocol/native-openapi.json) —
  generated OpenAPI document.

## Legacy wire specifications

Framing, protection and session:

- [`legacy-framing.md`](../protocol/legacy-framing.md)
- [`legacy-protection.md`](../protocol/legacy-protection.md)
- [`legacy-transport.md`](../protocol/legacy-transport.md)
- [`legacy-continuation.md`](../protocol/legacy-continuation.md)
- [`headless-loopback.md`](../protocol/headless-loopback.md)

Login and prelogin:

- [`legacy-prelogin.md`](../protocol/legacy-prelogin.md)
- [`legacy-prelogin-response.md`](../protocol/legacy-prelogin-response.md)
- [`legacy-prelogin-receive.md`](../protocol/legacy-prelogin-receive.md)
- [`legacy-prelogin-status1.md`](../protocol/legacy-prelogin-status1.md)
- [`legacy-login-exchange.md`](../protocol/legacy-login-exchange.md)
- [`legacy-login-response.md`](../protocol/legacy-login-response.md)
- [`legacy-login-receive.md`](../protocol/legacy-login-receive.md)
- [`legacy-login-selector1.md`](../protocol/legacy-login-selector1.md)
- [`legacy-login-selector2.md`](../protocol/legacy-login-selector2.md)
- [`legacy-login-selector3.md`](../protocol/legacy-login-selector3.md)

Messages, attachments and offline records:

- [`legacy-message-c00.md`](../protocol/legacy-message-c00.md)
- [`legacy-message-0701.md`](../protocol/legacy-message-0701.md)
- [`legacy-rtxmsg-xml.md`](../protocol/legacy-rtxmsg-xml.md)
- [`legacy-property-xml.md`](../protocol/legacy-property-xml.md)
- [`legacy-offmsg-txt.md`](../protocol/legacy-offmsg-txt.md)
- [`offline-conversation.md`](../protocol/offline-conversation.md)
