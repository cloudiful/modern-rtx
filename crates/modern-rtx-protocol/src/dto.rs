//! Wire data transfer objects for the native protocol.
//!
//! These types are shared by the server and by generated clients. HTTP request
//! bodies use `deny_unknown_fields` so that fields the server owns (notably the
//! sender identity) cannot be smuggled in by a client.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Response of `GET /health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    pub protocol_version: u32,
}

/// Account realm: whose directory an account belongs to.
///
/// Display names are never keys; the stable `user_id` is the account identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Realm {
    /// The real RTX account realm.
    Rtx,
}

/// Server-selected route of an accepted message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Recipient is enrolled in the native system; the message stays native.
    Native,
    /// Recipient is not enrolled; the message is handed to the legacy gateway.
    LegacyGateway,
    /// The message arrived through the legacy gateway instead of being sent
    /// into it: the legacy server pushed it to the bound account's session.
    LegacyInbound,
}

/// Outcome of the server-side gateway for a legacy-routed message.
///
/// A simulated outcome is **not** legacy delivery or read.
///
/// `accepted` is the strongest claim this enum makes about a real legacy
/// server: the server answered the chat frame with the observed status byte
/// `0x01`. It does **not** claim that the peer received, displayed or read the
/// message, nor that the frame reached the intended recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GatewayOutcome {
    /// No gateway was involved (native route).
    NotApplicable,
    /// The mock gateway returned a simulated receipt; no real delivery occurred.
    Simulated,
    /// No usable gateway for this account (not configured, or the fail-closed
    /// mock); the message was not handed off.
    Unavailable,
    /// The gateway is configured for the account but the connection or legacy
    /// LOGIN handshake failed; the message was not handed off.
    Unreachable,
    /// The legacy session ended while the message was being sent. The frames
    /// may or may not have reached the peer; the answer is unknown.
    ConnectionLost,
    /// The message could not be encoded into the legacy frame shape (an
    /// oversized body, an unusable account name); nothing was sent.
    NotEncodable,
    /// The legacy server answered the chat frame with the status byte `0x01`.
    ///
    /// This claims server-side acceptance of the frame only. It does not claim
    /// delivery to, receipt by or reading by the human peer.
    Accepted,
    /// The legacy server answered the chat frame with the status byte `0x02`.
    Refused,
    /// The server answered, but the reply body was empty or carried a status
    /// byte this implementation does not recognise; acceptance is not claimed.
    UnrecognisedReply,
    /// No reply arrived before the deadline. The frames were written, but the
    /// server's answer is unknown.
    ReplyTimeout,
    /// The legacy server refused one of the two prelude frames of the message.
    ///
    /// The chat frame is written after the session-update and login-mode
    /// preludes, so a refused prelude makes the chat frame meaningless: the
    /// message is reported as failed rather than as accepted. The outcome
    /// names the prelude, not the chat frame.
    PreludeRefused,
    /// The image upload on the file service did not complete, so the `<Img>`
    /// descriptor was never sent and the chat frame was not written.
    ImageUploadFailed,
    /// The ordinary-file upload on the file service did not complete, so the
    /// `<File>` descriptor was never sent and the chat frame was not written.
    FileUploadFailed,
    /// The message row was durably stored before the legacy gateway was asked
    /// to send it, and no gateway result has been recorded.
    ///
    /// This is the pre-dispatch state: it makes the idempotency key durable
    /// before anything reaches the wire, so a crash, a cancellation or a
    /// storage failure after the gateway accepted cannot erase the record and
    /// make a retry send a second frame. It claims **nothing** about the wire —
    /// the frames may or may not have been written. Such a row is never
    /// re-dispatched automatically; a caller that needs a new attempt uses a
    /// new `client_message_id`.
    Pending,
    /// A live legacy session is held for the account, but message delivery is
    /// not implemented in this phase; nothing was sent to the legacy network.
    ///
    /// Retained so rows written before the live send path stay readable; the
    /// live gateway no longer produces it.
    DeliveryNotImplemented,
    /// The legacy server pushed this message to the bound account's session.
    ///
    /// It claims that the frame arrived on our own session. It does not claim
    /// that the peer composed it, that it was displayed, or that anybody read
    /// it.
    Received,
}

/// An account known to the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct User {
    pub user_id: String,
    pub display_name: String,
    pub realm: Realm,
    /// Whether this account is activated (enrolled) in the native system.
    pub native_enrolled: bool,
}

/// Request body of `POST /v1/sessions`.
///
/// A sign-in is always a real RTX sign-in: the account name, the RTX server
/// address and the password are all required. A request that omits any of them
/// is rejected with a `400` that names the missing fields, before any
/// connection is attempted.
///
/// The `Debug` implementation is written by hand and never prints the
/// password: a derived `Debug` would make an incidental `{:?}` in a log line
/// or a test failure message leak it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {
    /// The RTX account name to sign in as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = true, nullable = false)]
    pub user_id: Option<String>,
    /// RTX server host: a bare hostname or IP literal, never a URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = true, nullable = false)]
    pub server_host: Option<String>,
    /// RTX server TCP port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = true, nullable = false)]
    pub server_port: Option<u16>,
    /// The RTX password.
    ///
    /// It must be **ASCII-only** and at most **16 characters** for the same
    /// reason the credential derivation enforces: this build has no code-page
    /// converter, so a non-ASCII password would derive digests the legacy
    /// server rejects. It lives only in this request body: it is never echoed,
    /// stored, logged or put in a URL, and only the derived compatibility
    /// digests are persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = true, nullable = false)]
    pub password: Option<String>,
}

impl core::fmt::Debug for CreateSessionRequest {
    /// Prints the request without its password.
    ///
    /// The password is replaced by a fixed marker: it is never rendered, not
    /// even in part, and not even its length.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CreateSessionRequest")
            .field("user_id", &self.user_id)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field(
                "password",
                &match self.password {
                    Some(_) => "<redacted>",
                    None => "<absent>",
                },
            )
            .finish()
    }
}

/// Response of `POST /v1/sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreateSessionResponse {
    pub token: String,
    pub user: User,
    pub expires_at: String,
    pub protocol_version: u32,
    /// Whether a live legacy RTX session is held for the account.
    ///
    /// A successful credential sign-in holds the session whose LOGIN verified
    /// the password, so it answers `true`; a session issued without a live
    /// connection answers `false`.
    pub session_connected: bool,
}

/// Response of `GET /v1/session`.
///
/// It lets a client revalidate a token it persisted earlier: it carries the
/// caller's identity and expiry, mirroring [`CreateSessionResponse::user`], but
/// never the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SessionResponse {
    /// The identity the token authenticates.
    pub user: User,
    /// Absolute expiry of the session, RFC 3339 UTC.
    pub expires_at: String,
    pub protocol_version: u32,
    /// Whether a live legacy RTX session is held for the account.
    pub session_connected: bool,
}

/// Where an address-book entry came from.
///
/// `rtx` entries are derived from real traffic and are read-only here; `manual`
/// entries were added by the user and support a local remark and deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContactSource {
    /// Written by traffic into (or out of) the legacy gateway.
    Rtx,
    /// Added explicitly by the user.
    Manual,
}

/// One address-book entry.
///
/// `remark` is a local label. It is never sent on the wire and never changes how
/// a message is addressed or routed; it only changes how the entry is shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Contact {
    /// The peer's RTX account name.
    pub user_id: String,
    /// The name traffic carried (or the account name for a manual contact).
    pub display_name: String,
    pub realm: Realm,
    /// Whether the peer is an activated native account.
    pub native_enrolled: bool,
    /// Which address book owns this entry.
    pub source: ContactSource,
    /// The user's local label for a manual contact, absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
}

/// Response of `GET /v1/contacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ContactsResponse {
    pub contacts: Vec<Contact>,
}

/// One flat read-only directory entry: the addressable account and its name.
///
/// There is deliberately no department field: the source document carries
/// department ids only, without a name or a parent, so a tree would have to be
/// invented. The original casing of both strings is preserved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DirectoryEntry {
    /// The account (`NICK`); the identity a chat is opened to.
    pub account: String,
    /// The display name (`NAME`).
    pub display_name: String,
}

/// Synchronisation state of one account's RTX directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DirectoryStatus {
    /// `never`, `synced`, `failed` or `syncing`.
    pub state: String,
    /// The bounded failure code of the last attempt, when it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    /// Members in the stored snapshot.
    pub member_count: usize,
    /// Departments in the stored snapshot (membership evidence only).
    pub department_count: usize,
    /// When the stored snapshot was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_at: Option<String>,
    /// When the last attempt ended, if one ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<String>,
}

/// Response of `GET /v1/directory`.
///
/// The snapshot is paged: `entries` is at most 100 rows, and `offset` echoes
/// the requested window. A caller pages until it receives fewer than `limit`
/// rows. The counts come from the stored snapshot, never from the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DirectoryResponse {
    /// Current sync status and counts.
    pub status: DirectoryStatus,
    /// One page of entries, ordered by account.
    pub entries: Vec<DirectoryEntry>,
    /// Requested offset.
    pub offset: usize,
    /// Requested limit (bounded to 100).
    pub limit: usize,
}

/// Response of `POST /v1/directory/refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DirectoryRefreshResponse {
    /// The status right after the request was accepted.
    pub status: DirectoryStatus,
}

/// Response of `GET /v1/peers`.
/// The peers are derived from real traffic: names the caller addressed into the
/// legacy gateway, peers that pushed messages to the caller, and manual
/// contacts the caller added. The RTX server's own roster is not synced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PeersResponse {
    pub peers: Vec<Contact>,
}

/// Request body of `POST /v1/contacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AddContactRequest {
    /// The RTX account name to add.
    pub peer_id: String,
    /// Optional local remark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
}

/// Request body of `PATCH /v1/contacts/{peer}`.
///
/// `null` (or an absent field) clears the remark. Only a manual contact can be
/// edited; an RTX-derived peer answers `409`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpdateContactRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
}

/// Response of `PATCH /v1/contacts/{peer}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpdateContactResponse {
    pub contact: Contact,
}

/// Response of `DELETE /v1/contacts/{peer}`.
///
/// The contact entry is removed; its messages are **not**. The history stays
/// readable through `GET /v1/messages?peer=`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeleteContactResponse {
    pub removed: bool,
}

/// Response of `DELETE /v1/conversations/{peer}`.
///
/// `removed` is the number of the caller's messages deleted. The peer's own
/// rows (another caller's copy) and the address-book entry are untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeleteConversationResponse {
    pub removed: usize,
}

/// One conversation in the caller's sidebar.
///
/// The peer is computed server-side from `(sender_id, recipient_id)` against
/// the caller, so a client never has to decide which side is "the other one".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ConversationSummary {
    /// The other participant of the thread.
    pub peer_id: String,
    /// Instant of the newest message in the thread, RFC 3339 UTC.
    pub last_message_at: String,
    /// Bounded preview of the newest message body.
    pub last_body: String,
    /// Route stored with the newest message.
    pub last_route: Route,
    /// Whether the peer is an activated native account.
    pub native: bool,
}

/// Response of `GET /v1/conversations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ConversationsResponse {
    pub conversations: Vec<ConversationSummary>,
}

/// Whether a stored message has an inline image, and its shape.
///
/// The bytes are served by the authenticated message-image route; they are
/// never part of the message JSON, and the legacy transfer `KEY` is never
/// stored in or returned by this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MessageImageInfo {
    /// Media type of the stored image, for example `image/png`.
    pub content_type: String,
    /// Stored image size in bytes.
    pub byte_len: u32,
}

/// Whether a stored message has an inline file, and its display name.
///
/// The bytes are served by the authenticated message-file route; they are never
/// part of the message JSON, and the legacy transfer `KEY` is never stored in or
/// returned by this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MessageFileInfo {
    /// Display name the sender attached, already a validated basename.
    pub file_name: String,
    /// Stored file size in bytes.
    pub byte_len: u32,
}

/// A server-accepted message.
///
/// `sender_id` is always derived server-side from the session token. A message
/// being server-accepted is not a delivery or read receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Message {
    pub message_id: String,
    pub client_message_id: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub conversation: String,
    pub body: String,
    pub created_at: String,
    /// Route chosen once when the message was first accepted; immutable on retry.
    pub route: Route,
    /// Gateway outcome stored with the route; `not_applicable` for a native route.
    pub gateway_outcome: GatewayOutcome,
    /// Inline image metadata, when the message carried a received image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<MessageImageInfo>,
    /// Inline ordinary-file metadata, when the message carried a received file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<MessageFileInfo>,
}

/// Request body of `POST /v1/messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendMessageRequest {
    pub client_message_id: String,
    pub recipient_id: String,
    pub body: String,
    /// An optional image to upload to RTX and announce with the message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<SendMessageImage>,
    /// An optional ordinary file to upload to RTX and announce with the message.
    ///
    /// At most one of `image` and `file` may be set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<SendMessageFile>,
}

/// One outbound ordinary file attached to a message request.
///
/// The bytes are transported as standard base64 inside the authenticated JSON
/// body and bounded before decode. `file_name` is the display name; the server
/// validates it as a basename and never uses it as a filesystem path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendMessageFile {
    /// Display name of the file, for example `quarterly report.pdf`.
    pub file_name: String,
    /// Standard base64 of the file bytes.
    pub data_base64: String,
}

/// One outbound image attached to a message request.
///
/// The bytes are transported as standard base64 inside the authenticated JSON
/// body. The server bounds the decoded length, derives the media type from the
/// bytes rather than trusting a caller string, and never uses this payload as a
/// file path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendMessageImage {
    /// Standard base64 of the image bytes.
    pub data_base64: String,
}

/// Response of `GET /v1/messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MessagesResponse {
    pub messages: Vec<Message>,
}

/// Response of `POST /v1/logout`.
///
/// The account-wide logout revokes every web session that existed when the
/// request arrived and suppresses the stored legacy binding, so no queued send
/// or background reconnect can sign the account back in. The response is
/// honest about a race: when a sign-in completed after the logout request,
/// that newer session survives and `signed_out` is `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LogoutResponse {
    /// Session rows removed by this request.
    pub revoked_sessions: usize,
    /// Whether the account is now signed out account-wide.
    pub signed_out: bool,
}

/// Request body of `POST /v1/analysis/module`.
///
/// The endpoint is a reverse-engineering probe for the legacy module RPC. It
/// is only routed when the server was started with the module-probe variable
/// enabled; otherwise the path does not exist at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleProbeRequest {
    /// The module class and type, for example `Tencent.RTX.OrgStruct`.
    pub module: String,
    /// The module command, for example `GET_ORGSTRUCT_SORT_STRATEGY`.
    ///
    /// A command whose name starts with `DEL_` is refused: the probe never
    /// deletes anything.
    pub command: String,
    /// The module's opaque recipient byte.
    ///
    /// It defaults to the value observed for the module: `248` (`0xf8`) for
    /// `Tencent.RTX.OrgStruct`, `92` (`0x5c`) for `Tencent.RTX.RTXCPro` and `0`
    /// for every other module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recip: Option<u8>,
    /// The receiver-list token, for example a braced GUID.
    ///
    /// It defaults to the caller's own RTX account name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver: Option<String>,
    /// How long to keep reading replies, in milliseconds.
    ///
    /// It is clamped to `200..=30000` and defaults to `5000`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
    /// The extra property items, appended after the `Command` item.
    ///
    /// Some commands need the identity of the message they ask for, for
    /// example `GET_OFFMSG_TXT_EX3` and its `MsgID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<ModuleProbeArgs>,
    /// How many plaintext bytes a rendered reply carries.
    ///
    /// It is clamped to `128..=65536` and defaults to `512`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
}

/// One extra property item of a module request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleProbeArg {
    /// The item key, for example `MsgID`.
    pub key: String,
    /// The item value.
    pub value: String,
}

/// The extra property items of a module request.
///
/// The items are kept in the order the request body listed them. The container
/// is a **sequence**, not a hash map: most JSON parsers do not preserve the
/// order of an object's members, and the request document has to carry the
/// items in the order the caller wrote them, so that the same request always
/// produces the same bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModuleProbeArgs {
    /// The items, in the order the request body listed them.
    pub items: Vec<ModuleProbeArg>,
}

impl Serialize for ModuleProbeArgs {
    /// Writes the items as a JSON object, in order.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(self.items.len()))?;
        for item in &self.items {
            map.serialize_entry(&item.key, &item.value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for ModuleProbeArgs {
    /// Reads a JSON object into its items, in the order the body listed them.
    ///
    /// The deserializer yields the members in document order, so the items
    /// keep the order the caller wrote.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ArgsVisitor;

        impl<'de> serde::de::Visitor<'de> for ArgsVisitor {
            type Value = ModuleProbeArgs;

            fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str("an object of extra module request items")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some((key, value)) = access.next_entry::<String, String>()? {
                    items.push(ModuleProbeArg { key, value });
                }
                Ok(ModuleProbeArgs { items })
            }
        }

        deserializer.deserialize_map(ArgsVisitor)
    }
}

impl utoipa::PartialSchema for ModuleProbeArgs {
    /// Describes the container as an object of string values.
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        std::collections::BTreeMap::<String, String>::schema()
    }
}

impl ToSchema for ModuleProbeArgs {
    /// Registers the container's schema under its own name.
    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        schemas.push((
            Self::name().to_string(),
            <Self as utoipa::PartialSchema>::schema(),
        ));
    }

    /// The schema name of the container.
    fn name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ModuleProbeArgs")
    }
}

/// The frame the probe put on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ModuleProbeSent {
    /// The frame's sequence number.
    pub sequence: u16,
    /// The module class the frame carried.
    pub class: String,
    /// The opaque recipient byte the frame carried.
    pub recip: u8,
    /// The receiver-list token the frame carried.
    pub receiver: String,
}

/// One module reply the server pushed back during the probe window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ModuleProbeReply {
    /// The frame's command word, for example `0x0c01`.
    pub command_word: String,
    /// The module class the payload carried, when it carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// The echoed request GUID, when the payload carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// The `Command` item of the payload, when it carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_item: Option<String>,
    /// The decrypted payload as hexadecimal, bounded to the first 512 bytes.
    pub plaintext_hex: String,
    /// The decrypted payload as printable UTF-16 text.
    pub plaintext_text: String,
}

/// One status reply the server pushed back during the probe window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ModuleProbeStatusReply {
    /// The frame's command word, for example `0x0c00`.
    pub command_word: String,
    /// The status the reply carried, for example `accepted`.
    pub status: String,
}

/// Response of `POST /v1/analysis/module`.
///
/// It carries the frame the probe sent and whatever the server answered while
/// the window was open. It never carries a key, a seed, a digest or a session
/// token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ModuleProbeResponse {
    /// The frame the probe sent.
    pub sent: ModuleProbeSent,
    /// The module replies that correlate with this probe: a reply carries the
    /// probe's receiver token, or its class equals the requested module.
    pub replies: Vec<ModuleProbeReply>,
    /// The module replies that correlate with neither: a late answer of an
    /// earlier probe, for example. They are rendered, never dropped.
    pub unrelated: Vec<ModuleProbeReply>,
    /// The status replies that arrived during the window.
    pub status_replies: Vec<ModuleProbeStatusReply>,
}

/// Bounded, machine-readable error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    Unauthorized,
    ForbiddenOrigin,
    NotFound,
    Conflict,
    CapacityExceeded,
    UnsupportedProtocol,
    PayloadTooLarge,
    ProviderUnavailable,
    Internal,
}

impl ErrorCode {
    /// Stable wire string for this code.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::ForbiddenOrigin => "forbidden_origin",
            ErrorCode::NotFound => "not_found",
            ErrorCode::Conflict => "conflict",
            ErrorCode::CapacityExceeded => "capacity_exceeded",
            ErrorCode::UnsupportedProtocol => "unsupported_protocol",
            ErrorCode::PayloadTooLarge => "payload_too_large",
            ErrorCode::ProviderUnavailable => "provider_unavailable",
            ErrorCode::Internal => "internal",
        }
    }
}

/// Error body returned by the HTTP surface and (as a frame) by WebSocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ErrorResponse {
    pub code: ErrorCode,
    pub message: String,
}

/// First and only client-originated WebSocket frame schema.
///
/// The client must send exactly one [`ClientFrame::Authenticate`] frame directly
/// after the upgrade; the server then emits [`ServerFrame::Ready`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientFrame {
    Authenticate {
        token: String,
        protocol_version: u32,
    },
}

/// Server-originated WebSocket frame schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Ready {
        user: User,
        protocol_version: u32,
    },
    Message {
        message: Message,
    },
    /// Nonsensitive invalidation signal: the account directory changed.
    ContactsChanged,
    /// Nonsensitive invalidation signal: the RTX directory snapshot changed.
    ///
    /// It is sent to the account whose sync committed the snapshot, so a client
    /// refetches the first page instead of trusting a stale list.
    DirectoryChanged,
    /// The account was signed out account-wide, possibly from another client.
    ///
    /// The server sends this frame before closing the socket so a revoked
    /// client clears its local state instead of believing it is still signed
    /// in. It carries no account data.
    AccessRevoked,
    Error {
        code: ErrorCode,
        message: String,
    },
}

impl ServerFrame {
    /// Whether this frame may be delivered to a session owned by `user_id`.
    ///
    /// Only the sender and the recipient of a message observe its event; a
    /// directory change is nonsensitive and reaches every authenticated client.
    pub fn visible_to(&self, user_id: &str) -> bool {
        match self {
            ServerFrame::Message { message } => {
                message.sender_id == user_id || message.recipient_id == user_id
            }
            ServerFrame::Ready { .. }
            | ServerFrame::ContactsChanged
            | ServerFrame::DirectoryChanged
            | ServerFrame::AccessRevoked
            | ServerFrame::Error { .. } => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_frame_round_trips() {
        let frame = ClientFrame::Authenticate {
            token: "abc".to_string(),
            protocol_version: 1,
        };
        let json = serde_json::to_string(&frame).unwrap();
        assert_eq!(
            json,
            r#"{"type":"authenticate","token":"abc","protocol_version":1}"#
        );
        let parsed: ClientFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, frame);
    }

    #[test]
    fn client_frame_rejects_unknown_fields() {
        let json = r#"{"type":"authenticate","token":"abc","protocol_version":1,"admin":true}"#;
        assert!(serde_json::from_str::<ClientFrame>(json).is_err());
    }

    #[test]
    fn server_message_frame_round_trips() {
        let frame = ServerFrame::Message {
            message: Message {
                message_id: "m1".to_string(),
                client_message_id: "c1".to_string(),
                sender_id: "alice".to_string(),
                recipient_id: "bob".to_string(),
                conversation: "native".to_string(),
                body: "hi".to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                route: Route::Native,
                gateway_outcome: GatewayOutcome::NotApplicable,
                image: None,
                file: None,
            },
        };
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.starts_with(r#"{"type":"message","message":{"#));
        assert!(json.contains(r#""route":"native""#));
        assert!(json.contains(r#""gateway_outcome":"not_applicable""#));
        let parsed: ServerFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, frame);
        assert!(parsed.visible_to("bob"));
        assert!(!parsed.visible_to("mallory"));
    }

    #[test]
    fn contacts_changed_frame_is_visible_to_all() {
        let frame = ServerFrame::ContactsChanged;
        assert_eq!(
            serde_json::to_string(&frame).unwrap(),
            r#"{"type":"contacts_changed"}"#
        );
        assert!(frame.visible_to("alice"));
        assert!(frame.visible_to("carol"));
    }

    #[test]
    fn directory_changed_is_a_bare_invalidation() {
        let frame = ServerFrame::DirectoryChanged;
        assert_eq!(
            serde_json::to_string(&frame).unwrap(),
            r#"{"type":"directory_changed"}"#
        );
        assert!(frame.visible_to("alice"));
    }

    #[test]
    fn realm_and_route_strings_are_stable() {
        assert_eq!(serde_json::to_string(&Realm::Rtx).unwrap(), r#""rtx""#);
        assert_eq!(
            serde_json::to_string(&Route::LegacyGateway).unwrap(),
            r#""legacy_gateway""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::Simulated).unwrap(),
            r#""simulated""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::Unavailable).unwrap(),
            r#""unavailable""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::Unreachable).unwrap(),
            r#""unreachable""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::DeliveryNotImplemented).unwrap(),
            r#""delivery_not_implemented""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::Accepted).unwrap(),
            r#""accepted""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::Refused).unwrap(),
            r#""refused""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::UnrecognisedReply).unwrap(),
            r#""unrecognised_reply""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::ReplyTimeout).unwrap(),
            r#""reply_timeout""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::ConnectionLost).unwrap(),
            r#""connection_lost""#
        );
        assert_eq!(
            serde_json::to_string(&GatewayOutcome::NotEncodable).unwrap(),
            r#""not_encodable""#
        );
    }

    #[test]
    fn session_request_accepts_credentials_and_rejects_unknown_fields() {
        let request: CreateSessionRequest = serde_json::from_str(
            r#"{"user_id":"alice","server_host":"rtx.example","server_port":8000,"password":"pw"}"#,
        )
        .unwrap();
        assert_eq!(request.user_id.as_deref(), Some("alice"));
        assert_eq!(request.server_host.as_deref(), Some("rtx.example"));
        assert_eq!(request.server_port, Some(8000));
        assert_eq!(request.password.as_deref(), Some("pw"));
        let empty: CreateSessionRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.user_id, None);
        assert_eq!(empty.password, None);
        assert!(
            serde_json::from_str::<CreateSessionRequest>(
                r#"{"user_id":"alice","server_host":"rtx.example","server_port":8000,"password":"hunter2","owner":"eve"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<CreateSessionRequest>(
                r#"{"user_id":"alice","provider":"rtx","server_host":"rtx.example","server_port":8000,"password":"hunter2"}"#
            )
            .is_err(),
            "nothing selects a provider any more"
        );
    }

    #[test]
    fn the_session_request_debug_never_prints_the_password() {
        let request = CreateSessionRequest {
            user_id: Some("zhang3".to_string()),
            server_host: Some("rtx.example".to_string()),
            server_port: Some(8000),
            password: Some("synthetic-secret-pw".to_string()),
        };
        let rendered = format!("{request:?}");
        assert!(
            !rendered.contains("synthetic-secret-pw"),
            "the password must never be printed: {rendered}"
        );
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("rtx.example"), "{rendered}");
        assert!(
            !format!(
                "{:?}",
                CreateSessionRequest {
                    password: None,
                    ..request
                }
            )
            .contains("secret")
        );
    }

    #[test]
    fn logout_response_reports_the_revocation_honestly() {
        let response = LogoutResponse {
            revoked_sessions: 2,
            signed_out: true,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains(r#""signed_out":true"#));
        assert!(json.contains(r#""revoked_sessions":2"#));
        // A stale logout that lost a race says so instead of claiming it
        // revoked the account's newer session.
        let json = serde_json::to_string(&LogoutResponse {
            revoked_sessions: 0,
            signed_out: false,
        })
        .unwrap();
        assert!(json.contains(r#""signed_out":false"#));
    }

    #[test]
    fn access_revoked_frame_round_trips_and_is_visible_to_everyone() {
        let frame = ServerFrame::AccessRevoked;
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.contains(r#""type":"access_revoked""#), "{json}");
        let parsed: ServerFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, frame);
        // It carries no account data and must reach every client; the account
        // filter lives in the socket loop, not in visibility.
        assert!(frame.visible_to("alice"));
    }

    #[test]
    fn send_message_request_rejects_unknown_sender() {
        let json =
            r#"{"client_message_id":"c","recipient_id":"bob","body":"hi","sender_id":"alice"}"#;
        assert!(serde_json::from_str::<SendMessageRequest>(json).is_err());
    }

    #[test]
    fn error_code_strings_are_stable() {
        assert_eq!(ErrorCode::InvalidRequest.as_str(), "invalid_request");
        assert_eq!(
            ErrorCode::UnsupportedProtocol.as_str(),
            "unsupported_protocol"
        );
        assert_eq!(ErrorCode::CapacityExceeded.as_str(), "capacity_exceeded");
    }
}
