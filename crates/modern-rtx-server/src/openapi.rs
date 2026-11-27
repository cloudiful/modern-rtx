//! Source-generated OpenAPI document.

use std::path::Path;

use utoipa::OpenApi;

use modern_rtx_protocol::{
    AddContactRequest, ClientFrame, Contact, ContactSource, ContactsResponse, ConversationSummary,
    ConversationsResponse, CreateSessionRequest, CreateSessionResponse, DeleteContactResponse,
    DeleteConversationResponse, DirectoryEntry, DirectoryRefreshResponse, DirectoryResponse,
    DirectoryStatus, ErrorCode, ErrorResponse, GatewayOutcome, HealthResponse, LogoutResponse,
    Message, MessageFileInfo, MessageImageInfo, MessagesResponse, ModuleProbeArgs,
    ModuleProbeReply, ModuleProbeRequest, ModuleProbeResponse, ModuleProbeSent,
    ModuleProbeStatusReply, PeersResponse, Realm, Route, SendMessageFile, SendMessageImage,
    SendMessageRequest, ServerFrame, SessionResponse, UpdateContactRequest, UpdateContactResponse,
    User,
};

/// The generated OpenAPI 3 document. It contains every HTTP route, the shared
/// error enumeration and the WebSocket frame schemas (the WS semantics that
/// cannot be expressed in OpenAPI live in `protocol/native-protocol.md`).
#[derive(OpenApi)]
#[openapi(
    info(
        title = "modern-rtx native protocol",
        version = "1.0.0",
        description = "Local loopback server for the modern-rtx native protocol. Sign-in is a real RTX account and password; this server is not hardened for production and has no TLS."
    ),
    paths(
        crate::routes::health,
        crate::routes::create_session,
        crate::routes::logout,
        crate::routes::get_session,
        crate::routes::list_contacts,
        crate::routes::add_contact,
        crate::routes::update_contact,
        crate::routes::delete_contact,
        crate::routes::delete_conversation,
        crate::routes::list_conversations,
        crate::routes::list_peers,
        crate::routes::get_directory,
        crate::routes::refresh_directory,
        crate::routes::list_messages,
        crate::routes::message_image,
        crate::routes::message_file,
        crate::routes::send_message,
        crate::routes::probe_module,
        crate::ws::events,
    ),
    components(schemas(
        HealthResponse,
        Realm,
        Route,
        GatewayOutcome,
        User,
        CreateSessionRequest,
        CreateSessionResponse,
        LogoutResponse,
        SessionResponse,
        ContactsResponse,
        Contact,
        ContactSource,
        AddContactRequest,
        UpdateContactRequest,
        UpdateContactResponse,
        DeleteContactResponse,
        DeleteConversationResponse,
        PeersResponse,
        DirectoryEntry,
        DirectoryStatus,
        DirectoryResponse,
        DirectoryRefreshResponse,
        ConversationSummary,
        ConversationsResponse,
        Message,
        MessageImageInfo,
        MessageFileInfo,
        SendMessageRequest,
        SendMessageImage,
        SendMessageFile,
        MessagesResponse,
        ErrorCode,
        ErrorResponse,
        ClientFrame,
        ServerFrame,
        ModuleProbeRequest,
        ModuleProbeArgs,
        ModuleProbeResponse,
        ModuleProbeSent,
        ModuleProbeReply,
        ModuleProbeStatusReply,
    ))
)]
pub struct ApiDoc;

/// Render the OpenAPI document as deterministic pretty-printed JSON.
pub fn openapi_json() -> String {
    let document = ApiDoc::openapi();
    let mut json = serde_json::to_string_pretty(&document).expect("serialize OpenAPI document");
    json.push('\n');
    json
}

/// Write the OpenAPI document to `path` (creating parent directories).
pub fn write_openapi(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, openapi_json())
}
