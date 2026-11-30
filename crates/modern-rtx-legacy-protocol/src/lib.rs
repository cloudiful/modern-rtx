//! Offline framing, protection and request-composition codecs for legacy RTX.
//!
//! The frame, TEA and plaintext-status modules are dependency-free. The
//! selector-1 LOGIN and credential modules use the maintained RustCrypto
//! `md-5` crate as a minimal compatibility dependency; no other external
//! dependency is present.
//!
//! The framing layer follows retained static evidence:
//!
//! - a 13-byte header (`byte0`, total length, `byte3`, `byte4`, type word,
//!   sequence, opaque dword), all multi-byte fields big-endian;
//! - an opaque body;
//! - exactly one trailing `0x03` terminator.
//!
//! `total_length = 14 + body.len()`: the header (13 bytes), the body and the
//! terminator, where the total field counts the whole frame. The body is
//! copied and returned verbatim, including embedded `0x03`, zero bytes and
//! invalid UTF-8; nothing inside it is interpreted as text or credentials.
//!
//! The crate assumes no transport (TCP, UDP, socket or engine), handles no
//! credentials and exposes no authentication-success judgement. The protection
//! codec takes explicit caller-supplied keys and entropy. The status selector
//! in [`plaintext`] requires a body already known to be plaintext.
//!
//! # Evidence and limits
//!
//! The layout comes from retained serializer and parser reports, not from a
//! live capture: the serializer `FUN_10003660` at `0x10003660` and the
//! `RTXLogin` parser `FUN_1001f9e0`. Only the type word has observed command
//! values (`0x400`, `0x401`, `0x412`, among others); `sequence` is evidenced
//! for `0xc00` correlation only, and `byte0`, `byte3`, `byte4` and `opaque`
//! remain unproven raw fields. `protocol/legacy-framing.md` records the full
//! table and the separate observed limits.
//!
//! Fixtures in this crate are synthetic: they are derived from the table and
//! prove internal consistency only. They are not captures, known-answer
//! vectors or interoperability evidence.
//!
//! The [`protection`] module extends the codec with the offline 16-round TEA
//! primitive and the padded two-feedback wrapper from the retained `Crypt.dll`
//! evidence, including the level-1/level-2 protected-body layouts. It takes an
//! explicit caller key and entropy, derives no key material and exposes no
//! authentication result. The [`prelogin`] module builds the observed `0x0400`
//! prelogin body and frame from explicit opaque inputs; [`prelogin_response`]
//! strictly parses a known-plaintext status-0 response. Its response-side wide
//! field is independent of the caller-owned selector-1 conversion input. These
//! APIs do not establish real-server compatibility or authentication. [`receive0400`] composes the exact frame,
//! the P28 unprotect layer and the strict status-0 parser for explicit caller
//! mode and key inputs. [`receive0412`] composes a strict single-key
//! zero-prefixed `0x0412` response decrypt and optional exact-length extraction
//! of primary plaintext material. The extractor parses bytes only; it is not a
//! status or login-success parser.
//!
//! [`credential`] derives the two selector-1 password digests from caller-narrowed
//! bytes, and [`session_key`] models the seeded `A+0x14` frame-key generator as a
//! pure function. [`login_response`] and the [`prelogin_response`] builder emit
//! the observed response shapes for explicit inputs; they only round-trip into
//! this crate's own parsers.
//!
//! [`chat_message`] fills the same fourteen-append `0x0c00` layout with the chat
//! profile decoded from one captured client session: `a7 = 0`, `a6` = Unix
//! seconds, class/type `Tencent.RTX.IM`, a six-item `RTXCData` document and the
//! `Font`-bearing inner `RTXMsg`. Its optional recipient bytes stay explicit
//! caller input. [`c00_reply`] classifies the decrypted reply body as empty,
//! `0x01`, `0x02` or unrecognised. Acceptance of a frame built here is not
//! demonstrated; observed traffic only shows that an identically shaped frame from
//! the native client was accepted. See `doc/live-chat-frame.md` for the
//! verified/unverified split.
//!
//! [`receive_chat`] parses the inbound `0x0c01` chat frames: the observed
//! eight-byte prefix (returned verbatim, meaning unproven) followed by the same
//! field layout, then the typed `RTXCData` items and the inner `RTXMsg` text,
//! lenient font element and `<Obj>` attachment metadata for both `<Img>` and
//! `<File>`. Attachment bytes are a separate protocol on port 8003 and are not
//! transferred by this crate. [`attachment_transfer`] narrows either element's
//! metadata to the transfer facts without the per-transfer `KEY`;
//! [`image_fragment`] strictly parses and reassembles the plaintext `0x0005`
//! fragments that carry the bytes. Neither performs I/O.
//!
//! [`info_server`] covers the other protocol family the client speaks to the
//! same host, on ports 8010, 8015 and 8003: the 16-cycle big-endian TEA block,
//! the chained `encrypt2` / `decrypt2` wrapper, the `02`-prefixed wire frame
//! with an incremental decoder, and the plaintext 84-byte handshake body and
//! 32-byte reply. [`info_server::auth_record`] parses the `Token` / `TokenKcs`
//! record the core commands `0x0803` and `0x091E` carry and builds the
//! four-byte `0x0803` request; the record's word is an explicit parameter. It
//! builds and parses bytes only, is not authenticated, and is not wired into
//! any transport.

#![deny(missing_docs)]

pub mod attachment;
pub mod attachment_transfer;
pub mod c00_reply;
pub mod chat_message;
pub mod continuation;
pub mod credential;
pub mod directory;
pub mod frame;
pub mod frame_stream;
pub mod image_fragment;
pub mod image_service;
pub mod image_upload;
pub mod info_server;
pub mod login_response;
pub mod message_0701;
pub mod message_c00;
pub mod offline_correlation;
pub mod offline_index;
pub mod offline_record;
pub mod offline_service;
pub mod plaintext;
pub mod prelogin;
pub mod prelogin_response;
pub mod prelogin_status1;
pub mod property_xml;
pub mod protection;
pub mod receive0400;
pub mod receive0412;
pub mod receive_c01;
pub mod receive_chat;
pub mod rtxmsg_xml;
pub mod selector1;
pub mod selector2;
pub mod selector3;
pub mod session_key;
pub mod tea;
pub mod visit_info;

mod xml_reference;
mod xml_text;

pub use attachment::{
    ATTACHMENT_CLOSE, ATTACHMENT_OPEN, AttachmentKind, FILE_LABEL, FileNameError, IMAGE_LABEL,
    MAX_FILE_BYTES, MAX_FILE_NAME_UNITS, MAX_OUTBOUND_FILE_NAME_UNITS, basename, validate_basename,
    validate_file_name, validate_outbound_basename,
};
pub use attachment_transfer::{
    AttachmentTransferError, AttachmentTransferField, AttachmentTransferMetadata,
    MAX_ATTACHMENT_TRANSFER_UNITS, MAX_IMAGE_TRANSFER_BYTES, extract_attachments,
};
pub use c00_reply::{
    C00ReplyBody, C00ReplyError, C00ReplyLimits, MAX_REPLY_FRAME_TOTAL, MAX_REPLY_PLAINTEXT_BYTES,
    REPLY_C00_COMMAND, parse_c00_reply_status,
};
pub use chat_message::{
    ChatMessageError, ChatMessageField, ChatMessageInput, IM_MESSAGE_ID_BYTES, LoginModeQueryInput,
    PRELUDE_A7, SessionUpdateInput, build_chat_message_body, build_chat_message_frame,
    build_login_mode_query_body, build_login_mode_query_frame, build_session_update_body,
    build_session_update_frame,
};
pub use continuation::{
    CONTINUATION_080B_COMMAND, CONTINUATION_0800_COMMAND, CONTINUATION_0801_COMMAND,
    CONTINUATION_0820_COMMAND, CONTINUATION_BYTE3, CONTINUATION_BYTE4, Continuation080bParams,
    Continuation0800Params, ContinuationEmptyParams, ContinuationError, build_continue_080b_body,
    build_continue_080b_frame, build_continue_0800_body, build_continue_0800_frame,
    build_continue_0801_frame, build_continue_0820_frame,
};
pub use credential::{
    ConvertedLoginInput, CredentialDigests, CredentialError, Digest16, MAX_CREDENTIAL_WIDE_COUNT,
    NARROW_PASSWORD_LEN, NarrowedPassword, derive_credential_digests,
};
pub use directory::{
    BQQZIP_MAGIC, BqqzipError, BqqzipLimits, DirectoryDepartment, DirectoryError, DirectoryLimits,
    DirectoryMember, DirectoryPayloadError, DirectorySnapshot, MAX_BQQZIP_BLOCK_BYTES,
    MAX_BQQZIP_BLOCKS, MAX_BQQZIP_CONTAINER_BYTES, MAX_BQQZIP_OUTPUT_BYTES,
    MAX_DIRECTORY_ACCOUNT_UNITS, MAX_DIRECTORY_ATTRIBUTES, MAX_DIRECTORY_DEPARTMENTS,
    MAX_DIRECTORY_DEPTH, MAX_DIRECTORY_DOCUMENT_BYTES, MAX_DIRECTORY_EVENTS, MAX_DIRECTORY_MEMBERS,
    MAX_DIRECTORY_TEXT_UNITS, MAX_DIRECTORY_VERSION_UNITS, decode_bqqzip,
    decode_bqqzip_with_limits, parse_user_list, parse_user_list_payload,
    parse_user_list_payload_with_limits, parse_user_list_with_limits,
};
pub use frame::{
    Frame, FrameError, FrameHeader, HEADER_LEN, LENGTH_BASE, MAX_ENCODE_TOTAL,
    RTXLOGIN_PROFILE_MAX_TOTAL, TERMINATOR, decode, encode, encoded_len,
};
pub use frame_stream::{FrameStream, StreamError};
pub use image_fragment::{
    AssembledImage, IMAGE_FRAGMENT_COMMAND, IMAGE_FRAGMENT_HEADER_LEN, ImageFragment,
    ImageFragmentAssembler, ImageFragmentError, ImageFragmentLimits, ImageFragmentProgress,
    MAX_IMAGE_FILE_BYTES, MAX_IMAGE_FRAGMENTS, MAX_IMAGE_NAME_UNITS, MAX_IMAGE_PAYLOAD_BYTES,
    parse_image_fragment_body, parse_image_fragment_frame,
};
pub use image_service::{
    CAPTURED_REQUEST_CIPHERTEXT_LEN, CAPTURED_REQUEST_PLAINTEXT_LEN, IMAGE_FRAGMENT_REPLY_COMMAND,
    IMAGE_HANDSHAKE_COMMAND, IMAGE_REPLY_CIPHERTEXT_LEN, IMAGE_REPLY_PLAINTEXT_LEN,
    IMAGE_REQUEST_COMMAND, ImageReply, ImageRequest, ImageServiceError, MAX_IMAGE_REQUEST_UNITS,
    build_image_challenge, build_image_frame, parse_image_reply,
};
pub use info_server::auth_record::{
    AUTH_RECORD_COMMAND, AUTH_RECORD_COMMAND_091E, AUTH_RECORD_REQUEST_PLAINTEXT_LEN, AuthRecord,
    AuthRecordError, AuthRecordLayout, TOKEN_KCS_LEN, build_auth_record_request_body,
    build_auth_record_request_body_from_plaintext, build_auth_record_request_frame,
    build_auth_record_request_frame_from_plaintext, decrypt_auth_record, parse_auth_record,
    parse_auth_record_layout,
};
pub use info_server::symmetry::{
    DecryptError as InfoServerDecryptError, ciphertext_len as info_server_ciphertext_len, decrypt2,
    encrypt2,
};
pub use info_server::{
    HANDSHAKE_COMMAND_8003, HANDSHAKE_COMMAND_8010, HANDSHAKE_COMMAND_8015,
    HANDSHAKE_REPLY_CIPHERTEXT_LEN, HANDSHAKE_REPLY_PLAINTEXT_LEN, HANDSHAKE_STATUS_OK,
    HandshakeError, HandshakeReply, OBSERVED_CHALLENGE_LEN, OBSERVED_HANDSHAKE_BODY_LEN,
    OBSERVED_TOKEN_LEN, SESSION_KEY_LEN, build_handshake_body, build_handshake_frame,
    parse_handshake_reply, parse_handshake_session_key,
};
pub use login_response::{
    LOGIN_0412_RESPONSE_BODY_LEN, LOGIN_0412_RESPONSE_PLAINTEXT_LEN, LOGIN_0412_RESPONSE_PREFIX,
    LoginResponseError, build_0412_response_body,
};
pub use message_0701::{
    MAX_0701_U8_CODE_UNITS, MAX_0701_U16_CODE_UNITS, MESSAGE_0701_BYTE3, MESSAGE_0701_BYTE4,
    MESSAGE_0701_COMMAND, Message0701Body, Message0701Error, Message0701Field, Message0701Header,
    build_message_0701_body, build_message_0701_frame,
};
pub use message_c00::{
    MAX_C00_RECIPIENTS, MAX_C00_U8_CODE_UNITS, MAX_C00_U16_CODE_UNITS, MESSAGE_C00_COMMAND,
    MessageC00Body, MessageC00Error, MessageC00Field, MessageC00Header, build_message_c00_body,
    build_message_c00_frame,
};
pub use offline_record::{
    MAX_OFFLINE_FIELD_BYTES, MAX_OFFLINE_RECORD_BYTES, MAX_OFFLINE_TAIL_BYTES,
    OFFMSG_COUNT_COMMAND, OFFMSG_INDEX_COMMAND, OFFMSG_MODULE_CLASS, OfflineRecord,
    OfflineRecordError, OfflineRecordField, OfflineRecordLimits, parse_offline_count,
    parse_offline_record, scan_offline_count,
};
pub use plaintext::{
    AUTH_STATUS_COMMANDS, StatusObservation, UnsupportedCommand, observe_plaintext_status,
};
pub use prelogin::{
    MAX_WIDE_CODE_UNITS, PRELOGIN_COMMAND, PreloginError, PreloginField, PreloginHeader,
    build_prelogin_body, build_protected_prelogin_frame, build_unprotected_prelogin_frame,
    select_prelogin_field,
};
pub use prelogin_response::{
    MAX_STATUS0_ACCOUNT_UNITS, NonCanonicalStringReason, PreloginStatus0, PreloginStatus0Error,
    PreloginStatus0Stage, Status0BuildError, Status0ResponseParams, build_status0_body,
    parse_prelogin_status0_exact, parse_prelogin_status0_selector1_exact,
};
pub use prelogin_status1::{
    PreloginStatus1, PreloginStatus1Error, PreloginStatus1Stage, parse_prelogin_status1_exact,
};
pub use property_xml::{
    MAX_PROPERTY_XML_ITEMS, MAX_PROPERTY_XML_UNITS, PropertyXmlError, PropertyXmlField,
    PropertyXmlLimits, StringProperty, build_property_xml,
};
pub use protection::{
    MAX_PROTECTED_INPUT_LEN, MAX_RAW_CIPHERTEXT_LEN, MIN_RAW_CIPHERTEXT_LEN, ProtectError,
    ProtectionLevel, UnprotectError, envelope_len, protect, protect_level, protect_without_entropy,
    unprotect, unprotect_level,
};
pub use receive_c01::{
    C01DecryptError, C01DecryptLimits, DecryptedMessageC01, MAX_C01_FRAME_TOTAL,
    MAX_C01_PLAINTEXT_BYTES, MAX_OFFMSG_FIELD_BYTES, MESSAGE_C01_COMMAND, OffMsgError, OffMsgField,
    OffMsgLimits, OffMsgTxtEnvelope, decrypt_message_c01, parse_offmsg_txt,
};
pub use receive_chat::{
    AttachmentField, ChatAttachment, ChatBodyField, ChatItem, ChatItems, INBOUND_CHAT_COMMAND,
    INBOUND_MESSAGE_ID_BYTES, INBOUND_PREFIX_LEN, InboundChatBody, InboundChatFrame,
    InboundChatLimits, InnerMessage, MAX_INBOUND_ATTACHMENTS, MAX_INBOUND_FRAME_TOTAL,
    MAX_INBOUND_PLAINTEXT_BYTES, MAX_XML_ATTRIBUTE_UNITS, MAX_XML_ATTRIBUTES, MAX_XML_DEPTH,
    ReceiveChatError, XmlErrorKind, parse_chat_items, parse_inbound_chat_body,
    parse_inbound_chat_frame, parse_inner_message,
};
pub use receive0400::{
    Decrypted0400, MAX_0400_BODY, MAX_0400_PLAINTEXT, MAX_0400_TOTAL, Receive0400CallbackEvent,
    Receive0400Context, Receive0400Error, Receive0400Mode, ReceivedPreloginStatus0,
    UnsupportedReceive0400CallbackEvent, decrypt_0400, receive_prelogin_status0,
};
pub use receive0412::{
    Decrypt0412Error, Decrypted0412, MAX_0412_BODY, MAX_0412_PLAINTEXT, MAX_0412_TOTAL,
    PRIMARY_0412_MATERIAL_LEN, Primary0412Material, Primary0412MaterialError,
    decrypt_0412_zero_prefixed, parse_primary_0412_material,
};
pub use rtxmsg_xml::{
    MAX_RTXMSG_XML_UNITS, RtxMsgText, RtxMsgXmlError, RtxMsgXmlField, RtxMsgXmlLimits,
    build_rtxmsg_xml,
};
pub use selector1::{
    INNER_BLOB_LEN, LOGIN_SELECTOR1_COMMAND, MAX_CLIENT_WIDE_UNITS, SELECTOR1_BYTE3,
    SELECTOR1_BYTE4, SELECTOR1_VALUE, Selector1Body, Selector1Error, Selector1Frame,
    Selector1Params, build_selector1_body, build_selector1_protected_frame,
    build_selector1_unprotected_frame,
};
pub use selector2::{
    LOGIN_SELECTOR2_COMMAND, MAX_SELECTOR2_CLIENT_WIDE_UNITS, MAX_SELECTOR2_CONVERTED_BYTES,
    MAX_SELECTOR2_INNER_CIPHER, SELECTOR2_BYTE3, SELECTOR2_BYTE4, SELECTOR2_VALUE, Selector2Body,
    Selector2Error, Selector2Frame, Selector2Params, build_selector2_body,
    build_selector2_protected_frame, build_selector2_unprotected_frame,
    derive_selector2_client_digest,
};
pub use selector3::{
    LOGIN_SELECTOR3_COMMAND, MAX_SELECTOR3_CLIENT_WIDE_UNITS, MAX_SELECTOR3_DECODED_BYTES,
    SELECTOR3_BLOB_LEN, SELECTOR3_BYTE3, SELECTOR3_BYTE4, SELECTOR3_VALUE, Selector3Body,
    Selector3Error, Selector3Frame, Selector3Params, build_selector3_body,
    build_selector3_protected_frame, build_selector3_unprotected_frame, derive_selector3_digest,
};
pub use session_key::{FRAME_KEY_WORDS, frame_key_from_seed, frame_key_from_words};
pub use tea::{DELTA, Key16, ROUNDS, decrypt_block, encrypt_block};
pub use visit_info::{
    MAX_VISIT_INFO_DOCUMENT_BYTES, MAX_VISIT_INFO_ITEMS, MAX_VISIT_INFO_VALUE_CHARS,
    ORG_STRUCT_MODULE_GUID, ORG_VERSION_CHARS, VISIT_INFO_COMMAND, VISIT_INFO_MODULE,
    VISIT_INFO_USER_NAME_KEY, VisitInfo, VisitInfoError, VisitInfoLimits, VisitInfoReply,
    parse_visit_info, parse_visit_info_reply, parse_visit_info_reply_with_limits,
    parse_visit_info_with_limits,
};
