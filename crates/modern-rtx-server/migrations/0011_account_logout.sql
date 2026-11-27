-- modern-rtx durable store, schema version 11.
--
-- Account-wide logout is durable: revoking the sessions is not enough, because
-- an old queued send or a background reconnect must not sign the account back
-- in. `session_suppressed` records that the account was explicitly logged out
-- and that only a new successful credential sign-in may clear it.
--
-- The stored legacy configuration and credential binding are deliberately left
-- in place: they are the account's own gateway configuration and the sign-in
-- history, not a session. A later credential sign-in reuses them.
ALTER TABLE accounts ADD COLUMN session_suppressed INTEGER NOT NULL DEFAULT 0
    CHECK (session_suppressed IN (0, 1));
