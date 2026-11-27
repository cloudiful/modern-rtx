-- modern-rtx durable store, schema version 12.
--
-- A sign-in issues its web session before the account-wide logout is durably
-- lifted. The new session is written as provisional: it authenticates nothing
-- until its first use, which atomically activates it and clears
-- `session_suppressed` in one transaction. A sign-in the client never uses
-- therefore leaves both the signed-out state and an unusable token behind, and
-- a queued older logout can still suppress the account.
--
-- Provisional rows do not count as live sessions, so they never keep a logout
-- from suppressing; they are removed like any other expired session.
ALTER TABLE sessions ADD COLUMN provisional INTEGER NOT NULL DEFAULT 0
    CHECK (provisional IN (0, 1));
