-- modern-rtx durable store, schema version 6.
--
-- Turns `legacy_peers` into the account's address book. The table already held
-- one row per peer the account addressed or heard from; it gains the two
-- columns the two-groups UI needs. Applied by `sqlx::migrate!("./migrations")`
-- after `0005_conversation_indexes.sql`; applied files are never edited.
--
-- # Classification of existing rows
--
-- Every row that existed before this migration was written by real traffic
-- (an accepted outbound legacy message or a stored inbound one), so the default
-- `source = 'rtx'` classifies them exactly as what they are. `remark` starts
-- NULL: traffic never carried a local label, and none is invented.
--
-- # Why the columns live here
--
-- A peer is keyed by `(account_id, rtx_wire_id)` in exactly one place, so the
-- traffic writer and the manual-contact writer share the primary key. A
-- parallel table would need its own uniqueness rule and a join to answer
-- "which kind is this peer", and adding a manual contact that later appears in
-- traffic would then be ambiguous. Keeping one row means the traffic upsert
-- updates only `display_name`/`updated_at` and never downgrades `source` or
-- clears `remark`.
--
-- `source` is constrained in application code rather than with a CHECK so the
-- migration is a plain `ALTER TABLE` (no table rebuild). The only values written
-- are `'rtx'` and `'manual'`.
--
-- `remark` is a local label only: it is never sent on the wire and never changes
-- how a message is routed or addressed.
ALTER TABLE legacy_peers ADD COLUMN source TEXT NOT NULL DEFAULT 'rtx';
ALTER TABLE legacy_peers ADD COLUMN remark TEXT;

-- The sidebar asks for one owner's entries grouped by source.
CREATE INDEX legacy_peers_by_source ON legacy_peers(account_id, source, rtx_wire_id);
