-- Account-isolated address-book snapshot from the 8010 info server.
--
-- The source `UserList` document carries department ids and versions but no
-- department name or parent, so the stored shape is deliberately flat: a
-- department id is kept only as membership evidence, never as a tree node.
-- Every row is owned by one web account through a foreign key, so two accounts
-- can never read each other's snapshot.
--
-- A sync replaces the whole snapshot inside one transaction (snapshot row,
-- departments, members and memberships). A failure rolls the transaction back,
-- leaving the previous snapshot readable instead of a half-applied directory.
-- `directory_sync_state` is separate because a failed first sync must still be
-- recorded when no snapshot exists yet, and it stores only a bounded failure
-- code, never a raw server or transport message.

CREATE TABLE directory_snapshots (
    account_id       TEXT    NOT NULL PRIMARY KEY
                             REFERENCES accounts(id) ON DELETE CASCADE,
    pro_version      TEXT    NOT NULL CHECK (length(pro_version) BETWEEN 1 AND 64),
    dept_version     TEXT    NOT NULL CHECK (length(dept_version) BETWEEN 1 AND 64),
    member_count     INTEGER NOT NULL CHECK (member_count BETWEEN 0 AND 50000),
    department_count INTEGER NOT NULL CHECK (department_count BETWEEN 0 AND 5000),
    synced_at        TEXT    NOT NULL
);

CREATE TABLE directory_departments (
    account_id    TEXT NOT NULL
                  REFERENCES directory_snapshots(account_id) ON DELETE CASCADE,
    department_id TEXT NOT NULL CHECK (length(department_id) BETWEEN 1 AND 512),
    version       TEXT NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
    position      INTEGER NOT NULL CHECK (position >= 0),
    PRIMARY KEY (account_id, department_id)
);

CREATE TABLE directory_members (
    account_id   TEXT    NOT NULL
                 REFERENCES directory_snapshots(account_id) ON DELETE CASCADE,
    uin          INTEGER NOT NULL CHECK (uin BETWEEN 1 AND 4294967295),
    account_name TEXT    NOT NULL CHECK (length(account_name) BETWEEN 1 AND 64),
    display_name TEXT    NOT NULL CHECK (length(display_name) BETWEEN 0 AND 512),
    position     INTEGER NOT NULL CHECK (position >= 0),
    PRIMARY KEY (account_id, uin)
);

CREATE INDEX directory_members_by_account ON directory_members(account_id, account_name);

CREATE TABLE directory_memberships (
    account_id    TEXT    NOT NULL,
    uin           INTEGER NOT NULL,
    department_id TEXT    NOT NULL,
    position      INTEGER NOT NULL CHECK (position >= 0),
    PRIMARY KEY (account_id, uin, department_id),
    FOREIGN KEY (account_id, uin)
        REFERENCES directory_members(account_id, uin) ON DELETE CASCADE,
    FOREIGN KEY (account_id, department_id)
        REFERENCES directory_departments(account_id, department_id) ON DELETE CASCADE
);

CREATE TABLE directory_sync_state (
    account_id      TEXT NOT NULL PRIMARY KEY
                    REFERENCES accounts(id) ON DELETE CASCADE,
    state           TEXT NOT NULL CHECK (state IN ('never', 'synced', 'failed')),
    failure_code    TEXT CHECK (failure_code IS NULL
                                OR failure_code IN ('transport', 'timeout', 'protocol',
                                                    'container', 'document', 'storage')),
    last_attempt_at TEXT NOT NULL,
    CHECK ((state = 'failed') = (failure_code IS NOT NULL))
);
