-- SQLite schema for SQLC（与 schema.sql 一一对应，仅供 SQLite 后端初始化）
-- 类型声明刻意选成能和 PostgreSQL 生成代码对齐的写法：
--   TEXT  -> string / pgtype.Text    BLOB  -> []byte
--   BOOLEAN -> bool / pgtype.Bool    DATETIME -> time.Time / pgtype.Timestamptz
--   BIGINT -> int64 / pgtype.Int8    INTEGER  -> int64
-- 因此 internal/db_sqlite 生成出来的字段类型与 internal/db 基本一致，适配层只做类型换算。
-- SQLite 不支持 schema 前缀、OWNER、扩展和正则 CHECK，这些在 Go 侧校验。

CREATE TABLE IF NOT EXISTS auth_user
(
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    phone         TEXT,
    email         TEXT,
    nickname      TEXT,
    "group"       TEXT,
    enabled       BOOLEAN NOT NULL DEFAULT 1,
    created       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    aid           TEXT,
    last_login_at DATETIME,
    login_count   INTEGER DEFAULT 0 CHECK (login_count >= 0),
    avatar        TEXT,
    is_verified   BOOLEAN DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_otp_credential
(
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      BIGINT NOT NULL REFERENCES auth_user (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    secret       TEXT NOT NULL,
    last_used_at DATETIME,
    created      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (user_id, secret)
);

CREATE TABLE IF NOT EXISTS auth_otp_enrollment
(
    token   TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES auth_user (id) ON DELETE CASCADE,
    name    TEXT NOT NULL,
    secret  TEXT NOT NULL,
    expires DATETIME NOT NULL,
    created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_oauth2_client
(
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    secret            TEXT NOT NULL,
    redirect_uris     TEXT NOT NULL,
    scopes            TEXT NOT NULL,
    grant_types       TEXT NOT NULL,
    device_id         TEXT NOT NULL DEFAULT '',
    access_token_ttl  BIGINT NOT NULL DEFAULT 3600,
    refresh_token_ttl BIGINT NOT NULL DEFAULT 2592000,
    enabled           BOOLEAN NOT NULL DEFAULT 1,
    created           DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated           DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_oauth2_authorization_code
(
    code                  TEXT PRIMARY KEY,
    client_id             TEXT NOT NULL,
    user_id               BIGINT NOT NULL,
    redirect_uri          TEXT,
    scope                 TEXT,
    state                 TEXT,
    nonce                 TEXT,
    code_challenge        TEXT,
    code_challenge_method TEXT,
    resource              TEXT,
    expires               DATETIME NOT NULL,
    created               DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES auth_oauth2_client (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS auth_oauth2_token
(
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    access_token TEXT NOT NULL,
    jti          TEXT,
    token_type   TEXT NOT NULL DEFAULT 'Bearer',
    client_id    TEXT NOT NULL,
    user_id      BIGINT NOT NULL,
    scope        TEXT,
    audience     TEXT,
    expires      DATETIME NOT NULL,
    created      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES auth_oauth2_client (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS auth_oauth2_refresh_token
(
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    refresh_token TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    user_id       BIGINT NOT NULL,
    scope         TEXT,
    audience      TEXT,
    expires       DATETIME NOT NULL,
    created       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES auth_oauth2_client (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS auth_oidc_jwk
(
    id          TEXT PRIMARY KEY,
    kid         TEXT NOT NULL UNIQUE,
    kty         TEXT NOT NULL,
    use         TEXT NOT NULL,
    alg         TEXT NOT NULL,
    n           TEXT NOT NULL,
    e           TEXT NOT NULL,
    private_key TEXT NOT NULL DEFAULT '',
    purpose     TEXT NOT NULL DEFAULT 'id_token',
    created     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_passkey_credential
(
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          BIGINT NOT NULL REFERENCES auth_user (id) ON DELETE CASCADE,
    name             TEXT NOT NULL DEFAULT '',
    device_info      BLOB NOT NULL DEFAULT '{}',
    credential_id    BLOB NOT NULL UNIQUE,
    public_key       BLOB NOT NULL,
    attestation_type TEXT NOT NULL DEFAULT '',
    transports       TEXT NOT NULL DEFAULT '[]',
    aaguid           BLOB,
    sign_count       BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    clone_warning    BOOLEAN NOT NULL DEFAULT 0,
    user_present     BOOLEAN NOT NULL DEFAULT 0,
    user_verified    BOOLEAN NOT NULL DEFAULT 0,
    backup_eligible  BOOLEAN NOT NULL DEFAULT 0,
    backup_state     BOOLEAN NOT NULL DEFAULT 0,
    attachment       TEXT NOT NULL DEFAULT '',
    last_used_at     DATETIME,
    created          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_passkey_challenge
(
    token        TEXT PRIMARY KEY,
    purpose      TEXT NOT NULL CHECK (purpose IN ('register', 'login')),
    user_id      BIGINT REFERENCES auth_user (id) ON DELETE CASCADE,
    session_data BLOB NOT NULL,
    expires      DATETIME NOT NULL,
    created      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_verification_code
(
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    channel     TEXT NOT NULL,
    target      TEXT NOT NULL,
    purpose     TEXT NOT NULL,
    code_hash   TEXT NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    expires     DATETIME NOT NULL,
    consumed_at DATETIME,
    created     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (channel IN ('sms', 'email')),
    CHECK (purpose IN ('login', 'register', 'verify_email', 'verify_phone')),
    CHECK (attempts >= 0)
);

CREATE TABLE IF NOT EXISTS auth_identity
(
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        BIGINT NOT NULL REFERENCES auth_user (id) ON DELETE CASCADE,
    provider       TEXT NOT NULL,
    issuer         TEXT NOT NULL,
    subject        TEXT NOT NULL,
    email          TEXT,
    email_verified BOOLEAN NOT NULL DEFAULT 0,
    display_name   TEXT,
    avatar         TEXT,
    created        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (provider, subject)
);

CREATE TABLE IF NOT EXISTS auth_federated_session
(
    state_hash    TEXT PRIMARY KEY,
    provider      TEXT NOT NULL,
    nonce         TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    return_to     TEXT,
    expires       DATETIME NOT NULL,
    created       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_identity_provider
(
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE,
    label         TEXT NOT NULL,
    issuer        TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    scopes        TEXT NOT NULL DEFAULT 'openid email profile',
    auto_register BOOLEAN NOT NULL DEFAULT 1,
    enabled       BOOLEAN NOT NULL DEFAULT 1,
    created       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(name) BETWEEN 2 AND 32)
);

CREATE TABLE IF NOT EXISTS auth_oauth2_device_code
(
    device_code_hash TEXT PRIMARY KEY,
    user_code        TEXT NOT NULL,
    client_id        TEXT NOT NULL,
    scope            TEXT,
    resource         TEXT,
    status           TEXT NOT NULL DEFAULT 'pending',
    user_id          BIGINT,
    expires          DATETIME NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 5,
    last_polled      DATETIME,
    created          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES auth_oauth2_client (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS auth_system_setting
(
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL,
    updated DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_auth_user_phone   ON auth_user (phone);
CREATE INDEX IF NOT EXISTS idx_auth_user_email   ON auth_user (email) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_user_phone ON auth_user (phone) WHERE phone IS NOT NULL AND trim(phone) <> '';
CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_user_email_lower ON auth_user (lower(email)) WHERE email IS NOT NULL AND trim(email) <> '';
CREATE INDEX IF NOT EXISTS idx_auth_otp_credential_user_id ON auth_otp_credential (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_otp_enrollment_expires ON auth_otp_enrollment (expires);

CREATE INDEX IF NOT EXISTS idx_auth_oauth2_authorization_code_client_id ON auth_oauth2_authorization_code (client_id);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_authorization_code_expires   ON auth_oauth2_authorization_code (expires);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_token_client_id              ON auth_oauth2_token (client_id);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_token_expires                ON auth_oauth2_token (expires);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_oauth2_token_access_token    ON auth_oauth2_token (access_token);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_oauth2_token_jti             ON auth_oauth2_token (jti) WHERE jti IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_oauth2_refresh_token_token   ON auth_oauth2_refresh_token (refresh_token);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_refresh_token_client_id      ON auth_oauth2_refresh_token (client_id);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_refresh_token_expires        ON auth_oauth2_refresh_token (expires);
CREATE INDEX IF NOT EXISTS idx_auth_oidc_jwk_kid                        ON auth_oidc_jwk (kid);
CREATE INDEX IF NOT EXISTS idx_auth_oidc_jwk_purpose                    ON auth_oidc_jwk (purpose);
CREATE INDEX IF NOT EXISTS idx_auth_passkey_credential_user_id          ON auth_passkey_credential (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_passkey_challenge_expires           ON auth_passkey_challenge (expires);
CREATE INDEX IF NOT EXISTS idx_auth_verification_lookup                 ON auth_verification_code (channel, target, purpose, created DESC);
CREATE INDEX IF NOT EXISTS idx_auth_verification_expires                ON auth_verification_code (expires);
CREATE INDEX IF NOT EXISTS idx_auth_identity_user_id                    ON auth_identity (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_federated_session_expires           ON auth_federated_session (expires);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_device_code_user_code        ON auth_oauth2_device_code (user_code);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_device_code_expires          ON auth_oauth2_device_code (expires);
