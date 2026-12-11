-- 与 PG 的 1000011 等价：access_token 从主键降为唯一约束，引入自增 id 与 jti。
-- SQLite 不支持修改主键，只能重建表并回填；原表没有子表引用，直接 DROP 安全。
CREATE TABLE auth_oauth2_token_new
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

INSERT INTO auth_oauth2_token_new (access_token, token_type, client_id, user_id, scope, audience, expires, created)
SELECT access_token, token_type, client_id, user_id, scope, audience, expires, created
FROM auth_oauth2_token;

DROP TABLE auth_oauth2_token;

ALTER TABLE auth_oauth2_token_new RENAME TO auth_oauth2_token;

CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_oauth2_token_access_token ON auth_oauth2_token (access_token);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_oauth2_token_jti ON auth_oauth2_token (jti) WHERE jti IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_token_client_id ON auth_oauth2_token (client_id);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_token_expires ON auth_oauth2_token (expires);

-- refresh_token 同样重建：id 自增主键，refresh_token 降为唯一约束。
CREATE TABLE auth_oauth2_refresh_token_new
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

INSERT INTO auth_oauth2_refresh_token_new (refresh_token, client_id, user_id, scope, audience, expires, created)
SELECT refresh_token, client_id, user_id, scope, audience, expires, created
FROM auth_oauth2_refresh_token;

DROP TABLE auth_oauth2_refresh_token;

ALTER TABLE auth_oauth2_refresh_token_new RENAME TO auth_oauth2_refresh_token;

CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_oauth2_refresh_token_token ON auth_oauth2_refresh_token (refresh_token);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_refresh_token_client_id ON auth_oauth2_refresh_token (client_id);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_refresh_token_expires ON auth_oauth2_refresh_token (expires);
