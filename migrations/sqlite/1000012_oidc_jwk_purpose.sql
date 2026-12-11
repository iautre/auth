-- 与 PG 的 1000012 等价：签名密钥加用途列，ID Token 与 access token 分 key。
-- 存量行由 DEFAULT 补成 id_token，不需要回填。
ALTER TABLE auth_oidc_jwk ADD COLUMN purpose TEXT NOT NULL DEFAULT 'id_token';

CREATE INDEX IF NOT EXISTS idx_auth_oidc_jwk_purpose ON auth_oidc_jwk (purpose);
