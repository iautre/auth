-- 给签名密钥加用途，把 ID Token 与 access token 的签名密钥分开。
--
-- 起因：access token 从 opaque 串改成 RS256 JWT 后，要和 ID Token 共用 JWKS。
-- 共用一把 key 时两者签出的 JWT 在验签层面完全等价；EMQX 的 JWT 认证器不校验
-- typ（RFC 9068 §4 要求资源服务器校验 typ=at+jwt，但它没这个能力），
-- 只能靠 aud 区分。分 key 是第二道防线，也让两类 token 的轮换互不影响。
--
-- 存量密钥一律视为 id_token；access token 的密钥在首次签发时按需生成。
ALTER TABLE public.auth_oidc_jwk ADD COLUMN purpose varchar NOT NULL DEFAULT 'id_token';

CREATE INDEX IF NOT EXISTS idx_auth_oidc_jwk_purpose ON public.auth_oidc_jwk (purpose);
