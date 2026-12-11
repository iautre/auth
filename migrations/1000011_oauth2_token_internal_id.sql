-- 给 auth_oauth2_token 引入内部代理主键，access_token 退为唯一约束。
--
-- 起因：access_token 要从 64 字节不透明串改成 RS256 JWT（RFC 9068），
-- 签名后约 1KB。继续用它做 PRIMARY KEY 有两处代价：
--   1. B-tree 索引每个键都带 1KB，页内条目数从一百多降到个位数；
--   2. 凭据明文会随主键出现在慢查询日志、pg_stat_statements、主键冲突报错里。
--
-- jti 是 RFC 9068 §2.2 要求的唯一标识，撤销与审计按它定位，不为空的行必须唯一。
-- 存量不透明 token 没有 jti，全部为 NULL，部分索引允许多个 NULL。
ALTER TABLE public.auth_oauth2_token ADD COLUMN id bigserial;

ALTER TABLE public.auth_oauth2_token DROP CONSTRAINT auth_oauth2_token_pkey;

ALTER TABLE public.auth_oauth2_token ADD CONSTRAINT auth_oauth2_token_pkey PRIMARY KEY (id);

ALTER TABLE public.auth_oauth2_token ADD CONSTRAINT auth_oauth2_token_access_token_key UNIQUE (access_token);

ALTER TABLE public.auth_oauth2_token ADD COLUMN jti varchar;

CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_oauth2_token_jti
    ON public.auth_oauth2_token (jti) WHERE jti IS NOT NULL;

-- refresh_token 同样处理。它本身只有 64 字节，做主键并不贵，但两张表保持同一形态
-- 能避免"一张有 id、一张没有"的认知负担，也为将来按 id 分页或引用留出位置。
ALTER TABLE public.auth_oauth2_refresh_token ADD COLUMN id bigserial;

ALTER TABLE public.auth_oauth2_refresh_token DROP CONSTRAINT auth_oauth2_refresh_token_pkey;

ALTER TABLE public.auth_oauth2_refresh_token ADD CONSTRAINT auth_oauth2_refresh_token_pkey PRIMARY KEY (id);

ALTER TABLE public.auth_oauth2_refresh_token ADD CONSTRAINT auth_oauth2_refresh_token_token_key UNIQUE (refresh_token);
