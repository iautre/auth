-- 系统设置键值对：管理页读写，未配置时由调用方回退环境变量。
-- name: GetSystemSetting :one
SELECT value FROM public.auth_system_setting WHERE key = $1;

-- name: UpsertSystemSetting :exec
INSERT INTO public.auth_system_setting (key, value, updated)
VALUES ($1, $2, now())
ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated = now();
