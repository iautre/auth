-- SQLite variant of sql/queries/setting.sql (same semantics, dialect fixes only).

-- name: GetSystemSetting :one
SELECT value FROM auth_system_setting WHERE key = :key;

-- name: UpsertSystemSetting :exec
INSERT INTO auth_system_setting (key, value, updated)
VALUES (:key, :value, CURRENT_TIMESTAMP)
ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated = CURRENT_TIMESTAMP;
