-- SQLite variant of sql/queries/user.sql (same semantics, dialect fixes only).

-- name: UserById :one
SELECT id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified
FROM auth_user
WHERE id = :id;

-- name: UserByPhone :one
SELECT id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified
FROM auth_user
WHERE phone = :phone;

-- name: UserByEmail :one
SELECT id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified
FROM auth_user
WHERE lower(email) = lower(:email);

-- name: UpdateUserLoginInfo :exec
UPDATE auth_user
SET last_login_at = CURRENT_TIMESTAMP,
    login_count   = COALESCE(login_count, 0) + 1,
    updated       = CURRENT_TIMESTAMP
WHERE id = :id;

-- name: UpdateUserProfile :execrows
UPDATE auth_user
SET phone = :phone,
    email = :email,
    nickname = :nickname,
    updated = CURRENT_TIMESTAMP
WHERE id = :id;

-- name: CreateUser :one
INSERT INTO auth_user (phone, email, nickname, "group", enabled, is_verified)
VALUES (:phone, :email, :nickname, :group, 1, :is_verified)
RETURNING id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified;

-- name: LockUserForCredentialChange :one
SELECT id
FROM auth_user
WHERE id = :id;

-- name: HasAdminUser :one
SELECT EXISTS (
    SELECT 1 FROM auth_user WHERE upper("group") = 'ADMIN'
) AS has_admin;

-- name: CountUsersAdmin :one
SELECT count(*)
FROM auth_user
WHERE lower(COALESCE(email, '')) LIKE lower(:pattern)
   OR lower(COALESCE(phone, '')) LIKE lower(:pattern)
   OR lower(COALESCE(nickname, '')) LIKE lower(:pattern);

-- name: ListUsersAdmin :many
SELECT id,
       COALESCE(email, '')    AS email,
       COALESCE(phone, '')    AS phone,
       COALESCE(nickname, '') AS nickname,
       COALESCE("group", :default_group) AS "group",
       enabled,
       COALESCE(last_login_at, '1970-01-01 00:00:00') AS last_login_at,
       created
FROM auth_user
WHERE lower(COALESCE(email, '')) LIKE lower(:pattern)
   OR lower(COALESCE(phone, '')) LIKE lower(:pattern)
   OR lower(COALESCE(nickname, '')) LIKE lower(:pattern)
ORDER BY id DESC
LIMIT :page_limit OFFSET :page_offset;

-- name: UpdateUserEnabled :execrows
UPDATE auth_user
SET enabled = :enabled, updated = CURRENT_TIMESTAMP
WHERE id = :id;

-- name: UpdateUserGroup :execrows
UPDATE auth_user
SET "group" = :group_name, updated = CURRENT_TIMESTAMP
WHERE id = :id;
