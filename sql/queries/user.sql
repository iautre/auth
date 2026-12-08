-- name: UserById :one
SELECT id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified
FROM public.auth_user
WHERE id = $1;

-- name: UserByPhone :one
SELECT id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified
FROM public.auth_user
WHERE phone = $1;

-- name: UserByEmail :one
SELECT id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified
FROM public.auth_user
WHERE lower(email) = lower($1);

-- name: UpdateUserLoginInfo :exec
UPDATE public.auth_user
SET last_login_at = NOW(),
    login_count   = COALESCE(login_count, 0) + 1,
    updated       = NOW()
WHERE id = $1;

-- name: UpdateUserProfile :execrows
UPDATE public.auth_user
SET phone = $2,
    email = $3,
    nickname = $4,
    updated = NOW()
WHERE id = $1;

-- name: CreateUser :one
INSERT INTO public.auth_user (phone, email, nickname, "group", enabled, is_verified)
VALUES ($1, $2, $3, $4, true, $5)
RETURNING id, phone, email, nickname, "group", enabled, created, updated, aid, last_login_at, login_count, avatar, is_verified;

-- name: LockUserForCredentialChange :one
SELECT id
FROM public.auth_user
WHERE id = $1
FOR UPDATE;

-- name: HasAdminUser :one
SELECT EXISTS (
    SELECT 1 FROM public.auth_user WHERE upper("group") = 'ADMIN'
) AS has_admin;

-- name: CountUsersAdmin :one
SELECT count(*)
FROM public.auth_user
WHERE COALESCE(email, '') ILIKE $1
   OR COALESCE(phone, '') ILIKE $1
   OR COALESCE(nickname, '') ILIKE $1;

-- name: ListUsersAdmin :many
SELECT id,
       COALESCE(email, '')    AS email,
       COALESCE(phone, '')    AS phone,
       COALESCE(nickname, '') AS nickname,
       COALESCE("group", $2)  AS "group",
       enabled,
       COALESCE(last_login_at, to_timestamp(0)) AS last_login_at,
       created
FROM public.auth_user
WHERE COALESCE(email, '') ILIKE $1
   OR COALESCE(phone, '') ILIKE $1
   OR COALESCE(nickname, '') ILIKE $1
ORDER BY id DESC
LIMIT $3 OFFSET $4;

-- name: UpdateUserEnabled :execrows
UPDATE public.auth_user
SET enabled = $2, updated = now()
WHERE id = $1;

-- name: UpdateUserGroup :execrows
UPDATE public.auth_user
SET "group" = $2, updated = now()
WHERE id = $1;
