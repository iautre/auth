-- SQLite variant of sql/queries/identity.sql (same semantics, dialect fixes only).

-- name: IdentityByProviderSubject :one
SELECT id, user_id, provider, issuer, subject, email, email_verified, display_name, avatar, created, updated
FROM auth_identity
WHERE provider = :provider
  AND subject = :subject;

-- name: IdentitiesByUser :many
SELECT id, user_id, provider, issuer, subject, email, email_verified, display_name, avatar, created, updated
FROM auth_identity
WHERE user_id = :user_id
ORDER BY created;

-- name: InsertIdentity :one
INSERT INTO auth_identity (user_id, provider, issuer, subject, email, email_verified, display_name, avatar)
VALUES (:user_id, :provider, :issuer, :subject, :email, :email_verified, :display_name, :avatar)
RETURNING id, user_id, provider, issuer, subject, email, email_verified, display_name, avatar, created, updated;

-- name: DeleteIdentityByUserProvider :execrows
DELETE
FROM auth_identity
WHERE user_id = :user_id
  AND provider = :provider;

-- name: CountIdentitiesByUser :one
SELECT COUNT(*)
FROM auth_identity
WHERE user_id = :user_id;

-- name: CountIdentitiesByProvider :one
SELECT COUNT(*)
FROM auth_identity
WHERE provider = :provider;
