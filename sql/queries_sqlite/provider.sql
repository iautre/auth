-- SQLite variant of sql/queries/provider.sql (same semantics, dialect fixes only).

-- name: ListIdentityProviders :many
-- SQLite variant of sql/queries/provider.sql (same semantics, dialect fixes only).
SELECT id, name, label, issuer, client_id, client_secret, scopes, auto_register, enabled, created, updated
FROM auth_identity_provider
ORDER BY id;

-- name: ListPublicIdentityProviders :many
-- SQLite variant of sql/queries/provider.sql (same semantics, dialect fixes only).
SELECT name, label
FROM auth_identity_provider
WHERE enabled = 1
ORDER BY id;

-- name: IdentityProviderByName :one
SELECT id, name, label, issuer, client_id, client_secret, scopes, auto_register, enabled, created, updated
FROM auth_identity_provider
WHERE name = :name;

-- name: IdentityProviderById :one
SELECT id, name, label, issuer, client_id, client_secret, scopes, auto_register, enabled, created, updated
FROM auth_identity_provider
WHERE id = :id;

-- name: CreateIdentityProvider :one
INSERT INTO auth_identity_provider (name, label, issuer, client_id, client_secret, scopes, auto_register, enabled, created, updated)
VALUES (:name, :label, :issuer, :client_id, :client_secret, :scopes, :auto_register, :enabled, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
RETURNING id, name, label, issuer, client_id, client_secret, scopes, auto_register, enabled, created, updated;

-- name: UpdateIdentityProvider :one
UPDATE auth_identity_provider
SET label         = :label,
    issuer        = :issuer,
    client_id     = :client_id,
    client_secret = :client_secret,
    scopes        = :scopes,
    auto_register = :auto_register,
    enabled       = :enabled,
    updated       = CURRENT_TIMESTAMP
WHERE id = :id
RETURNING id, name, label, issuer, client_id, client_secret, scopes, auto_register, enabled, created, updated;

-- name: DeleteIdentityProvider :execrows
DELETE
FROM auth_identity_provider
WHERE id = :id;
