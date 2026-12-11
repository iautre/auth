-- SQLite variant of sql/queries/oauth2.sql (same semantics, dialect fixes only).

-- name: CreateOAuth2Client :one
INSERT INTO auth_oauth2_client (id, name, secret, redirect_uris, scopes, grant_types, device_id, access_token_ttl, refresh_token_ttl, enabled, created, updated)
VALUES (:id, :name, :secret, :redirect_uris, :scopes, :grant_types, :device_id, :access_token_ttl, :refresh_token_ttl, :enabled, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
RETURNING id, name, secret, redirect_uris, scopes, grant_types, device_id, access_token_ttl, refresh_token_ttl, enabled, created, updated;

-- name: GetOAuth2Client :one
SELECT id, name, secret, redirect_uris, scopes, grant_types, device_id, access_token_ttl, refresh_token_ttl, enabled, created, updated
FROM auth_oauth2_client
WHERE id = :id;

-- name: DisableOAuth2Client :exec
UPDATE auth_oauth2_client SET enabled = 0
WHERE id = :id;

-- name: UpdateOAuth2Client :one
-- SQLite variant of sql/queries/oauth2.sql (same semantics, dialect fixes only).
UPDATE auth_oauth2_client
SET name              = COALESCE(NULLIF(:name, ''), name),
    secret            = COALESCE(NULLIF(:secret, ''), secret),
    redirect_uris     = COALESCE(NULLIF(:redirect_uris, ''), redirect_uris),
    scopes            = COALESCE(NULLIF(:scopes, ''), scopes),
    grant_types       = COALESCE(NULLIF(:grant_types, ''), grant_types),
    access_token_ttl  = CASE WHEN :access_token_ttl > 0 THEN :access_token_ttl ELSE access_token_ttl END,
    refresh_token_ttl = CASE WHEN :refresh_token_ttl > 0 THEN :refresh_token_ttl ELSE refresh_token_ttl END,
    enabled           = CASE WHEN :enabled IS NULL THEN enabled ELSE :enabled END,
    updated           = CURRENT_TIMESTAMP
WHERE id = :id
RETURNING id, name, secret, redirect_uris, scopes, grant_types, device_id, access_token_ttl, refresh_token_ttl, enabled, created, updated;

-- name: UpdateOAuth2ClientSecret :one
UPDATE auth_oauth2_client
SET secret  = :secret,
    updated = CURRENT_TIMESTAMP
WHERE id = :id
RETURNING id, name, secret, redirect_uris, scopes, grant_types, device_id, access_token_ttl, refresh_token_ttl, enabled, created, updated;

-- name: ListOAuth2Client :many
SELECT id, name, secret, redirect_uris, scopes, grant_types, device_id, access_token_ttl, refresh_token_ttl, enabled, created, updated
FROM auth_oauth2_client;

-- name: CreateOAuth2AuthorizationCode :one
INSERT INTO auth_oauth2_authorization_code (code, client_id, user_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, resource, expires, created)
VALUES (:code, :client_id, :user_id, :redirect_uri, :scope, :state, :nonce, :code_challenge, :code_challenge_method, :resource, :expires, CURRENT_TIMESTAMP)
RETURNING code, client_id, user_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, resource, expires, created;

-- name: GetOAuth2AuthorizationCode :one
SELECT code, client_id, user_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, resource, expires, created
FROM auth_oauth2_authorization_code
WHERE code = :code AND expires > CURRENT_TIMESTAMP;

-- name: ConsumeOAuth2AuthorizationCode :one
DELETE FROM auth_oauth2_authorization_code
WHERE code = :code AND client_id = :client_id AND expires > CURRENT_TIMESTAMP
RETURNING code, client_id, user_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, resource, expires, created;

-- name: CleanupExpiredAuthorizationCodes :exec
DELETE FROM auth_oauth2_authorization_code WHERE expires <= CURRENT_TIMESTAMP;

-- name: CreateOAuth2Token :one
INSERT INTO auth_oauth2_token (access_token, jti, token_type, client_id, user_id, scope, audience, expires, created)
VALUES (:access_token, :jti, :token_type, :client_id, :user_id, :scope, :audience, :expires, CURRENT_TIMESTAMP)
RETURNING id, access_token, jti, token_type, client_id, user_id, scope, audience, expires, created;

-- name: GetOAuth2TokenByJti :one
SELECT id, access_token, jti, token_type, client_id, user_id, scope, audience, expires, created
FROM auth_oauth2_token
WHERE jti = :jti AND expires > CURRENT_TIMESTAMP;

-- name: GetOAuth2Token :one
SELECT id, access_token, jti, token_type, client_id, user_id, scope, audience, expires, created
FROM auth_oauth2_token
WHERE access_token = :access_token AND expires > CURRENT_TIMESTAMP;

-- name: GetOAuth2TokensByUser :many
SELECT id, access_token, jti, token_type, client_id, user_id, scope, audience, expires, created
FROM auth_oauth2_token
WHERE user_id = :user_id AND expires > CURRENT_TIMESTAMP
ORDER BY created DESC;

-- name: RevokeOAuth2Token :exec
DELETE FROM auth_oauth2_token WHERE access_token = :access_token;

-- name: RevokeOAuth2TokensByUser :exec
DELETE FROM auth_oauth2_token WHERE user_id = :user_id;

-- name: CleanupExpiredTokens :exec
DELETE FROM auth_oauth2_token WHERE expires <= CURRENT_TIMESTAMP;

-- name: CreateOAuth2RefreshToken :one
INSERT INTO auth_oauth2_refresh_token (refresh_token, client_id, user_id, scope, audience, expires, created)
VALUES (:refresh_token, :client_id, :user_id, :scope, :audience, :expires, CURRENT_TIMESTAMP)
RETURNING id, refresh_token, client_id, user_id, scope, audience, expires, created;

-- name: GetOAuth2RefreshToken :one
SELECT id, refresh_token, client_id, user_id, scope, audience, expires, created
FROM auth_oauth2_refresh_token
WHERE refresh_token = :refresh_token AND expires > CURRENT_TIMESTAMP;

-- name: GetOAuth2RefreshTokensByUser :many
SELECT id, refresh_token, client_id, user_id, scope, expires, created
FROM auth_oauth2_refresh_token
WHERE user_id = :user_id AND expires > CURRENT_TIMESTAMP
ORDER BY created DESC;

-- name: RevokeOAuth2RefreshToken :exec
DELETE FROM auth_oauth2_refresh_token WHERE refresh_token = :refresh_token;

-- name: RevokeOAuth2RefreshTokensByUser :exec
DELETE FROM auth_oauth2_refresh_token WHERE user_id = :user_id;

-- name: CleanupExpiredRefreshTokens :exec
DELETE FROM auth_oauth2_refresh_token WHERE expires <= CURRENT_TIMESTAMP;

-- name: CleanupExpiredDeviceCodes :exec
DELETE FROM auth_oauth2_device_code WHERE expires <= CURRENT_TIMESTAMP;

-- name: GetOAuth2ClientStats :one
SELECT
    c.id,
    c.name,
    COUNT(DISTINCT ac.code) as auth_codes_count,
    COUNT(DISTINCT t.access_token) as active_tokens_count,
    COUNT(DISTINCT rt.refresh_token) as active_refresh_tokens_count
FROM auth_oauth2_client c
LEFT JOIN auth_oauth2_authorization_code ac ON c.id = ac.client_id
LEFT JOIN auth_oauth2_token t ON c.id = t.client_id AND t.expires > CURRENT_TIMESTAMP
LEFT JOIN auth_oauth2_refresh_token rt ON c.id = rt.client_id AND rt.expires > CURRENT_TIMESTAMP
WHERE c.id = :id
GROUP BY c.id, c.name;

-- name: GetOIDCJwk :one
SELECT id, kid, kty, use, alg, n, e, private_key, purpose, created, updated
FROM auth_oidc_jwk
WHERE kid = :kid;

-- name: ListOIDCJwks :many
SELECT id, kid, kty, use, alg, n, e, private_key, purpose, created, updated
FROM auth_oidc_jwk
ORDER BY created DESC;

-- name: GetActiveOIDCJwks :many
SELECT id, kid, kty, use, alg, n, e, private_key, purpose, created, updated
FROM auth_oidc_jwk
ORDER BY created DESC;

-- Latest key per purpose: ID Token and access token sign with different keys.
-- name: GetLatestOIDCJwkByPurpose :one
SELECT id, kid, kty, use, alg, n, e, private_key, purpose, created, updated
FROM auth_oidc_jwk
WHERE purpose = :purpose
ORDER BY created DESC
LIMIT 1;

-- name: CreateOIDCJwk :one
INSERT INTO auth_oidc_jwk (id, kid, kty, use, alg, n, e, private_key, purpose, created, updated)
VALUES (:id, :kid, :kty, :use, :alg, :n, :e, :private_key, :purpose, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
RETURNING id, kid, kty, use, alg, n, e, private_key, purpose, created, updated;

-- SQLite variant of sql/queries/oauth2.sql (same semantics, dialect fixes only).
-- name: CreateOAuth2DeviceCode :one
INSERT INTO auth_oauth2_device_code (device_code_hash, user_code, client_id, scope, resource, expires, interval_seconds, created)
VALUES (:device_code_hash, :user_code, :client_id, :scope, :resource, :expires, :interval_seconds, CURRENT_TIMESTAMP)
RETURNING device_code_hash, user_code, client_id, scope, resource, status, user_id, expires, interval_seconds, last_polled, created;

-- name: GetOAuth2DeviceCodeByHash :one
SELECT device_code_hash, user_code, client_id, scope, resource, status, user_id, expires, interval_seconds, last_polled, created
FROM auth_oauth2_device_code
WHERE device_code_hash = :device_code_hash;

-- SQLite variant of sql/queries/oauth2.sql (same semantics, dialect fixes only).
-- name: GetPendingOAuth2DeviceCodeByUserCode :one
SELECT device_code_hash, user_code, client_id, scope, resource, status, user_id, expires, interval_seconds, last_polled, created
FROM auth_oauth2_device_code
WHERE user_code = :user_code AND status = 'pending' AND expires > CURRENT_TIMESTAMP;

-- SQLite variant of sql/queries/oauth2.sql (same semantics, dialect fixes only).
-- name: ApproveOAuth2DeviceCode :one
UPDATE auth_oauth2_device_code
SET status = 'approved', user_id = :user_id
WHERE user_code = :user_code AND status = 'pending' AND expires > CURRENT_TIMESTAMP
RETURNING device_code_hash, user_code, client_id, scope, resource, status, user_id, expires, interval_seconds, last_polled, created;

-- name: DenyOAuth2DeviceCode :one
UPDATE auth_oauth2_device_code
SET status = 'denied'
WHERE user_code = :user_code AND status = 'pending' AND expires > CURRENT_TIMESTAMP
RETURNING device_code_hash, user_code, client_id, scope, resource, status, user_id, expires, interval_seconds, last_polled, created;

-- SQLite variant of sql/queries/oauth2.sql (same semantics, dialect fixes only).
-- name: RecordOAuth2DeviceCodePoll :exec
UPDATE auth_oauth2_device_code
SET last_polled = CURRENT_TIMESTAMP
WHERE device_code_hash = :device_code_hash AND status = 'pending';

-- SQLite variant of sql/queries/oauth2.sql (same semantics, dialect fixes only).
-- name: ConsumeOAuth2DeviceCode :one
UPDATE auth_oauth2_device_code
SET status = 'consumed'
WHERE device_code_hash = :device_code_hash AND status = 'approved'
RETURNING device_code_hash, user_code, client_id, scope, resource, status, user_id, expires, interval_seconds, last_polled, created;
