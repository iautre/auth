-- SQLite variant of sql/queries/otp.sql (same semantics, dialect fixes only).

-- name: ListOtpCredentialsByUser :many
SELECT id, user_id, name, last_used_at, created, updated
FROM auth_otp_credential
WHERE user_id = :user_id
ORDER BY created;

-- name: ListOtpSecretsByUser :many
SELECT id, secret
FROM auth_otp_credential
WHERE user_id = :user_id
ORDER BY created;

-- name: CreateOtpCredential :one
INSERT INTO auth_otp_credential (user_id, name, secret, created, updated)
VALUES (:user_id, :name, :secret, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
RETURNING id, user_id, name, secret, last_used_at, created, updated;

-- name: UpdateOtpCredentialAfterLogin :execrows
UPDATE auth_otp_credential
SET last_used_at = CURRENT_TIMESTAMP, updated = CURRENT_TIMESTAMP
WHERE id = :id AND user_id = :user_id;

-- name: CountOtpCredentialsByUser :one
SELECT count(*)
FROM auth_otp_credential
WHERE user_id = :user_id;

-- name: DeleteOtpCredentialByUser :execrows
DELETE FROM auth_otp_credential
WHERE id = :id AND user_id = :user_id;

-- name: DeleteAllOtpCredentialsByUser :execrows
DELETE FROM auth_otp_credential
WHERE user_id = :user_id;

-- name: CreateOtpEnrollment :exec
INSERT INTO auth_otp_enrollment (token, user_id, name, secret, expires, created)
VALUES (:token, :user_id, :name, :secret, :expires, CURRENT_TIMESTAMP);

-- name: GetOtpEnrollment :one
SELECT token, user_id, name, secret, expires, created
FROM auth_otp_enrollment
WHERE token = :token AND user_id = :user_id AND expires > CURRENT_TIMESTAMP;

-- name: ConsumeOtpEnrollment :execrows
DELETE FROM auth_otp_enrollment
WHERE token = :token AND user_id = :user_id AND expires > CURRENT_TIMESTAMP;

-- name: DeleteExpiredOtpEnrollments :execrows
DELETE FROM auth_otp_enrollment
WHERE expires <= CURRENT_TIMESTAMP;
