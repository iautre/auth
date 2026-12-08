-- SQLite variant of sql/queries/verification.sql (same semantics, dialect fixes only).

-- name: InsertVerificationCode :one
INSERT INTO auth_verification_code (channel, target, purpose, code_hash, expires, created)
VALUES (:channel, :target, :purpose, :code_hash, :expires, CURRENT_TIMESTAMP)
RETURNING id, channel, target, purpose, code_hash, attempts, expires, consumed_at, created;

-- name: LatestVerificationCode :one
SELECT id, channel, target, purpose, code_hash, attempts, expires, consumed_at, created
FROM auth_verification_code
WHERE channel = :channel
  AND target = :target
  AND purpose = :purpose
  AND consumed_at IS NULL
ORDER BY created DESC
LIMIT 1;

-- name: ConsumeVerificationCode :execrows
-- SQLite variant of sql/queries/verification.sql (same semantics, dialect fixes only).
UPDATE auth_verification_code
SET consumed_at = CURRENT_TIMESTAMP
WHERE id = :id
  AND consumed_at IS NULL;

-- name: IncrementVerificationAttempts :exec
UPDATE auth_verification_code
SET attempts = attempts + 1
WHERE id = :id;

-- name: CountVerificationCodesSince :one
SELECT COUNT(*)
FROM auth_verification_code
WHERE channel = :channel
  AND target = :target
  AND purpose = :purpose
  AND created > :created;

-- name: CountVerificationCodesByTargetSince :one
SELECT COUNT(*)
FROM auth_verification_code
WHERE target = :target
  AND created > :created;

-- name: DeleteExpiredVerificationCodes :exec
DELETE
FROM auth_verification_code
WHERE expires < CURRENT_TIMESTAMP;
