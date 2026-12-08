-- SQLite variant of sql/queries/federated.sql (same semantics, dialect fixes only).

-- name: InsertFederatedSession :exec
INSERT INTO auth_federated_session (state_hash, provider, nonce, code_verifier, return_to, expires)
VALUES (:state_hash, :provider, :nonce, :code_verifier, :return_to, :expires);

-- name: FederatedSessionByState :one
SELECT state_hash, provider, nonce, code_verifier, return_to, expires, created
FROM auth_federated_session
WHERE state_hash = :state_hash;

-- name: DeleteFederatedSession :exec
DELETE
FROM auth_federated_session
WHERE state_hash = :state_hash;

-- name: DeleteExpiredFederatedSessions :exec
DELETE
FROM auth_federated_session
WHERE expires < CURRENT_TIMESTAMP;
