-- SQLite variant of sql/queries/passkey.sql (same semantics, dialect fixes only).

-- name: ListPasskeyCredentialsByUser :many
SELECT id, user_id, name, device_info, credential_id, public_key, attestation_type, transports, aaguid,
       sign_count, clone_warning, user_present, user_verified, backup_eligible,
       backup_state, attachment, last_used_at, created, updated
FROM auth_passkey_credential
WHERE user_id = :user_id
ORDER BY created;

-- name: DeletePasskeyCredentialByUser :execrows
DELETE FROM auth_passkey_credential
WHERE id = :id AND user_id = :user_id;

-- name: CountPasskeyCredentialsByUser :one
SELECT count(*)
FROM auth_passkey_credential
WHERE user_id = :user_id;

-- name: GetPasskeyCredentialByID :one
SELECT id, user_id, name, device_info, credential_id, public_key, attestation_type, transports, aaguid,
       sign_count, clone_warning, user_present, user_verified, backup_eligible,
       backup_state, attachment, last_used_at, created, updated
FROM auth_passkey_credential
WHERE credential_id = :credential_id;

-- name: CreatePasskeyCredential :one
INSERT INTO auth_passkey_credential (
    user_id, device_info, credential_id, public_key, attestation_type, transports, aaguid,
    sign_count, clone_warning, user_present, user_verified, backup_eligible,
    backup_state, attachment, created, updated
) VALUES (
    :user_id, :device_info, :credential_id, :public_key, :attestation_type, :transports, :aaguid,
    :sign_count, :clone_warning, :user_present, :user_verified, :backup_eligible,
    :backup_state, :attachment, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
)
RETURNING id, user_id, name, device_info, credential_id, public_key, attestation_type, transports, aaguid,
          sign_count, clone_warning, user_present, user_verified, backup_eligible,
          backup_state, attachment, last_used_at, created, updated;

-- name: UpdatePasskeyCredentialName :one
UPDATE auth_passkey_credential
SET name = :name, updated = CURRENT_TIMESTAMP
WHERE id = :id AND user_id = :user_id
RETURNING id, user_id, name, device_info, credential_id, public_key, attestation_type, transports, aaguid,
          sign_count, clone_warning, user_present, user_verified, backup_eligible,
          backup_state, attachment, last_used_at, created, updated;

-- name: UpdatePasskeyCredentialAfterAssertion :execrows
UPDATE auth_passkey_credential
SET sign_count      = :sign_count,
    clone_warning   = :clone_warning,
    user_present    = :user_present,
    user_verified   = :user_verified,
    backup_eligible = :backup_eligible,
    backup_state    = :backup_state,
    last_used_at    = CURRENT_TIMESTAMP,
    updated         = CURRENT_TIMESTAMP
WHERE user_id = :user_id AND credential_id = :credential_id;

-- name: CreatePasskeyChallenge :exec
INSERT INTO auth_passkey_challenge (token, purpose, user_id, session_data, expires, created)
VALUES (:token, :purpose, :user_id, :session_data, :expires, CURRENT_TIMESTAMP);

-- name: ConsumePasskeyChallenge :one
DELETE FROM auth_passkey_challenge
WHERE token = :token AND purpose = :purpose AND expires > CURRENT_TIMESTAMP
RETURNING token, purpose, user_id, session_data, expires, created;

-- name: DeleteExpiredPasskeyChallenges :execrows
DELETE FROM auth_passkey_challenge
WHERE expires <= CURRENT_TIMESTAMP;
