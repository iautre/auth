package store

import (
	"context"

	"github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/internal/dbsqlite"
	"github.com/jackc/pgx/v5/pgtype"
)

// 本文件是两种后端的转发层：pg 分支直接透传，sqlite 分支把参数换成对应生成包的类型、
// 把结果换回 db.* 模型。业务层只认 db.* 类型。

func (q *Queries) DeleteExpiredFederatedSessions(ctx context.Context) error {
	if q.pg != nil {
		return q.pg.DeleteExpiredFederatedSessions(ctx)
	}
	return q.lite.DeleteExpiredFederatedSessions(ctx)
}

func (q *Queries) DeleteFederatedSession(ctx context.Context, stateHash string) error {
	if q.pg != nil {
		return q.pg.DeleteFederatedSession(ctx, stateHash)
	}
	return q.lite.DeleteFederatedSession(ctx, stateHash)
}

func (q *Queries) FederatedSessionByState(ctx context.Context, stateHash string) (db.AuthFederatedSession, error) {
	if q.pg != nil {
		return q.pg.FederatedSessionByState(ctx, stateHash)
	}
	v, err := q.lite.FederatedSessionByState(ctx, stateHash)
	return convAuthFederatedSession(v), err
}

func (q *Queries) InsertFederatedSession(ctx context.Context, arg db.InsertFederatedSessionParams) error {
	if q.pg != nil {
		return q.pg.InsertFederatedSession(ctx, arg)
	}
	return q.lite.InsertFederatedSession(ctx, dbsqlite.InsertFederatedSessionParams{
		StateHash:    arg.StateHash,
		Provider:     arg.Provider,
		Nonce:        arg.Nonce,
		CodeVerifier: arg.CodeVerifier,
		ReturnTo:     arg.ReturnTo,
		Expires:      arg.Expires,
	})
}

func (q *Queries) CountIdentitiesByProvider(ctx context.Context, provider string) (int64, error) {
	if q.pg != nil {
		return q.pg.CountIdentitiesByProvider(ctx, provider)
	}
	return q.lite.CountIdentitiesByProvider(ctx, provider)
}

func (q *Queries) CountIdentitiesByUser(ctx context.Context, userID int64) (int64, error) {
	if q.pg != nil {
		return q.pg.CountIdentitiesByUser(ctx, userID)
	}
	return q.lite.CountIdentitiesByUser(ctx, userID)
}

func (q *Queries) DeleteIdentityByUserProvider(ctx context.Context, arg db.DeleteIdentityByUserProviderParams) (int64, error) {
	if q.pg != nil {
		return q.pg.DeleteIdentityByUserProvider(ctx, arg)
	}
	return q.lite.DeleteIdentityByUserProvider(ctx, dbsqlite.DeleteIdentityByUserProviderParams{
		UserID:   arg.UserID,
		Provider: arg.Provider,
	})
}

func (q *Queries) IdentitiesByUser(ctx context.Context, userID int64) ([]db.AuthIdentity, error) {
	if q.pg != nil {
		return q.pg.IdentitiesByUser(ctx, userID)
	}
	v, err := q.lite.IdentitiesByUser(ctx, userID)
	return convAuthIdentities(v), err
}

func (q *Queries) IdentityByProviderSubject(ctx context.Context, arg db.IdentityByProviderSubjectParams) (db.AuthIdentity, error) {
	if q.pg != nil {
		return q.pg.IdentityByProviderSubject(ctx, arg)
	}
	v, err := q.lite.IdentityByProviderSubject(ctx, dbsqlite.IdentityByProviderSubjectParams{
		Provider: arg.Provider,
		Subject:  arg.Subject,
	})
	return convAuthIdentity(v), err
}

func (q *Queries) InsertIdentity(ctx context.Context, arg db.InsertIdentityParams) (db.AuthIdentity, error) {
	if q.pg != nil {
		return q.pg.InsertIdentity(ctx, arg)
	}
	v, err := q.lite.InsertIdentity(ctx, dbsqlite.InsertIdentityParams{
		UserID:        arg.UserID,
		Provider:      arg.Provider,
		Issuer:        arg.Issuer,
		Subject:       arg.Subject,
		Email:         arg.Email,
		EmailVerified: arg.EmailVerified,
		DisplayName:   arg.DisplayName,
		Avatar:        arg.Avatar,
	})
	return convAuthIdentity(v), err
}

func (q *Queries) ApproveOAuth2DeviceCode(ctx context.Context, arg db.ApproveOAuth2DeviceCodeParams) (db.AuthOauth2DeviceCode, error) {
	if q.pg != nil {
		return q.pg.ApproveOAuth2DeviceCode(ctx, arg)
	}
	v, err := q.lite.ApproveOAuth2DeviceCode(ctx, dbsqlite.ApproveOAuth2DeviceCodeParams{
		UserCode: arg.UserCode,
		UserID:   arg.UserID,
	})
	return convAuthOauth2DeviceCode(v), err
}

func (q *Queries) CleanupExpiredAuthorizationCodes(ctx context.Context) error {
	if q.pg != nil {
		return q.pg.CleanupExpiredAuthorizationCodes(ctx)
	}
	return q.lite.CleanupExpiredAuthorizationCodes(ctx)
}

func (q *Queries) CleanupExpiredDeviceCodes(ctx context.Context) error {
	if q.pg != nil {
		return q.pg.CleanupExpiredDeviceCodes(ctx)
	}
	return q.lite.CleanupExpiredDeviceCodes(ctx)
}

func (q *Queries) CleanupExpiredRefreshTokens(ctx context.Context) error {
	if q.pg != nil {
		return q.pg.CleanupExpiredRefreshTokens(ctx)
	}
	return q.lite.CleanupExpiredRefreshTokens(ctx)
}

func (q *Queries) CleanupExpiredTokens(ctx context.Context) error {
	if q.pg != nil {
		return q.pg.CleanupExpiredTokens(ctx)
	}
	return q.lite.CleanupExpiredTokens(ctx)
}

func (q *Queries) ConsumeOAuth2AuthorizationCode(ctx context.Context, arg db.ConsumeOAuth2AuthorizationCodeParams) (db.AuthOauth2AuthorizationCode, error) {
	if q.pg != nil {
		return q.pg.ConsumeOAuth2AuthorizationCode(ctx, arg)
	}
	v, err := q.lite.ConsumeOAuth2AuthorizationCode(ctx, dbsqlite.ConsumeOAuth2AuthorizationCodeParams{
		Code:     arg.Code,
		ClientID: arg.ClientID,
	})
	return convAuthOauth2AuthorizationCode(v), err
}

func (q *Queries) ConsumeOAuth2DeviceCode(ctx context.Context, deviceCodeHash string) (db.AuthOauth2DeviceCode, error) {
	if q.pg != nil {
		return q.pg.ConsumeOAuth2DeviceCode(ctx, deviceCodeHash)
	}
	v, err := q.lite.ConsumeOAuth2DeviceCode(ctx, deviceCodeHash)
	return convAuthOauth2DeviceCode(v), err
}

func (q *Queries) CreateOAuth2AuthorizationCode(ctx context.Context, arg db.CreateOAuth2AuthorizationCodeParams) (db.AuthOauth2AuthorizationCode, error) {
	if q.pg != nil {
		return q.pg.CreateOAuth2AuthorizationCode(ctx, arg)
	}
	v, err := q.lite.CreateOAuth2AuthorizationCode(ctx, dbsqlite.CreateOAuth2AuthorizationCodeParams{
		Code:                arg.Code,
		ClientID:            arg.ClientID,
		UserID:              arg.UserID,
		RedirectUri:         arg.RedirectUri,
		Scope:               arg.Scope,
		State:               arg.State,
		Nonce:               arg.Nonce,
		CodeChallenge:       arg.CodeChallenge,
		CodeChallengeMethod: arg.CodeChallengeMethod,
		Resource:            arg.Resource,
		Expires:             arg.Expires,
	})
	return convAuthOauth2AuthorizationCode(v), err
}

func (q *Queries) CreateOAuth2Client(ctx context.Context, arg db.CreateOAuth2ClientParams) (db.AuthOauth2Client, error) {
	if q.pg != nil {
		return q.pg.CreateOAuth2Client(ctx, arg)
	}
	v, err := q.lite.CreateOAuth2Client(ctx, dbsqlite.CreateOAuth2ClientParams{
		ID:              arg.ID,
		Name:            arg.Name,
		Secret:          arg.Secret,
		RedirectUris:    arg.RedirectUris,
		Scopes:          arg.Scopes,
		GrantTypes:      arg.GrantTypes,
		DeviceID:        arg.DeviceID,
		AccessTokenTtl:  arg.AccessTokenTtl,
		RefreshTokenTtl: arg.RefreshTokenTtl,
		Enabled:         arg.Enabled,
	})
	return convAuthOauth2Client(v), err
}

func (q *Queries) CreateOAuth2DeviceCode(ctx context.Context, arg db.CreateOAuth2DeviceCodeParams) (db.AuthOauth2DeviceCode, error) {
	if q.pg != nil {
		return q.pg.CreateOAuth2DeviceCode(ctx, arg)
	}
	v, err := q.lite.CreateOAuth2DeviceCode(ctx, dbsqlite.CreateOAuth2DeviceCodeParams{
		DeviceCodeHash:  arg.DeviceCodeHash,
		UserCode:        arg.UserCode,
		ClientID:        arg.ClientID,
		Scope:           arg.Scope,
		Resource:        arg.Resource,
		Expires:         arg.Expires,
		IntervalSeconds: int64(arg.IntervalSeconds),
	})
	return convAuthOauth2DeviceCode(v), err
}

func (q *Queries) CreateOAuth2RefreshToken(ctx context.Context, arg db.CreateOAuth2RefreshTokenParams) (db.AuthOauth2RefreshToken, error) {
	if q.pg != nil {
		return q.pg.CreateOAuth2RefreshToken(ctx, arg)
	}
	v, err := q.lite.CreateOAuth2RefreshToken(ctx, dbsqlite.CreateOAuth2RefreshTokenParams{
		RefreshToken: arg.RefreshToken,
		ClientID:     arg.ClientID,
		UserID:       arg.UserID,
		Scope:        arg.Scope,
		Audience:     arg.Audience,
		Expires:      arg.Expires,
	})
	return convAuthOauth2RefreshToken(v), err
}

func (q *Queries) CreateOAuth2Token(ctx context.Context, arg db.CreateOAuth2TokenParams) (db.AuthOauth2Token, error) {
	if q.pg != nil {
		return q.pg.CreateOAuth2Token(ctx, arg)
	}
	v, err := q.lite.CreateOAuth2Token(ctx, dbsqlite.CreateOAuth2TokenParams{
		AccessToken: arg.AccessToken,
		Jti:         arg.Jti,
		TokenType:   arg.TokenType,
		ClientID:    arg.ClientID,
		UserID:      arg.UserID,
		Scope:       arg.Scope,
		Audience:    arg.Audience,
		Expires:     arg.Expires,
	})
	return convAuthOauth2Token(v), err
}

func (q *Queries) CreateOIDCJwk(ctx context.Context, arg db.CreateOIDCJwkParams) (db.AuthOidcJwk, error) {
	if q.pg != nil {
		return q.pg.CreateOIDCJwk(ctx, arg)
	}
	v, err := q.lite.CreateOIDCJwk(ctx, dbsqlite.CreateOIDCJwkParams{
		ID:         arg.ID,
		Kid:        arg.Kid,
		Kty:        arg.Kty,
		Use:        arg.Use,
		Alg:        arg.Alg,
		N:          arg.N,
		E:          arg.E,
		PrivateKey: arg.PrivateKey,
		Purpose:    arg.Purpose,
	})
	return convAuthOidcJwk(v), err
}

func (q *Queries) DenyOAuth2DeviceCode(ctx context.Context, userCode string) (db.AuthOauth2DeviceCode, error) {
	if q.pg != nil {
		return q.pg.DenyOAuth2DeviceCode(ctx, userCode)
	}
	v, err := q.lite.DenyOAuth2DeviceCode(ctx, userCode)
	return convAuthOauth2DeviceCode(v), err
}

func (q *Queries) DisableOAuth2Client(ctx context.Context, id string) error {
	if q.pg != nil {
		return q.pg.DisableOAuth2Client(ctx, id)
	}
	return q.lite.DisableOAuth2Client(ctx, id)
}

func (q *Queries) GetActiveOIDCJwks(ctx context.Context) ([]db.AuthOidcJwk, error) {
	if q.pg != nil {
		return q.pg.GetActiveOIDCJwks(ctx)
	}
	v, err := q.lite.GetActiveOIDCJwks(ctx)
	return convAuthOidcJwks(v), err
}

func (q *Queries) GetLatestOIDCJwkByPurpose(ctx context.Context, purpose string) (db.AuthOidcJwk, error) {
	if q.pg != nil {
		return q.pg.GetLatestOIDCJwkByPurpose(ctx, purpose)
	}
	v, err := q.lite.GetLatestOIDCJwkByPurpose(ctx, purpose)
	return convAuthOidcJwk(v), err
}

func (q *Queries) GetOAuth2AuthorizationCode(ctx context.Context, code string) (db.AuthOauth2AuthorizationCode, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2AuthorizationCode(ctx, code)
	}
	v, err := q.lite.GetOAuth2AuthorizationCode(ctx, code)
	return convAuthOauth2AuthorizationCode(v), err
}

func (q *Queries) GetOAuth2TokenByJti(ctx context.Context, jti pgtype.Text) (db.AuthOauth2Token, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2TokenByJti(ctx, jti)
	}
	v, err := q.lite.GetOAuth2TokenByJti(ctx, jti)
	return convAuthOauth2Token(v), err
}

func (q *Queries) GetOAuth2Client(ctx context.Context, id string) (db.AuthOauth2Client, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2Client(ctx, id)
	}
	v, err := q.lite.GetOAuth2Client(ctx, id)
	return convAuthOauth2Client(v), err
}

func (q *Queries) GetOAuth2ClientStats(ctx context.Context, id string) (db.GetOAuth2ClientStatsRow, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2ClientStats(ctx, id)
	}
	v, err := q.lite.GetOAuth2ClientStats(ctx, id)
	return convGetOAuth2ClientStatsRow(v), err
}

func (q *Queries) GetOAuth2DeviceCodeByHash(ctx context.Context, deviceCodeHash string) (db.AuthOauth2DeviceCode, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2DeviceCodeByHash(ctx, deviceCodeHash)
	}
	v, err := q.lite.GetOAuth2DeviceCodeByHash(ctx, deviceCodeHash)
	return convAuthOauth2DeviceCode(v), err
}

func (q *Queries) GetOAuth2RefreshToken(ctx context.Context, refreshToken string) (db.AuthOauth2RefreshToken, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2RefreshToken(ctx, refreshToken)
	}
	v, err := q.lite.GetOAuth2RefreshToken(ctx, refreshToken)
	return convAuthOauth2RefreshToken(v), err
}

func (q *Queries) GetOAuth2RefreshTokensByUser(ctx context.Context, userID int64) ([]db.GetOAuth2RefreshTokensByUserRow, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2RefreshTokensByUser(ctx, userID)
	}
	v, err := q.lite.GetOAuth2RefreshTokensByUser(ctx, userID)
	return convGetOAuth2RefreshTokensByUserRows(v), err
}

func (q *Queries) GetOAuth2Token(ctx context.Context, accessToken string) (db.AuthOauth2Token, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2Token(ctx, accessToken)
	}
	v, err := q.lite.GetOAuth2Token(ctx, accessToken)
	return convAuthOauth2Token(v), err
}

func (q *Queries) GetOAuth2TokensByUser(ctx context.Context, userID int64) ([]db.AuthOauth2Token, error) {
	if q.pg != nil {
		return q.pg.GetOAuth2TokensByUser(ctx, userID)
	}
	v, err := q.lite.GetOAuth2TokensByUser(ctx, userID)
	return convAuthOauth2Tokens(v), err
}

func (q *Queries) GetOIDCJwk(ctx context.Context, kid string) (db.AuthOidcJwk, error) {
	if q.pg != nil {
		return q.pg.GetOIDCJwk(ctx, kid)
	}
	v, err := q.lite.GetOIDCJwk(ctx, kid)
	return convAuthOidcJwk(v), err
}

func (q *Queries) GetPendingOAuth2DeviceCodeByUserCode(ctx context.Context, userCode string) (db.AuthOauth2DeviceCode, error) {
	if q.pg != nil {
		return q.pg.GetPendingOAuth2DeviceCodeByUserCode(ctx, userCode)
	}
	v, err := q.lite.GetPendingOAuth2DeviceCodeByUserCode(ctx, userCode)
	return convAuthOauth2DeviceCode(v), err
}

func (q *Queries) ListOAuth2Client(ctx context.Context) ([]db.AuthOauth2Client, error) {
	if q.pg != nil {
		return q.pg.ListOAuth2Client(ctx)
	}
	v, err := q.lite.ListOAuth2Client(ctx)
	return convAuthOauth2Clients(v), err
}

func (q *Queries) ListOIDCJwks(ctx context.Context) ([]db.AuthOidcJwk, error) {
	if q.pg != nil {
		return q.pg.ListOIDCJwks(ctx)
	}
	v, err := q.lite.ListOIDCJwks(ctx)
	return convAuthOidcJwks(v), err
}

func (q *Queries) RecordOAuth2DeviceCodePoll(ctx context.Context, deviceCodeHash string) error {
	if q.pg != nil {
		return q.pg.RecordOAuth2DeviceCodePoll(ctx, deviceCodeHash)
	}
	return q.lite.RecordOAuth2DeviceCodePoll(ctx, deviceCodeHash)
}

func (q *Queries) RevokeOAuth2RefreshToken(ctx context.Context, refreshToken string) error {
	if q.pg != nil {
		return q.pg.RevokeOAuth2RefreshToken(ctx, refreshToken)
	}
	return q.lite.RevokeOAuth2RefreshToken(ctx, refreshToken)
}

func (q *Queries) RevokeOAuth2RefreshTokensByUser(ctx context.Context, userID int64) error {
	if q.pg != nil {
		return q.pg.RevokeOAuth2RefreshTokensByUser(ctx, userID)
	}
	return q.lite.RevokeOAuth2RefreshTokensByUser(ctx, userID)
}

func (q *Queries) RevokeOAuth2Token(ctx context.Context, accessToken string) error {
	if q.pg != nil {
		return q.pg.RevokeOAuth2Token(ctx, accessToken)
	}
	return q.lite.RevokeOAuth2Token(ctx, accessToken)
}

func (q *Queries) RevokeOAuth2TokensByUser(ctx context.Context, userID int64) error {
	if q.pg != nil {
		return q.pg.RevokeOAuth2TokensByUser(ctx, userID)
	}
	return q.lite.RevokeOAuth2TokensByUser(ctx, userID)
}

func (q *Queries) UpdateOAuth2Client(ctx context.Context, arg db.UpdateOAuth2ClientParams) (db.AuthOauth2Client, error) {
	if q.pg != nil {
		return q.pg.UpdateOAuth2Client(ctx, arg)
	}
	var enabled interface{}
	if arg.Enabled.Valid {
		enabled = arg.Enabled.Bool
	}
	v, err := q.lite.UpdateOAuth2Client(ctx, dbsqlite.UpdateOAuth2ClientParams{
		Name:            arg.Name,
		Secret:          arg.Secret,
		RedirectUris:    arg.RedirectUris,
		Scopes:          arg.Scopes,
		GrantTypes:      arg.GrantTypes,
		AccessTokenTtl:  arg.AccessTokenTtl,
		RefreshTokenTtl: arg.RefreshTokenTtl,
		Enabled:         enabled,
		ID:              arg.ID,
	})
	return convAuthOauth2Client(v), err
}

func (q *Queries) UpdateOAuth2ClientSecret(ctx context.Context, arg db.UpdateOAuth2ClientSecretParams) (db.AuthOauth2Client, error) {
	if q.pg != nil {
		return q.pg.UpdateOAuth2ClientSecret(ctx, arg)
	}
	v, err := q.lite.UpdateOAuth2ClientSecret(ctx, dbsqlite.UpdateOAuth2ClientSecretParams{
		Secret: arg.Secret,
		ID:     arg.ID,
	})
	return convAuthOauth2Client(v), err
}

func (q *Queries) ConsumeOtpEnrollment(ctx context.Context, arg db.ConsumeOtpEnrollmentParams) (int64, error) {
	if q.pg != nil {
		return q.pg.ConsumeOtpEnrollment(ctx, arg)
	}
	return q.lite.ConsumeOtpEnrollment(ctx, dbsqlite.ConsumeOtpEnrollmentParams{
		Token:  arg.Token,
		UserID: arg.UserID,
	})
}

func (q *Queries) CountOtpCredentialsByUser(ctx context.Context, userID int64) (int64, error) {
	if q.pg != nil {
		return q.pg.CountOtpCredentialsByUser(ctx, userID)
	}
	return q.lite.CountOtpCredentialsByUser(ctx, userID)
}

func (q *Queries) CreateOtpCredential(ctx context.Context, arg db.CreateOtpCredentialParams) (db.AuthOtpCredential, error) {
	if q.pg != nil {
		return q.pg.CreateOtpCredential(ctx, arg)
	}
	v, err := q.lite.CreateOtpCredential(ctx, dbsqlite.CreateOtpCredentialParams{
		UserID: arg.UserID,
		Name:   arg.Name,
		Secret: arg.Secret,
	})
	return convAuthOtpCredential(v), err
}

func (q *Queries) CreateOtpEnrollment(ctx context.Context, arg db.CreateOtpEnrollmentParams) error {
	if q.pg != nil {
		return q.pg.CreateOtpEnrollment(ctx, arg)
	}
	return q.lite.CreateOtpEnrollment(ctx, dbsqlite.CreateOtpEnrollmentParams{
		Token:   arg.Token,
		UserID:  arg.UserID,
		Name:    arg.Name,
		Secret:  arg.Secret,
		Expires: arg.Expires,
	})
}

func (q *Queries) DeleteAllOtpCredentialsByUser(ctx context.Context, userID int64) (int64, error) {
	if q.pg != nil {
		return q.pg.DeleteAllOtpCredentialsByUser(ctx, userID)
	}
	return q.lite.DeleteAllOtpCredentialsByUser(ctx, userID)
}

func (q *Queries) DeleteExpiredOtpEnrollments(ctx context.Context) (int64, error) {
	if q.pg != nil {
		return q.pg.DeleteExpiredOtpEnrollments(ctx)
	}
	return q.lite.DeleteExpiredOtpEnrollments(ctx)
}

func (q *Queries) DeleteOtpCredentialByUser(ctx context.Context, arg db.DeleteOtpCredentialByUserParams) (int64, error) {
	if q.pg != nil {
		return q.pg.DeleteOtpCredentialByUser(ctx, arg)
	}
	return q.lite.DeleteOtpCredentialByUser(ctx, dbsqlite.DeleteOtpCredentialByUserParams{
		ID:     arg.ID,
		UserID: arg.UserID,
	})
}

func (q *Queries) GetOtpEnrollment(ctx context.Context, arg db.GetOtpEnrollmentParams) (db.AuthOtpEnrollment, error) {
	if q.pg != nil {
		return q.pg.GetOtpEnrollment(ctx, arg)
	}
	v, err := q.lite.GetOtpEnrollment(ctx, dbsqlite.GetOtpEnrollmentParams{
		Token:  arg.Token,
		UserID: arg.UserID,
	})
	return convAuthOtpEnrollment(v), err
}

func (q *Queries) ListOtpCredentialsByUser(ctx context.Context, userID int64) ([]db.ListOtpCredentialsByUserRow, error) {
	if q.pg != nil {
		return q.pg.ListOtpCredentialsByUser(ctx, userID)
	}
	v, err := q.lite.ListOtpCredentialsByUser(ctx, userID)
	return convListOtpCredentialsByUserRows(v), err
}

func (q *Queries) ListOtpSecretsByUser(ctx context.Context, userID int64) ([]db.ListOtpSecretsByUserRow, error) {
	if q.pg != nil {
		return q.pg.ListOtpSecretsByUser(ctx, userID)
	}
	v, err := q.lite.ListOtpSecretsByUser(ctx, userID)
	return convListOtpSecretsByUserRows(v), err
}

func (q *Queries) UpdateOtpCredentialAfterLogin(ctx context.Context, arg db.UpdateOtpCredentialAfterLoginParams) (int64, error) {
	if q.pg != nil {
		return q.pg.UpdateOtpCredentialAfterLogin(ctx, arg)
	}
	return q.lite.UpdateOtpCredentialAfterLogin(ctx, dbsqlite.UpdateOtpCredentialAfterLoginParams{
		ID:     arg.ID,
		UserID: arg.UserID,
	})
}

func (q *Queries) ConsumePasskeyChallenge(ctx context.Context, arg db.ConsumePasskeyChallengeParams) (db.AuthPasskeyChallenge, error) {
	if q.pg != nil {
		return q.pg.ConsumePasskeyChallenge(ctx, arg)
	}
	v, err := q.lite.ConsumePasskeyChallenge(ctx, dbsqlite.ConsumePasskeyChallengeParams{
		Token:   arg.Token,
		Purpose: arg.Purpose,
	})
	return convAuthPasskeyChallenge(v), err
}

func (q *Queries) CountPasskeyCredentialsByUser(ctx context.Context, userID int64) (int64, error) {
	if q.pg != nil {
		return q.pg.CountPasskeyCredentialsByUser(ctx, userID)
	}
	return q.lite.CountPasskeyCredentialsByUser(ctx, userID)
}

func (q *Queries) CreatePasskeyChallenge(ctx context.Context, arg db.CreatePasskeyChallengeParams) error {
	if q.pg != nil {
		return q.pg.CreatePasskeyChallenge(ctx, arg)
	}
	return q.lite.CreatePasskeyChallenge(ctx, dbsqlite.CreatePasskeyChallengeParams{
		Token:       arg.Token,
		Purpose:     arg.Purpose,
		UserID:      arg.UserID,
		SessionData: arg.SessionData,
		Expires:     arg.Expires,
	})
}

func (q *Queries) CreatePasskeyCredential(ctx context.Context, arg db.CreatePasskeyCredentialParams) (db.AuthPasskeyCredential, error) {
	if q.pg != nil {
		return q.pg.CreatePasskeyCredential(ctx, arg)
	}
	v, err := q.lite.CreatePasskeyCredential(ctx, dbsqlite.CreatePasskeyCredentialParams{
		UserID:          arg.UserID,
		DeviceInfo:      arg.DeviceInfo,
		CredentialID:    arg.CredentialID,
		PublicKey:       arg.PublicKey,
		AttestationType: arg.AttestationType,
		Transports:      arg.Transports,
		Aaguid:          arg.Aaguid,
		SignCount:       arg.SignCount,
		CloneWarning:    arg.CloneWarning,
		UserPresent:     arg.UserPresent,
		UserVerified:    arg.UserVerified,
		BackupEligible:  arg.BackupEligible,
		BackupState:     arg.BackupState,
		Attachment:      arg.Attachment,
	})
	return convAuthPasskeyCredential(v), err
}

func (q *Queries) DeleteExpiredPasskeyChallenges(ctx context.Context) (int64, error) {
	if q.pg != nil {
		return q.pg.DeleteExpiredPasskeyChallenges(ctx)
	}
	return q.lite.DeleteExpiredPasskeyChallenges(ctx)
}

func (q *Queries) DeletePasskeyCredentialByUser(ctx context.Context, arg db.DeletePasskeyCredentialByUserParams) (int64, error) {
	if q.pg != nil {
		return q.pg.DeletePasskeyCredentialByUser(ctx, arg)
	}
	return q.lite.DeletePasskeyCredentialByUser(ctx, dbsqlite.DeletePasskeyCredentialByUserParams{
		ID:     arg.ID,
		UserID: arg.UserID,
	})
}

func (q *Queries) GetPasskeyCredentialByID(ctx context.Context, credentialID []byte) (db.AuthPasskeyCredential, error) {
	if q.pg != nil {
		return q.pg.GetPasskeyCredentialByID(ctx, credentialID)
	}
	v, err := q.lite.GetPasskeyCredentialByID(ctx, credentialID)
	return convAuthPasskeyCredential(v), err
}

func (q *Queries) ListPasskeyCredentialsByUser(ctx context.Context, userID int64) ([]db.AuthPasskeyCredential, error) {
	if q.pg != nil {
		return q.pg.ListPasskeyCredentialsByUser(ctx, userID)
	}
	v, err := q.lite.ListPasskeyCredentialsByUser(ctx, userID)
	return convAuthPasskeyCredentials(v), err
}

func (q *Queries) UpdatePasskeyCredentialAfterAssertion(ctx context.Context, arg db.UpdatePasskeyCredentialAfterAssertionParams) (int64, error) {
	if q.pg != nil {
		return q.pg.UpdatePasskeyCredentialAfterAssertion(ctx, arg)
	}
	return q.lite.UpdatePasskeyCredentialAfterAssertion(ctx, dbsqlite.UpdatePasskeyCredentialAfterAssertionParams{
		UserID:         arg.UserID,
		CredentialID:   arg.CredentialID,
		SignCount:      arg.SignCount,
		CloneWarning:   arg.CloneWarning,
		UserPresent:    arg.UserPresent,
		UserVerified:   arg.UserVerified,
		BackupEligible: arg.BackupEligible,
		BackupState:    arg.BackupState,
	})
}

func (q *Queries) UpdatePasskeyCredentialName(ctx context.Context, arg db.UpdatePasskeyCredentialNameParams) (db.AuthPasskeyCredential, error) {
	if q.pg != nil {
		return q.pg.UpdatePasskeyCredentialName(ctx, arg)
	}
	v, err := q.lite.UpdatePasskeyCredentialName(ctx, dbsqlite.UpdatePasskeyCredentialNameParams{
		ID:     arg.ID,
		UserID: arg.UserID,
		Name:   arg.Name,
	})
	return convAuthPasskeyCredential(v), err
}

func (q *Queries) CreateIdentityProvider(ctx context.Context, arg db.CreateIdentityProviderParams) (db.AuthIdentityProvider, error) {
	if q.pg != nil {
		return q.pg.CreateIdentityProvider(ctx, arg)
	}
	v, err := q.lite.CreateIdentityProvider(ctx, dbsqlite.CreateIdentityProviderParams{
		Name:         arg.Name,
		Label:        arg.Label,
		Issuer:       arg.Issuer,
		ClientID:     arg.ClientID,
		ClientSecret: arg.ClientSecret,
		Scopes:       arg.Scopes,
		AutoRegister: arg.AutoRegister,
		Enabled:      arg.Enabled,
	})
	return convAuthIdentityProvider(v), err
}

func (q *Queries) DeleteIdentityProvider(ctx context.Context, id int64) (int64, error) {
	if q.pg != nil {
		return q.pg.DeleteIdentityProvider(ctx, id)
	}
	return q.lite.DeleteIdentityProvider(ctx, id)
}

func (q *Queries) IdentityProviderById(ctx context.Context, id int64) (db.AuthIdentityProvider, error) {
	if q.pg != nil {
		return q.pg.IdentityProviderById(ctx, id)
	}
	v, err := q.lite.IdentityProviderById(ctx, id)
	return convAuthIdentityProvider(v), err
}

func (q *Queries) IdentityProviderByName(ctx context.Context, name string) (db.AuthIdentityProvider, error) {
	if q.pg != nil {
		return q.pg.IdentityProviderByName(ctx, name)
	}
	v, err := q.lite.IdentityProviderByName(ctx, name)
	return convAuthIdentityProvider(v), err
}

func (q *Queries) ListIdentityProviders(ctx context.Context) ([]db.AuthIdentityProvider, error) {
	if q.pg != nil {
		return q.pg.ListIdentityProviders(ctx)
	}
	v, err := q.lite.ListIdentityProviders(ctx)
	return convAuthIdentityProviders(v), err
}

func (q *Queries) ListPublicIdentityProviders(ctx context.Context) ([]db.ListPublicIdentityProvidersRow, error) {
	if q.pg != nil {
		return q.pg.ListPublicIdentityProviders(ctx)
	}
	v, err := q.lite.ListPublicIdentityProviders(ctx)
	return convListPublicIdentityProvidersRows(v), err
}

func (q *Queries) UpdateIdentityProvider(ctx context.Context, arg db.UpdateIdentityProviderParams) (db.AuthIdentityProvider, error) {
	if q.pg != nil {
		return q.pg.UpdateIdentityProvider(ctx, arg)
	}
	v, err := q.lite.UpdateIdentityProvider(ctx, dbsqlite.UpdateIdentityProviderParams{
		ID:           arg.ID,
		Label:        arg.Label,
		Issuer:       arg.Issuer,
		ClientID:     arg.ClientID,
		ClientSecret: arg.ClientSecret,
		Scopes:       arg.Scopes,
		AutoRegister: arg.AutoRegister,
		Enabled:      arg.Enabled,
	})
	return convAuthIdentityProvider(v), err
}

func (q *Queries) CreateUser(ctx context.Context, arg db.CreateUserParams) (db.AuthUser, error) {
	if q.pg != nil {
		return q.pg.CreateUser(ctx, arg)
	}
	v, err := q.lite.CreateUser(ctx, dbsqlite.CreateUserParams{
		Phone:      arg.Phone,
		Email:      arg.Email,
		Nickname:   arg.Nickname,
		Group:      arg.Group,
		IsVerified: sqlNullBoolOf(arg.IsVerified),
	})
	return convAuthUser(v), err
}

func (q *Queries) HasAdminUser(ctx context.Context) (bool, error) {
	if q.pg != nil {
		return q.pg.HasAdminUser(ctx)
	}
	v, err := q.lite.HasAdminUser(ctx)
	return v != 0, err
}

func (q *Queries) LockUserForCredentialChange(ctx context.Context, id int64) (int64, error) {
	if q.pg != nil {
		return q.pg.LockUserForCredentialChange(ctx, id)
	}
	return q.lite.LockUserForCredentialChange(ctx, id)
}

func (q *Queries) UpdateUserLoginInfo(ctx context.Context, id int64) error {
	if q.pg != nil {
		return q.pg.UpdateUserLoginInfo(ctx, id)
	}
	return q.lite.UpdateUserLoginInfo(ctx, id)
}

func (q *Queries) UpdateUserProfile(ctx context.Context, arg db.UpdateUserProfileParams) (int64, error) {
	if q.pg != nil {
		return q.pg.UpdateUserProfile(ctx, arg)
	}
	return q.lite.UpdateUserProfile(ctx, dbsqlite.UpdateUserProfileParams{
		ID:       arg.ID,
		Phone:    arg.Phone,
		Email:    arg.Email,
		Nickname: arg.Nickname,
	})
}

func (q *Queries) UserByEmail(ctx context.Context, email string) (db.AuthUser, error) {
	if q.pg != nil {
		return q.pg.UserByEmail(ctx, email)
	}
	v, err := q.lite.UserByEmail(ctx, email)
	return convAuthUser(v), err
}

func (q *Queries) UserById(ctx context.Context, id int64) (db.AuthUser, error) {
	if q.pg != nil {
		return q.pg.UserById(ctx, id)
	}
	v, err := q.lite.UserById(ctx, id)
	return convAuthUser(v), err
}

func (q *Queries) UserByPhone(ctx context.Context, phone pgtype.Text) (db.AuthUser, error) {
	if q.pg != nil {
		return q.pg.UserByPhone(ctx, phone)
	}
	v, err := q.lite.UserByPhone(ctx, phone)
	return convAuthUser(v), err
}

func (q *Queries) ConsumeVerificationCode(ctx context.Context, id int64) (int64, error) {
	if q.pg != nil {
		return q.pg.ConsumeVerificationCode(ctx, id)
	}
	return q.lite.ConsumeVerificationCode(ctx, id)
}

func (q *Queries) CountVerificationCodesByTargetSince(ctx context.Context, arg db.CountVerificationCodesByTargetSinceParams) (int64, error) {
	if q.pg != nil {
		return q.pg.CountVerificationCodesByTargetSince(ctx, arg)
	}
	return q.lite.CountVerificationCodesByTargetSince(ctx, dbsqlite.CountVerificationCodesByTargetSinceParams{
		Target:  arg.Target,
		Created: arg.Created,
	})
}

func (q *Queries) CountVerificationCodesSince(ctx context.Context, arg db.CountVerificationCodesSinceParams) (int64, error) {
	if q.pg != nil {
		return q.pg.CountVerificationCodesSince(ctx, arg)
	}
	return q.lite.CountVerificationCodesSince(ctx, dbsqlite.CountVerificationCodesSinceParams{
		Channel: arg.Channel,
		Target:  arg.Target,
		Purpose: arg.Purpose,
		Created: arg.Created,
	})
}

func (q *Queries) DeleteExpiredVerificationCodes(ctx context.Context) error {
	if q.pg != nil {
		return q.pg.DeleteExpiredVerificationCodes(ctx)
	}
	return q.lite.DeleteExpiredVerificationCodes(ctx)
}

func (q *Queries) IncrementVerificationAttempts(ctx context.Context, id int64) error {
	if q.pg != nil {
		return q.pg.IncrementVerificationAttempts(ctx, id)
	}
	return q.lite.IncrementVerificationAttempts(ctx, id)
}

func (q *Queries) InsertVerificationCode(ctx context.Context, arg db.InsertVerificationCodeParams) (db.AuthVerificationCode, error) {
	if q.pg != nil {
		return q.pg.InsertVerificationCode(ctx, arg)
	}
	v, err := q.lite.InsertVerificationCode(ctx, dbsqlite.InsertVerificationCodeParams{
		Channel:  arg.Channel,
		Target:   arg.Target,
		Purpose:  arg.Purpose,
		CodeHash: arg.CodeHash,
		Expires:  arg.Expires,
	})
	return convAuthVerificationCode(v), err
}

func (q *Queries) LatestVerificationCode(ctx context.Context, arg db.LatestVerificationCodeParams) (db.AuthVerificationCode, error) {
	if q.pg != nil {
		return q.pg.LatestVerificationCode(ctx, arg)
	}
	v, err := q.lite.LatestVerificationCode(ctx, dbsqlite.LatestVerificationCodeParams{
		Channel: arg.Channel,
		Target:  arg.Target,
		Purpose: arg.Purpose,
	})
	return convAuthVerificationCode(v), err
}

func (q *Queries) CountUsersAdmin(ctx context.Context, pattern string) (int64, error) {
	if q.pg != nil {
		return q.pg.CountUsersAdmin(ctx, pgtype.Text{String: pattern, Valid: true})
	}
	return q.lite.CountUsersAdmin(ctx, pattern)
}

func (q *Queries) ListUsersAdmin(ctx context.Context, arg db.ListUsersAdminParams) ([]db.ListUsersAdminRow, error) {
	if q.pg != nil {
		return q.pg.ListUsersAdmin(ctx, arg)
	}
	v, err := q.lite.ListUsersAdmin(ctx, dbsqlite.ListUsersAdminParams{
		DefaultGroup: arg.Group,
		Pattern:      arg.Email.String,
		PageLimit:    int64(arg.Limit),
		PageOffset:   int64(arg.Offset),
	})
	if err != nil {
		return nil, err
	}
	out := make([]db.ListUsersAdminRow, len(v))
	for i, row := range v {
		out[i] = db.ListUsersAdminRow(row)
	}
	return out, nil
}

func (q *Queries) UpdateUserEnabled(ctx context.Context, arg db.UpdateUserEnabledParams) (int64, error) {
	if q.pg != nil {
		return q.pg.UpdateUserEnabled(ctx, arg)
	}
	return q.lite.UpdateUserEnabled(ctx, dbsqlite.UpdateUserEnabledParams{
		ID:      arg.ID,
		Enabled: arg.Enabled,
	})
}

func (q *Queries) UpdateUserGroup(ctx context.Context, arg db.UpdateUserGroupParams) (int64, error) {
	if q.pg != nil {
		return q.pg.UpdateUserGroup(ctx, arg)
	}
	return q.lite.UpdateUserGroup(ctx, dbsqlite.UpdateUserGroupParams{
		ID:        arg.ID,
		GroupName: arg.Group,
	})
}

func (q *Queries) GetSystemSetting(ctx context.Context, key string) (string, error) {
	if q.pg != nil {
		return q.pg.GetSystemSetting(ctx, key)
	}
	return q.lite.GetSystemSetting(ctx, key)
}

func (q *Queries) UpsertSystemSetting(ctx context.Context, arg db.UpsertSystemSettingParams) error {
	if q.pg != nil {
		return q.pg.UpsertSystemSetting(ctx, arg)
	}
	return q.lite.UpsertSystemSetting(ctx, dbsqlite.UpsertSystemSettingParams{
		Key:   arg.Key,
		Value: arg.Value,
	})
}
