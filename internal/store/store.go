// Package store 是 auth 唯一的数据访问入口。
//
// auth 同时支持 PostgreSQL 与 SQLite：gowk 按 DATABASE_DRIVER / DATABASE_DSN 选定驱动，
// 这里按驱动把 internal/db（sqlc + pgx 生成）或 internal/dbsqlite（sqlc + database/sql 生成）
// 包成同一套方法。两套生成代码的字段类型被 sqlc overrides 对齐到 pgtype，所以业务层
// 看到的仍然是 db.AuthUser / db.CreateUserParams 这些原有类型，不需要感知后端。
package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/internal/dbsqlite"
	"github.com/iautre/gowk"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Queries 是两种后端共用的查询入口，同一时刻只有一个字段非空。
type Queries struct {
	pg   *db.Queries
	lite *dbsqlite.Queries
	pgTx pgx.Tx
}

// From 按当前驱动返回查询入口；数据库不可用时返回 nil。
func From(ctx context.Context) *Queries {
	if pool := gowk.DB(ctx); pool != nil {
		return &Queries{pg: db.New(pool)}
	}
	write, read := gowk.SQLite(ctx), gowk.SQLiteRead(ctx)
	if write == nil || read == nil {
		return nil
	}
	return &Queries{lite: dbsqlite.New(sqliteRouter{write: write, read: read})}
}

// sqliteRouter 把 sqlc 生成的 database/sql 调用分发到 gowk 的读写分离句柄：
// 只读语句走读池（WAL 下并发），其余走单连接写句柄（天然串行）。
type sqliteRouter struct {
	write *sql.DB
	read  *sql.DB
}

func (r sqliteRouter) pick(query string) *sql.DB {
	if isReadOnly(query) {
		return r.read
	}
	return r.write
}

func (r sqliteRouter) ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error) {
	return r.pick(query).ExecContext(ctx, query, args...)
}

func (r sqliteRouter) PrepareContext(ctx context.Context, query string) (*sql.Stmt, error) {
	return r.pick(query).PrepareContext(ctx, query)
}

func (r sqliteRouter) QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error) {
	return r.pick(query).QueryContext(ctx, query, args...)
}

func (r sqliteRouter) QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row {
	return r.pick(query).QueryRowContext(ctx, query, args...)
}

var readOnlyPrefixes = []string{"select", "explain", "values"}

var writeKeywords = []string{
	"insert", "update", "delete", "replace", "upsert", "create", "drop",
	"alter", "truncate", "attach", "detach", "pragma", "vacuum", "reindex",
}

// isReadOnly 判断语句是否可以放到读池。判断不准时一律当作写，保持正确性优先。
func isReadOnly(query string) bool {
	trimmed := strings.TrimSpace(strings.ToLower(query))
	// sqlc 生成的常量以 "-- name: ..." 注释开头，先跳过注释行。
	for strings.HasPrefix(trimmed, "--") {
		if i := strings.IndexByte(trimmed, '\n'); i >= 0 {
			trimmed = strings.TrimSpace(trimmed[i+1:])
		} else {
			return false
		}
	}
	for _, p := range readOnlyPrefixes {
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	if strings.HasPrefix(trimmed, "with") {
		return !hasWriteKeyword(trimmed)
	}
	return false
}

func hasWriteKeyword(query string) bool {
	for _, kw := range writeKeywords {
		if containsWord(query, kw) {
			return true
		}
	}
	return false
}

func containsWord(s, word string) bool {
	for i := 0; ; {
		idx := strings.Index(s[i:], word)
		if idx < 0 {
			return false
		}
		start := i + idx
		end := start + len(word)
		if (start == 0 || !isIdentChar(s[start-1])) && (end == len(s) || !isIdentChar(s[end])) {
			return true
		}
		i = end
	}
}

func isIdentChar(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// ---------- 模型转换 ----------
//
// 两套生成的模型字段类型已尽量对齐，剩下的差异只有：
//   - INTEGER 列在 SQLite 生成 int64，PostgreSQL 生成 int32（interval_seconds / attempts）
//   - 可空 BOOLEAN 在 SQLite 生成 sql.NullBool（pgtype.Bool 无法 Scan int64）

func convAuthUser(v dbsqlite.AuthUser) db.AuthUser {
	return db.AuthUser{
		ID:          v.ID,
		Phone:       v.Phone,
		Email:       v.Email,
		Nickname:    v.Nickname,
		Group:       v.Group,
		Enabled:     v.Enabled,
		Created:     v.Created,
		Updated:     v.Updated,
		Aid:         v.Aid,
		LastLoginAt: v.LastLoginAt,
		LoginCount:  v.LoginCount,
		Avatar:      v.Avatar,
		IsVerified:  pgtype.Bool{Bool: v.IsVerified.Bool, Valid: v.IsVerified.Valid},
	}
}

func convAuthUsers(vs []dbsqlite.AuthUser) []db.AuthUser {
	out := make([]db.AuthUser, len(vs))
	for i, v := range vs {
		out[i] = convAuthUser(v)
	}
	return out
}

func convAuthOtpCredential(v dbsqlite.AuthOtpCredential) db.AuthOtpCredential {
	return db.AuthOtpCredential{
		ID:         v.ID,
		UserID:     v.UserID,
		Name:       v.Name,
		Secret:     v.Secret,
		LastUsedAt: v.LastUsedAt,
		Created:    v.Created,
		Updated:    v.Updated,
	}
}

func convAuthOtpEnrollment(v dbsqlite.AuthOtpEnrollment) db.AuthOtpEnrollment {
	return db.AuthOtpEnrollment{
		Token:   v.Token,
		UserID:  v.UserID,
		Name:    v.Name,
		Secret:  v.Secret,
		Expires: v.Expires,
		Created: v.Created,
	}
}

func convAuthPasskeyCredential(v dbsqlite.AuthPasskeyCredential) db.AuthPasskeyCredential {
	return db.AuthPasskeyCredential{
		ID:              v.ID,
		UserID:          v.UserID,
		Name:            v.Name,
		DeviceInfo:      v.DeviceInfo,
		CredentialID:    v.CredentialID,
		PublicKey:       v.PublicKey,
		AttestationType: v.AttestationType,
		Transports:      v.Transports,
		Aaguid:          v.Aaguid,
		SignCount:       v.SignCount,
		CloneWarning:    v.CloneWarning,
		UserPresent:     v.UserPresent,
		UserVerified:    v.UserVerified,
		BackupEligible:  v.BackupEligible,
		BackupState:     v.BackupState,
		Attachment:      v.Attachment,
		LastUsedAt:      v.LastUsedAt,
		Created:         v.Created,
		Updated:         v.Updated,
	}
}

func convAuthPasskeyCredentials(vs []dbsqlite.AuthPasskeyCredential) []db.AuthPasskeyCredential {
	out := make([]db.AuthPasskeyCredential, len(vs))
	for i, v := range vs {
		out[i] = convAuthPasskeyCredential(v)
	}
	return out
}

func convAuthPasskeyChallenge(v dbsqlite.AuthPasskeyChallenge) db.AuthPasskeyChallenge {
	return db.AuthPasskeyChallenge{
		Token:       v.Token,
		Purpose:     v.Purpose,
		UserID:      v.UserID,
		SessionData: v.SessionData,
		Expires:     v.Expires,
		Created:     v.Created,
	}
}

func convAuthIdentity(v dbsqlite.AuthIdentity) db.AuthIdentity {
	return db.AuthIdentity{
		ID:            v.ID,
		UserID:        v.UserID,
		Provider:      v.Provider,
		Issuer:        v.Issuer,
		Subject:       v.Subject,
		Email:         v.Email,
		EmailVerified: v.EmailVerified,
		DisplayName:   v.DisplayName,
		Avatar:        v.Avatar,
		Created:       v.Created,
		Updated:       v.Updated,
	}
}

func convAuthIdentities(vs []dbsqlite.AuthIdentity) []db.AuthIdentity {
	out := make([]db.AuthIdentity, len(vs))
	for i, v := range vs {
		out[i] = convAuthIdentity(v)
	}
	return out
}

func convAuthIdentityProvider(v dbsqlite.AuthIdentityProvider) db.AuthIdentityProvider {
	return db.AuthIdentityProvider{
		ID:           v.ID,
		Name:         v.Name,
		Label:        v.Label,
		Issuer:       v.Issuer,
		ClientID:     v.ClientID,
		ClientSecret: v.ClientSecret,
		Scopes:       v.Scopes,
		AutoRegister: v.AutoRegister,
		Enabled:      v.Enabled,
		Created:      v.Created,
		Updated:      v.Updated,
	}
}

func convAuthIdentityProviders(vs []dbsqlite.AuthIdentityProvider) []db.AuthIdentityProvider {
	out := make([]db.AuthIdentityProvider, len(vs))
	for i, v := range vs {
		out[i] = convAuthIdentityProvider(v)
	}
	return out
}

func convAuthFederatedSession(v dbsqlite.AuthFederatedSession) db.AuthFederatedSession {
	return db.AuthFederatedSession{
		StateHash:    v.StateHash,
		Provider:     v.Provider,
		Nonce:        v.Nonce,
		CodeVerifier: v.CodeVerifier,
		ReturnTo:     v.ReturnTo,
		Expires:      v.Expires,
		Created:      v.Created,
	}
}

func convAuthOauth2Client(v dbsqlite.AuthOauth2Client) db.AuthOauth2Client {
	return db.AuthOauth2Client{
		ID:              v.ID,
		Name:            v.Name,
		Secret:          v.Secret,
		RedirectUris:    v.RedirectUris,
		Scopes:          v.Scopes,
		GrantTypes:      v.GrantTypes,
		DeviceID:        v.DeviceID,
		AccessTokenTtl:  v.AccessTokenTtl,
		RefreshTokenTtl: v.RefreshTokenTtl,
		Enabled:         v.Enabled,
		Created:         v.Created,
		Updated:         v.Updated,
	}
}

func convAuthOauth2Clients(vs []dbsqlite.AuthOauth2Client) []db.AuthOauth2Client {
	out := make([]db.AuthOauth2Client, len(vs))
	for i, v := range vs {
		out[i] = convAuthOauth2Client(v)
	}
	return out
}

func convAuthOauth2AuthorizationCode(v dbsqlite.AuthOauth2AuthorizationCode) db.AuthOauth2AuthorizationCode {
	return db.AuthOauth2AuthorizationCode{
		Code:                v.Code,
		ClientID:            v.ClientID,
		UserID:              v.UserID,
		RedirectUri:         v.RedirectUri,
		Scope:               v.Scope,
		State:               v.State,
		Nonce:               v.Nonce,
		CodeChallenge:       v.CodeChallenge,
		CodeChallengeMethod: v.CodeChallengeMethod,
		Resource:            v.Resource,
		Expires:             v.Expires,
		Created:             v.Created,
	}
}

func convAuthOauth2Token(v dbsqlite.AuthOauth2Token) db.AuthOauth2Token {
	return db.AuthOauth2Token{
		ID:          v.ID,
		AccessToken: v.AccessToken,
		Jti:         v.Jti,
		TokenType:   v.TokenType,
		ClientID:    v.ClientID,
		UserID:      v.UserID,
		Scope:       v.Scope,
		Audience:    v.Audience,
		Expires:     v.Expires,
		Created:     v.Created,
	}
}

func convAuthOauth2Tokens(vs []dbsqlite.AuthOauth2Token) []db.AuthOauth2Token {
	out := make([]db.AuthOauth2Token, len(vs))
	for i, v := range vs {
		out[i] = convAuthOauth2Token(v)
	}
	return out
}

func convAuthOauth2RefreshToken(v dbsqlite.AuthOauth2RefreshToken) db.AuthOauth2RefreshToken {
	return db.AuthOauth2RefreshToken{
		ID:           v.ID,
		RefreshToken: v.RefreshToken,
		ClientID:     v.ClientID,
		UserID:       v.UserID,
		Scope:        v.Scope,
		Audience:     v.Audience,
		Expires:      v.Expires,
		Created:      v.Created,
	}
}

func convAuthOauth2DeviceCode(v dbsqlite.AuthOauth2DeviceCode) db.AuthOauth2DeviceCode {
	return db.AuthOauth2DeviceCode{
		DeviceCodeHash:  v.DeviceCodeHash,
		UserCode:        v.UserCode,
		ClientID:        v.ClientID,
		Scope:           v.Scope,
		Resource:        v.Resource,
		Status:          v.Status,
		UserID:          v.UserID,
		Expires:         v.Expires,
		IntervalSeconds: int32(v.IntervalSeconds),
		LastPolled:      v.LastPolled,
		Created:         v.Created,
	}
}

func convAuthOidcJwk(v dbsqlite.AuthOidcJwk) db.AuthOidcJwk {
	return db.AuthOidcJwk{
		ID:         v.ID,
		Kid:        v.Kid,
		Kty:        v.Kty,
		Use:        v.Use,
		Alg:        v.Alg,
		N:          v.N,
		E:          v.E,
		PrivateKey: v.PrivateKey,
		Purpose:    v.Purpose,
		Created:    v.Created,
		Updated:    v.Updated,
	}
}

func convAuthOidcJwks(vs []dbsqlite.AuthOidcJwk) []db.AuthOidcJwk {
	out := make([]db.AuthOidcJwk, len(vs))
	for i, v := range vs {
		out[i] = convAuthOidcJwk(v)
	}
	return out
}

func convAuthVerificationCode(v dbsqlite.AuthVerificationCode) db.AuthVerificationCode {
	return db.AuthVerificationCode{
		ID:         v.ID,
		Channel:    v.Channel,
		Target:     v.Target,
		Purpose:    v.Purpose,
		CodeHash:   v.CodeHash,
		Attempts:   int32(v.Attempts),
		Expires:    v.Expires,
		ConsumedAt: v.ConsumedAt,
		Created:    v.Created,
	}
}

func convGetOAuth2ClientStatsRow(v dbsqlite.GetOAuth2ClientStatsRow) db.GetOAuth2ClientStatsRow {
	return db.GetOAuth2ClientStatsRow{
		ID:                       v.ID,
		Name:                     v.Name,
		AuthCodesCount:           v.AuthCodesCount,
		ActiveTokensCount:        v.ActiveTokensCount,
		ActiveRefreshTokensCount: v.ActiveRefreshTokensCount,
	}
}

func convGetOAuth2RefreshTokensByUserRows(vs []dbsqlite.GetOAuth2RefreshTokensByUserRow) []db.GetOAuth2RefreshTokensByUserRow {
	out := make([]db.GetOAuth2RefreshTokensByUserRow, len(vs))
	for i, v := range vs {
		out[i] = db.GetOAuth2RefreshTokensByUserRow{
			RefreshToken: v.RefreshToken,
			ClientID:     v.ClientID,
			UserID:       v.UserID,
			Scope:        v.Scope,
			Expires:      v.Expires,
			Created:      v.Created,
		}
	}
	return out
}

func convListOtpCredentialsByUserRows(vs []dbsqlite.ListOtpCredentialsByUserRow) []db.ListOtpCredentialsByUserRow {
	out := make([]db.ListOtpCredentialsByUserRow, len(vs))
	for i, v := range vs {
		out[i] = db.ListOtpCredentialsByUserRow{
			ID:         v.ID,
			UserID:     v.UserID,
			Name:       v.Name,
			LastUsedAt: v.LastUsedAt,
			Created:    v.Created,
			Updated:    v.Updated,
		}
	}
	return out
}

func convListOtpSecretsByUserRows(vs []dbsqlite.ListOtpSecretsByUserRow) []db.ListOtpSecretsByUserRow {
	out := make([]db.ListOtpSecretsByUserRow, len(vs))
	for i, v := range vs {
		out[i] = db.ListOtpSecretsByUserRow{ID: v.ID, Secret: v.Secret}
	}
	return out
}

func convListPublicIdentityProvidersRows(vs []dbsqlite.ListPublicIdentityProvidersRow) []db.ListPublicIdentityProvidersRow {
	out := make([]db.ListPublicIdentityProvidersRow, len(vs))
	for i, v := range vs {
		out[i] = db.ListPublicIdentityProvidersRow{Name: v.Name, Label: v.Label}
	}
	return out
}

func sqlNullBoolOf(v pgtype.Bool) sql.NullBool {
	return sql.NullBool{Bool: v.Bool, Valid: v.Valid}
}

// WithTx 在单个事务里执行 fn，两种后端共用同一套签名。
// PostgreSQL 走 pgx 事务；SQLite 走写句柄上的 database/sql 事务（写连接本身串行，
// 因此不需要 advisory lock 也能保证串行化）。
func WithTx(ctx context.Context, fn func(*Queries) error) error {
	if pool := gowk.DB(ctx); pool != nil {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		if err := fn(&Queries{pg: db.New(tx), pgTx: tx}); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	write := gowk.SQLite(ctx)
	if write == nil {
		return errors.New("database unavailable")
	}
	tx, err := write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(&Queries{lite: dbsqlite.New(tx)}); err != nil {
		return err
	}
	return tx.Commit()
}

// AdvisoryLock 在事务内加咨询锁。PostgreSQL 用它串行化「首个管理员」判定；
// SQLite 没有咨询锁，但写事务本身是排他的，因此这里什么都不做。
func (q *Queries) AdvisoryLock(ctx context.Context, key int64) error {
	if q.pgTx == nil {
		return nil
	}
	_, err := q.pgTx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", key)
	return err
}
