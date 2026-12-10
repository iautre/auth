package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	db2 "github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/internal/store"
	"github.com/iautre/auth/pkg/util"
	"github.com/iautre/gowk"
	"github.com/jackc/pgx/v5/pgtype"
)

const otpEnrollmentTTL = 10 * time.Minute

// ErrEnrollmentNotFound 表示一次性绑定流程不存在或已过期。
// 与"参数格式不对"区分开：handler 据此回 404 而不是 400。
var ErrEnrollmentNotFound = errors.New("绑定流程不存在或已过期，请重新开始")

type OTPService struct {
	BaseService
}

// OTPCredentialSummary 是对外的 TOTP 凭据视图。
// 时间统一为 RFC 3339 UTC 字符串：直接暴露 time.Time 会让零值变成
// 0001-01-01T00:00:00Z、未使用过则变成 null，客户端要写三套分支。
// 未发生的时间用 omitempty 省略字段，而不是给一个"看起来像真实时间"的零值。
type OTPCredentialSummary struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	LastUsedAt string `json:"last_used_at,omitempty"`
	Created    string `json:"created"`
}

// OTPEnrollmentBeginResult 是"绑定流程"这个资源的表示：id 就是接下来
// POST /otp-enrollments/{id}/confirm 里的那个 id，不是凭据 id。
type OTPEnrollmentBeginResult struct {
	ID         string `json:"id"`
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
	ExpiresAt  string `json:"expires_at"`
}

func (s *OTPService) ListCredentials(ctx context.Context, userID int64) ([]OTPCredentialSummary, error) {
	if userID <= 0 {
		return nil, gowk.NewError("invalid user ID")
	}
	records, err := s.getQueries(ctx).ListOtpCredentialsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list OTP credentials: %w", err)
	}
	result := make([]OTPCredentialSummary, 0, len(records))
	for _, record := range records {
		result = append(result, otpCredentialSummary(record))
	}
	return result, nil
}

// GetCredential 读取当前用户名下的单个 OTP 凭据。
// 绑定成功的 201 响应带 Location /users/me/otp-credentials/{id}，
// 该地址必须能 GET 到对应表示。按 user_id 过滤，别人的凭据视为不存在。
func (s *OTPService) GetCredential(ctx context.Context, userID, credentialID int64) (OTPCredentialSummary, bool, error) {
	if userID <= 0 || credentialID <= 0 {
		return OTPCredentialSummary{}, false, gowk.NewError("invalid OTP credential")
	}
	records, err := s.getQueries(ctx).ListOtpCredentialsByUser(ctx, userID)
	if err != nil {
		return OTPCredentialSummary{}, false, fmt.Errorf("list OTP credentials: %w", err)
	}
	for _, record := range records {
		if record.ID == credentialID {
			return otpCredentialSummary(record), true, nil
		}
	}
	return OTPCredentialSummary{}, false, nil
}

// otpCredentialSummary 把数据库行转成对外视图，列表与单条读取共用，
// 避免两处对 last_used_at 的空值处理出现差异。
func otpCredentialSummary(record db2.ListOtpCredentialsByUserRow) OTPCredentialSummary {
	lastUsedAt := ""
	if record.LastUsedAt.Valid {
		lastUsedAt = record.LastUsedAt.Time.UTC().Format(time.RFC3339)
	}
	return OTPCredentialSummary{
		ID:         record.ID,
		Name:       record.Name,
		LastUsedAt: lastUsedAt,
		Created:    record.Created.Time.UTC().Format(time.RFC3339),
	}
}

func (s *OTPService) BeginEnrollment(ctx context.Context, userID int64, name string) (*OTPEnrollmentBeginResult, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "OTP"
	}
	if len([]rune(name)) > 50 {
		return nil, gowk.NewError("OTP 名称不能超过 50 个字符")
	}
	var users UserService
	user, err := users.GetById(ctx, userID)
	if err != nil {
		return nil, err
	}
	secret, err := util.GenerateOTPSecret()
	if err != nil {
		return nil, fmt.Errorf("generate OTP secret: %w", err)
	}
	token := gowk.GenerateRandomString(32)
	expires := time.Now().Add(otpEnrollmentTTL)
	if err := s.getQueries(ctx).CreateOtpEnrollment(ctx, db2.CreateOtpEnrollmentParams{
		Token:   token,
		UserID:  userID,
		Name:    name,
		Secret:  secret,
		Expires: pgtype.Timestamptz{Time: expires, Valid: true},
	}); err != nil {
		return nil, fmt.Errorf("store OTP enrollment: %w", err)
	}
	_, _ = s.getQueries(ctx).DeleteExpiredOtpEnrollments(ctx)

	account := strings.TrimSpace(user.Email.String)
	if account == "" {
		account = strings.TrimSpace(user.Phone.String)
	}
	if account == "" {
		account = fmt.Sprintf("user-%d", user.ID)
	}
	return &OTPEnrollmentBeginResult{
		ID:         token,
		Secret:     secret,
		OTPAuthURL: otpAuthURL(otpIssuer(), account, secret),
		ExpiresAt:  expires.UTC().Format(time.RFC3339),
	}, nil
}

// FinishEnrollment 校验动态口令并把凭据落库，返回新建凭据的摘要。
// 返回摘要而不是 error，是因为 HTTP 层要据此给出 201 与指向新凭据的 Location；
// 只回 "绑定成功" 会让客户端拿不到刚创建资源的标识。
func (s *OTPService) FinishEnrollment(ctx context.Context, userID int64, flowToken, code string) (OTPCredentialSummary, error) {
	if userID <= 0 || strings.TrimSpace(flowToken) == "" || len(code) != 6 {
		return OTPCredentialSummary{}, gowk.NewError("无效的 OTP 绑定请求")
	}
	enrollment, err := s.getQueries(ctx).GetOtpEnrollment(ctx, db2.GetOtpEnrollmentParams{Token: flowToken, UserID: userID})
	if err != nil {
		// 流程不存在或已过期是"找不到这个资源"，不是参数写错：交给 handler 映射 404。
		// 数据库故障仍按原始错误返回，否则会把故障伪装成"绑定流程不存在"。
		if isNoRows(err) {
			return OTPCredentialSummary{}, ErrEnrollmentNotFound
		}
		return OTPCredentialSummary{}, err
	}
	var otp util.OTP
	if !otp.CheckCode(enrollment.Secret, code) {
		return OTPCredentialSummary{}, gowk.NewError("验证码不正确")
	}
	var created db2.AuthOtpCredential
	err = withLockedUserCredentials(ctx, userID, func(queries *store.Queries) error {
		rows, err := queries.ConsumeOtpEnrollment(ctx, db2.ConsumeOtpEnrollmentParams{Token: flowToken, UserID: userID})
		if err != nil {
			return err
		}
		if rows != 1 {
			return ErrEnrollmentNotFound
		}
		created, err = queries.CreateOtpCredential(ctx, db2.CreateOtpCredentialParams{
			UserID: userID,
			Name:   enrollment.Name,
			Secret: enrollment.Secret,
		})
		return err
	})
	if err != nil {
		return OTPCredentialSummary{}, err
	}
	return OTPCredentialSummary{
		ID:      created.ID,
		Name:    created.Name,
		Created: created.Created.Time.UTC().Format(time.RFC3339),
	}, nil
}

func (s *OTPService) DeleteCredential(ctx context.Context, userID, credentialID int64) (bool, error) {
	if userID <= 0 || credentialID <= 0 {
		return false, gowk.NewError("invalid OTP credential")
	}
	deleted := false
	err := withLockedUserCredentials(ctx, userID, func(queries *store.Queries) error {
		rows, err := queries.DeleteOtpCredentialByUser(ctx, db2.DeleteOtpCredentialByUserParams{ID: credentialID, UserID: userID})
		deleted = rows == 1
		if err != nil || !deleted {
			return err
		}
		return ensureAuthenticationMethodRemains(ctx, queries, userID)
	})
	return deleted, err
}

func (s *OTPService) VerifyLogin(ctx context.Context, userID int64, code string) (bool, error) {
	records, err := s.getQueries(ctx).ListOtpSecretsByUser(ctx, userID)
	if err != nil {
		return false, err
	}
	var otp util.OTP
	for _, record := range records {
		if !otp.CheckCode(record.Secret, code) {
			continue
		}
		_, err := s.getQueries(ctx).UpdateOtpCredentialAfterLogin(ctx, db2.UpdateOtpCredentialAfterLoginParams{
			ID: record.ID, UserID: userID,
		})
		return true, err
	}
	return false, nil
}

func (s *OTPService) ResetCredentials(ctx context.Context, userID int64) (string, error) {
	secret, err := util.GenerateOTPSecret()
	if err != nil {
		return "", fmt.Errorf("generate OTP secret: %w", err)
	}
	err = withLockedUserCredentials(ctx, userID, func(queries *store.Queries) error {
		if _, err := queries.DeleteAllOtpCredentialsByUser(ctx, userID); err != nil {
			return err
		}
		_, err := queries.CreateOtpCredential(ctx, db2.CreateOtpCredentialParams{
			UserID: userID,
			Name:   "管理员重置",
			Secret: secret,
		})
		return err
	})
	return secret, err
}

func otpIssuer() string {
	issuer := strings.TrimSpace(os.Getenv("OTP_ISSUER"))
	if issuer == "" {
		issuer = strings.TrimSpace(os.Getenv("PASSKEY_RP_DISPLAY_NAME"))
	}
	if issuer == "" {
		issuer = "Auth"
	}
	return issuer
}

func otpAuthURL(issuer, account, secret string) string {
	query := url.Values{
		"secret":    {secret},
		"issuer":    {issuer},
		"algorithm": {"SHA1"},
		"digits":    {"6"},
		"period":    {"30"},
	}
	return (&url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + issuer + ":" + account,
		RawQuery: query.Encode(),
	}).String()
}
