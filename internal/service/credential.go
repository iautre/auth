package service

import (
	"context"
	"errors"

	"github.com/iautre/auth/internal/store"
	"github.com/iautre/gowk"
)

var ErrLastAuthenticationMethod = errors.New("请至少保留一种登录方式（验证码、通行密钥或第三方账号）")

func withLockedUserCredentials(ctx context.Context, userID int64, action func(*store.Queries) error) error {
	if userID <= 0 {
		return gowk.NewError("invalid user ID")
	}
	return store.WithTx(ctx, func(queries *store.Queries) error {
		// PostgreSQL 侧靠行锁串行化同一用户的凭据变更；SQLite 的行锁语句已被去掉，
		// 由写事务的排他性保证同样的语义。
		if _, err := queries.LockUserForCredentialChange(ctx, userID); err != nil {
			return err
		}
		return action(queries)
	})
}

// ensureAuthenticationMethodRemains 兜住"不能删掉最后一个登录方式"：
// OTP、通行密钥、第三方身份三类凭据都算；此外手机号/邮箱本身
// 也能接收验证码登录（注册时已验证过所有权），因此同样计入。
func ensureAuthenticationMethodRemains(ctx context.Context, queries *store.Queries, userID int64) error {
	user, err := queries.UserById(ctx, userID)
	if err != nil {
		return err
	}
	if user.Phone.String != "" || user.Email.String != "" {
		return nil
	}

	otpCount, err := queries.CountOtpCredentialsByUser(ctx, userID)
	if err != nil {
		return err
	}
	passkeyCount, err := queries.CountPasskeyCredentialsByUser(ctx, userID)
	if err != nil {
		return err
	}
	identityCount, err := queries.CountIdentitiesByUser(ctx, userID)
	if err != nil {
		return err
	}
	if !authenticationMethodRemains(otpCount, passkeyCount, identityCount) {
		return ErrLastAuthenticationMethod
	}
	return nil
}

// authenticationMethodRemains 三类凭据任一计数大于 0 即认为还留有登录方式。
func authenticationMethodRemains(otpCount, passkeyCount, identityCount int64) bool {
	return otpCount > 0 || passkeyCount > 0 || identityCount > 0
}
