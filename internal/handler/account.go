package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	db2 "github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/auth/pkg/dto"
	"github.com/iautre/gowk"
	"github.com/jackc/pgx/v5/pgtype"
)

func (u *UserHandler) UpdateProfile(ctx *gin.Context) {
	var params dto.ProfileUpdateParams
	if err := ctx.ShouldBindJSON(&params); err != nil {
		respondInvalidBody(ctx)
		return
	}
	var users service.UserService
	user, err := users.UpdateProfile(ctx, gowk.LoginId(ctx), params)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrProfileConflict):
			// 手机号/邮箱与其他账号冲突是资源状态冲突，不是格式错误。
			respondError(ctx, http.StatusConflict, err)
		case errors.Is(err, service.ErrUserNotFound):
			// 当前登录用户已不存在：身份失效，重新登录。
			respondError(ctx, http.StatusUnauthorized, gowk.NewError("登录状态已失效"))
		case isBadRequestError(err):
			respondError(ctx, http.StatusBadRequest, err)
		default:
			respondError(ctx, http.StatusInternalServerError, err)
		}
		return
	}
	res := userResponseWithPasskey(ctx, user)
	gowk.Response(ctx, http.StatusOK, res, nil)
}

// passkeyEnabled 报告用户是否已绑定通行密钥。失败按"未绑定"处理：
// 这个布尔值只用于登录页是否引导注册，不能因为查询失败阻断主流程。
func passkeyEnabled(ctx *gin.Context, userID int64) bool {
	var passkeys service.PasskeyService
	enabled, err := passkeys.Status(ctx, userID)
	return err == nil && enabled
}

// userResponseWithPasskey 在用户视图上补齐 has_passkey。
// 所有对外返回用户表示的地方都走这里：漏掉一处，客户端就会看到
// "已经绑了通行密钥却显示 false"这种自相矛盾的数据。
func userResponseWithPasskey(ctx *gin.Context, user db2.AuthUser) dto.UserRes {
	res := userResponse(user)
	res.HasPasskey = passkeyEnabled(ctx, user.ID)
	return res
}

func (u *UserHandler) Logout(ctx *gin.Context) {
	// 撤销会话交给 gowk：内存与 Redis 两种存储都能真正删掉，不必在这里判断 Redis 是否就绪。
	if token := gowk.TokenValue(ctx); token != "" {
		if err := gowk.DeleteToken(ctx, token); err != nil {
			slog.WarnContext(ctx, "revoke browser session failed", "err", err)
		}
	}
	ctx.SetCookie("oidc_jwt", "", -1, "/", "", gowk.CookieSecure(), true)
	respondNoContent(ctx)
}

func userResponse(user db2.AuthUser) dto.UserRes {
	return dto.UserRes{
		Id:          user.ID,
		Phone:       user.Phone.String,
		Email:       user.Email.String,
		Nickname:    user.Nickname.String,
		Group:       user.Group.String,
		Avatar:      user.Avatar.String,
		IsVerified:  user.IsVerified.Bool,
		Enabled:     user.Enabled,
		LastLoginAt: formatOptionalTime(user.LastLoginAt),
		Created:     formatOptionalTime(user.Created),
	}
}

// formatOptionalTime 输出 RFC 3339 UTC 时间；零值返回空串而不是
// 0001-01-01T00:00:00Z，后者会被前端当成真实时间。
// 不用固定 layout 里的字面量 Z：那只是字符串里的一个字母，并不会把时间
// 真正转换成 UTC，时会随服务器时区漂移。
func formatOptionalTime(ts pgtype.Timestamptz) string {
	if !ts.Valid {
		return ""
	}
	return ts.Time.UTC().Format(time.RFC3339)
}
