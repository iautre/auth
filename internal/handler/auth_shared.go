package handler

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	db2 "github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/auth/pkg/dto"
	"github.com/iautre/gowk"
)

// AuthHandler 提供无密码的登录入口：一次性验证码登录与注册。
type AuthHandler struct{}

func NewAuthHandler() *AuthHandler { return &AuthHandler{} }

// respondSession 签发登录态并返回 201 + Location: /sessions/current。
//
// 会话是真实存在的新资源：POST /sessions 创建它，GET /sessions/current 能读回
// 当前会话，所以创建成功应当用 201 并给出可 GET 的地址，而不是笼统的 200。
// Location 指向的是"当前会话"这个稳定地址，token 本身不进 URL——避免凭据
// 出现在访问日志、Referer 和代理缓存里。
//
// 同时写 cookie 并在响应体里回 token：浏览器走 cookie，前后端分离或原生客户端
// 走 Authorization: Bearer。
func respondSession(ctx *gin.Context, user db2.AuthUser) {
	token, err := gowk.Login(ctx, user.ID)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	respondCreated(ctx, dto.LoginRes{
		Token:      token,
		UserId:     user.ID,
		Nickname:   user.Nickname.String,
		Avatar:     user.Avatar.String,
		IsVerified: user.IsVerified.Bool,
	}, apiLocation(ctx, "/sessions/current"))
}

// respondRegistered 用于"注册即登录"：这次请求除了签发登录态，还创建了用户资源，
// 因此用 201 + Location 指向可 GET 的当前用户。
func respondRegistered(ctx *gin.Context, user db2.AuthUser) {
	token, err := gowk.Login(ctx, user.ID)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	respondCreated(ctx, dto.LoginRes{
		Token:      token,
		UserId:     user.ID,
		Nickname:   user.Nickname.String,
		Avatar:     user.Avatar.String,
		IsVerified: user.IsVerified.Bool,
	}, apiLocation(ctx, "/users/me"))
}

// SessionCurrent 是 GET /api/v1/sessions/current：读回当前凭据对应的会话。
//
// 它的存在让 POST /sessions 的 201 有一个可 GET 的落脚点——能被创建的资源
// 必须能被读回，否则 Location 只能指向 404。
// 不回 token 本身：调用方已经持有它，再回一次只会扩大泄露面。
func (h *AuthHandler) SessionCurrent(ctx *gin.Context) {
	token := gowk.TokenInfo(ctx)
	if token == nil || token.LoginId <= 0 {
		// 兜底：RequireLogin 之后理论上不会发生。
		respondError(ctx, http.StatusUnauthorized, nil)
		return
	}

	var created, expires string
	if token.CreatedAt > 0 {
		createdAt := time.Unix(token.CreatedAt, 0).UTC()
		created = createdAt.Format(time.RFC3339)
		if token.Timeout > 0 {
			expires = createdAt.Add(time.Duration(token.Timeout) * time.Second).Format(time.RFC3339)
		}
	}

	gowk.Response(ctx, http.StatusOK, dto.SessionRes{
		UserID:    token.LoginId,
		CreatedAt: created,
		ExpiresAt: expires,
	}, nil)
}

// recordLogin 更新最近登录时间与次数，失败不阻断登录。
func recordLogin(ctx *gin.Context, userID int64) {
	var userService service.UserService
	if err := userService.UpdateLoginInfo(ctx, userID); err != nil {
		slog.WarnContext(context.Background(), "update login info failed", "user_id", userID, "err", err)
	}
}
