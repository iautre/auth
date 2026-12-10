package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/auth/pkg/dto"
	"github.com/iautre/gowk"
)

// SendCode 下发一次性验证码。无论目标账号是否存在都返回同样的结果，
// 避免通过"这个手机号能不能收到码"来枚举已注册用户。
func (h *AuthHandler) SendCode(ctx *gin.Context) {
	var params dto.SendVerificationCodeParams
	// 应用 API 只接受 JSON：此前用 ShouldBind，表单提交也能写进来，
	// 同一个端点两套取值语义（JSON 与 form 字段名不同就直接 400/静默为空）。
	if err := ctx.ShouldBindJSON(&params); err != nil {
		respondInvalidBody(ctx)
		return
	}

	var verificationService service.VerificationService
	if err := verificationService.Send(ctx, params.Target, params.Purpose); err != nil {
		writeAuthError(ctx, err)
		return
	}

	respondAccepted(ctx, gin.H{"sent": true, "expires_in": service.VerificationCodeTTLSeconds()})
}

// CreateSession 是 POST /api/v1/sessions：创建登录会话。
// 请求体带 account（账号 + TOTP 动态口令）时走 TOTP 登录；带 target（邮箱 +
// 一次性验证码）时走验证码登录。两种凭证统一收敛到"创建会话"这一个资源
// 操作上，不再用 URL 动词区分认证方式。
func (h *AuthHandler) CreateSession(ctx *gin.Context) {
	var params struct {
		Account string `json:"account"`
		Target  string `json:"target"`
		Code    string `json:"code" binding:"required,len=6"`
	}
	if err := ctx.ShouldBindJSON(&params); err != nil {
		respondInvalidBody(ctx)
		return
	}

	var userService service.UserService
	if params.Account != "" {
		// TOTP 登录：账号可以是手机号或邮箱，凭据是用户绑定的动态口令。
		user, err := userService.Login(ctx, &dto.LoginParams{Account: params.Account, Code: params.Code})
		if err != nil {
			// 凭证错误是 401（认证失败），不是 400（请求格式错误）。
			writeAuthError(ctx, err)
			return
		}
		recordLogin(ctx, user.ID)
		respondSession(ctx, user)
		return
	}

	if params.Target == "" {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("account 或 target 必填"))
		return
	}

	user, err := userService.LoginWithCode(ctx, params.Target, params.Code, service.RegistrationOpen(ctx))
	if err != nil {
		writeAuthError(ctx, err)
		return
	}
	recordLogin(ctx, user.ID)
	respondSession(ctx, user)
}

// RegisterWithCode 用邮箱/手机验证码注册，成功后直接登录。
// 与验证码登录不同：目标已被占用时明确返回 409（资源冲突），不做"静默登录"。
func (h *AuthHandler) RegisterWithCode(ctx *gin.Context) {
	var params dto.CodeRegisterParams
	if err := ctx.ShouldBindJSON(&params); err != nil {
		respondInvalidBody(ctx)
		return
	}

	var userService service.UserService
	user, err := userService.RegisterWithCode(ctx, params.Target, params.Code)
	if err != nil {
		writeAuthError(ctx, err)
		return
	}

	recordLogin(ctx, user.ID)
	// 注册即登录：本次请求创建了用户资源，用 201 + Location 指向新用户。
	respondRegistered(ctx, user)
}
