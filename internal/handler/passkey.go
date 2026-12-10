package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/gowk"
)

type PasskeyHandler struct{}

type passkeyFinishRequest struct {
	// FlowToken 可来自 URL 的 :id，也可来自 body；因此不在 binding 层标记 required，
	// 由 bindPasskeyFinish 在合并两处来源后统一校验。
	FlowToken  string                    `json:"flow_token"`
	Credential json.RawMessage           `json:"credential" binding:"required"`
	DeviceInfo service.PasskeyDeviceInfo `json:"device_info"`
}

type passkeyNameRequest struct {
	Name string `json:"name" binding:"required"`
}

func NewPasskeyHandler() *PasskeyHandler {
	return &PasskeyHandler{}
}

func (p *PasskeyHandler) Credentials(ctx *gin.Context) {
	userID := gowk.LoginId(ctx)
	if userID <= 0 {
		respondError(ctx, http.StatusUnauthorized, nil)
		return
	}
	var passkeys service.PasskeyService
	credentials, err := passkeys.ListCredentials(ctx, userID)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	respondList(ctx, credentials, int64(len(credentials)))
}

// GetCredential 是 GET /api/v1/users/me/passkey-credentials/:id：
// 返回注册成功后 201 的 Location 所指向的那个凭据。
func (p *PasskeyHandler) GetCredential(ctx *gin.Context) {
	userID := gowk.LoginId(ctx)
	if userID <= 0 {
		respondError(ctx, http.StatusUnauthorized, nil)
		return
	}
	credentialID, err := strconv.ParseInt(ctx.Param("id"), 10, 64)
	if err != nil || credentialID <= 0 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("无效的通行密钥"))
		return
	}
	var passkeys service.PasskeyService
	credential, found, err := passkeys.GetCredential(ctx, userID, credentialID)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	if !found {
		respondError(ctx, http.StatusNotFound, gowk.NewError("通行密钥不存在"))
		return
	}
	gowk.Response(ctx, http.StatusOK, credential, nil)
}

func (p *PasskeyHandler) DeleteCredential(ctx *gin.Context) {
	userID := gowk.LoginId(ctx)
	if userID <= 0 {
		respondError(ctx, http.StatusUnauthorized, nil)
		return
	}
	credentialID, err := strconv.ParseInt(ctx.Param("id"), 10, 64)
	if err != nil || credentialID <= 0 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("无效的通行密钥"))
		return
	}
	var passkeys service.PasskeyService
	deleted, err := passkeys.DeleteCredential(ctx, userID, credentialID)
	if errors.Is(err, service.ErrLastAuthenticationMethod) {
		respondError(ctx, http.StatusConflict, err)
		return
	}
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	if !deleted {
		respondError(ctx, http.StatusNotFound, gowk.NewError("通行密钥不存在"))
		return
	}
	respondNoContent(ctx)
}

func (p *PasskeyHandler) UpdateCredentialName(ctx *gin.Context) {
	userID := gowk.LoginId(ctx)
	if userID <= 0 {
		respondError(ctx, http.StatusUnauthorized, nil)
		return
	}
	credentialID, err := strconv.ParseInt(ctx.Param("id"), 10, 64)
	if err != nil || credentialID <= 0 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("无效的通行密钥"))
		return
	}
	var request passkeyNameRequest
	if err := ctx.ShouldBindJSON(&request); err != nil {
		respondInvalidBody(ctx)
		return
	}
	name := strings.TrimSpace(request.Name)
	if name == "" {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("请填写通行密钥名称"))
		return
	}
	if len([]rune(name)) > 50 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("通行密钥名称不能超过 50 个字符"))
		return
	}
	var passkeys service.PasskeyService
	credential, updated, err := passkeys.UpdateCredentialName(ctx, userID, credentialID, name)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	if !updated {
		respondError(ctx, http.StatusNotFound, gowk.NewError("通行密钥不存在"))
		return
	}
	gowk.Response(ctx, http.StatusOK, credential, nil)
}

// RegisterBegin 是 POST /users/me/passkey-enrollments：创建注册流程，返回
// WebAuthn 选项与流程 id。凭据尚未创建，因此回 200；凭据由 RegisterFinish 创建。
func (p *PasskeyHandler) RegisterBegin(ctx *gin.Context) {
	userID := gowk.LoginId(ctx)
	if userID <= 0 {
		respondError(ctx, http.StatusUnauthorized, nil)
		return
	}
	var passkeys service.PasskeyService
	result, err := passkeys.BeginRegistration(ctx, userID)
	if err != nil {
		writePasskeyFlowError(ctx, err)
		return
	}
	gowk.Response(ctx, http.StatusOK, result, nil)
}

func (p *PasskeyHandler) RegisterFinish(ctx *gin.Context) {
	userID := gowk.LoginId(ctx)
	if userID <= 0 {
		respondError(ctx, http.StatusUnauthorized, nil)
		return
	}
	request, ok := bindPasskeyFinish(ctx)
	if !ok {
		return
	}
	var passkeys service.PasskeyService
	credential, err := passkeys.FinishRegistration(ctx, userID, request.FlowToken, request.Credential, request.DeviceInfo)
	if err != nil {
		writePasskeyFlowError(ctx, err)
		return
	}
	respondCreated(ctx, credential, apiLocation(ctx, "/users/me/passkey-credentials/"+strconv.FormatInt(credential.ID, 10)))
}

// LoginBegin 生成 WebAuthn 断言挑战。挑战是一次性参数而非可寻址资源，
// 用 200 返回；认证成功后创建的是会话，由 LoginFinish 返回 201 + Location /sessions/current。
func (p *PasskeyHandler) LoginBegin(ctx *gin.Context) {
	var passkeys service.PasskeyService
	result, err := passkeys.BeginLogin(ctx)
	if err != nil {
		writePasskeyFlowError(ctx, err)
		return
	}
	gowk.Response(ctx, http.StatusOK, result, nil)
}

func (p *PasskeyHandler) LoginFinish(ctx *gin.Context) {
	request, ok := bindPasskeyFinish(ctx)
	if !ok {
		return
	}
	var passkeys service.PasskeyService
	user, err := passkeys.FinishLogin(ctx, request.FlowToken, request.Credential)
	if err != nil {
		// 断言校验失败、挑战过期都属于"这次认证没通过"，返回 401 让客户端重试认证，
		// 而不是 400 让人误以为是请求体写法有误。
		respondError(ctx, http.StatusUnauthorized, gowk.NewError("通行密钥认证失败，请重试"))
		return
	}
	respondSession(ctx, user)
}

// writePasskeyFlowError 映射 WebAuthn 流程错误：
// 挑战不存在/已过期 404、attestation 或参数问题 400、其余 500。
func writePasskeyFlowError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrChallengeInvalid):
		respondError(ctx, http.StatusNotFound, err)
	case isBadRequestError(err):
		respondError(ctx, http.StatusBadRequest, err)
	default:
		respondError(ctx, http.StatusInternalServerError, err)
	}
}

func bindPasskeyFinish(ctx *gin.Context) (*passkeyFinishRequest, bool) {
	var request passkeyFinishRequest
	if err := ctx.ShouldBindJSON(&request); err != nil {
		respondInvalidBody(ctx)
		return nil, false
	}
	// 挑战标识优先取 URL 里的 :id（REST 子资源语义），body 的 flow_token 作兼容回退。
	if id := ctx.Param("id"); id != "" {
		request.FlowToken = id
	}
	if request.FlowToken == "" {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("缺少认证挑战 id"))
		return nil, false
	}
	return &request, true
}

// BrowserSameOrigin 阻挡浏览器发起的跨站写操作（CSRF）。
// 没有 Origin 头的请求（curl、服务端调用、非浏览器客户端）不属于 CSRF 场景：
// 它们不携带浏览器自动附上的 cookie，也就无法被第三方页面伪造，直接放行。
func BrowserSameOrigin(ctx *gin.Context) {
	origin := ctx.GetHeader("Origin")
	if origin == "" {
		ctx.Next()
		return
	}
	if err := service.ValidateBrowserOrigin(origin); err != nil {
		respondError(ctx, http.StatusForbidden, gowk.NewError("请求来源不被允许"))
		return
	}
	ctx.Next()
}
