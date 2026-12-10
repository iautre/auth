package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/gowk"
)

type OTPHandler struct{}

type otpEnrollmentBeginRequest struct {
	Name string `json:"name"`
}

type otpEnrollmentFinishRequest struct {
	// FlowToken 以 URL 的 :id 为准；body 里的 flow_token 只作兼容回退。
	FlowToken string `json:"flow_token"`
	Code      string `json:"code" binding:"required,len=6"`
}

func NewOTPHandler() *OTPHandler {
	return &OTPHandler{}
}

func (o *OTPHandler) Credentials(ctx *gin.Context) {
	var otps service.OTPService
	credentials, err := otps.ListCredentials(ctx, gowk.LoginId(ctx))
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	respondList(ctx, credentials, int64(len(credentials)))
}

// GetCredential 是 GET /api/v1/users/me/otp-credentials/:id：
// 返回绑定成功后 201 的 Location 所指向的那个凭据。
func (o *OTPHandler) GetCredential(ctx *gin.Context) {
	credentialID, err := strconv.ParseInt(ctx.Param("id"), 10, 64)
	if err != nil || credentialID <= 0 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("无效的 OTP 凭据"))
		return
	}
	var otps service.OTPService
	credential, found, err := otps.GetCredential(ctx, gowk.LoginId(ctx), credentialID)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	if !found {
		respondError(ctx, http.StatusNotFound, gowk.NewError("OTP 凭据不存在"))
		return
	}
	gowk.Response(ctx, http.StatusOK, credential, nil)
}

// EnrollmentBegin 生成 OTP 密钥与二维码地址。
// 这是"创建绑定流程"但流程本身不按地址读取（一次性、十分钟内用完），
// 因此回 200；真正的凭据在 confirm 阶段创建，由那里返回 201 + Location。
func (o *OTPHandler) EnrollmentBegin(ctx *gin.Context) {
	var request otpEnrollmentBeginRequest
	if err := ctx.ShouldBindJSON(&request); err != nil {
		respondInvalidBody(ctx)
		return
	}
	var otps service.OTPService
	result, err := otps.BeginEnrollment(ctx, gowk.LoginId(ctx), request.Name)
	if err != nil {
		writeEnrollmentError(ctx, err)
		return
	}
	gowk.Response(ctx, http.StatusOK, result, nil)
}

func (o *OTPHandler) EnrollmentFinish(ctx *gin.Context) {
	var request otpEnrollmentFinishRequest
	if err := ctx.ShouldBindJSON(&request); err != nil {
		respondInvalidBody(ctx)
		return
	}
	// 注册标识优先取 URL 里的 :id，body 的 flow_token 作兼容回退。
	if id := ctx.Param("id"); id != "" {
		request.FlowToken = id
	}
	if request.FlowToken == "" {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("缺少绑定流程 id"))
		return
	}
	var otps service.OTPService
	credential, err := otps.FinishEnrollment(ctx, gowk.LoginId(ctx), request.FlowToken, request.Code)
	if err != nil {
		writeEnrollmentError(ctx, err)
		return
	}
	respondCreated(ctx, credential, apiLocation(ctx, "/users/me/otp-credentials/"+strconv.FormatInt(credential.ID, 10)))
}

func (o *OTPHandler) DeleteCredential(ctx *gin.Context) {
	credentialID, err := strconv.ParseInt(ctx.Param("id"), 10, 64)
	if err != nil || credentialID <= 0 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("无效的 OTP 凭据"))
		return
	}
	var otps service.OTPService
	deleted, err := otps.DeleteCredential(ctx, gowk.LoginId(ctx), credentialID)
	if errors.Is(err, service.ErrLastAuthenticationMethod) {
		respondError(ctx, http.StatusConflict, err)
		return
	}
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	if !deleted {
		respondError(ctx, http.StatusNotFound, gowk.NewError("OTP 凭据不存在"))
		return
	}
	respondNoContent(ctx)
}

// writeEnrollmentError 映射绑定流程的错误：
// 流程不存在/已过期 404、动态口令或参数不对 400、其余 500。
func writeEnrollmentError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrEnrollmentNotFound):
		respondError(ctx, http.StatusNotFound, err)
	case isBadRequestError(err):
		respondError(ctx, http.StatusBadRequest, err)
	default:
		respondError(ctx, http.StatusInternalServerError, err)
	}
}
