package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/gowk"
)

// 应用 API 的错误响应约定：
//
//	code 与 HTTP 状态码一致（0 只在成功时出现），success 由 gowk.ErrorCode 的
//	MarshalJSON 自动填充，message 只放"客户端可据此行动"的文案。
//
// 内部细节（SQL 报错、驱动约束名、validator 结构体路径）一律不进 message：
// 它们对调用方毫无意义，还会泄露表结构和实现语言。原始错误只写日志。

// genericMessages 按状态码给出"不便透露细节"时的兜底文案，
// 避免同一个状态码在不同接口上返回中英混杂、风格不一的提示。
var genericMessages = map[int]string{
	http.StatusBadRequest:          "请求参数不合法",
	http.StatusUnauthorized:        "身份验证失败",
	http.StatusForbidden:           "没有权限执行该操作",
	http.StatusNotFound:            "资源不存在",
	http.StatusConflict:            "资源状态冲突",
	http.StatusTooManyRequests:     "请求过于频繁，请稍后再试",
	http.StatusInternalServerError: "服务内部错误",
}

// clientSafeErrors 是"文案本身就是给用户看的"业务错误白名单。
// 只有命中这里的错误才把 err.Error() 原样返回；数据库、JSON 解析、第三方库
// 的错误一律退化成通用文案。
var clientSafeErrors = []error{
	service.ErrProfileConflict,
	service.ErrUserNotFound,
	service.ErrInvalidCredentials,
	service.ErrAccountDisabled,
	service.ErrEmailTaken,
	service.ErrLastAuthenticationMethod,
	service.ErrIdentityNotFound,
	service.ErrEnrollmentNotFound,
	service.ErrChallengeInvalid,
	service.ErrFederatedProviderNotFound,
	service.ErrFederatedProviderDisabled,
	service.ErrFederatedStateInvalid,
	service.ErrFederatedRegistrationClosed,
	service.ErrInvalidReturnTo,
	service.ErrProviderNameInvalid,
	service.ErrProviderNameTaken,
	service.ErrProviderIssuerBad,
	service.ErrProviderSecretNeeded,
	service.ErrProviderInUse,
	service.ErrProviderLabelInvalid,
	service.ErrProviderClientIDInvalid,
	service.ErrChannelNotConfigured,
	service.ErrOAuth2ClientNotFound,
	service.ErrOAuth2ClientExists,
	service.ErrCodeInvalid,
	service.ErrCodeExpired,
	service.ErrCodeTooManyAttempts,
	service.ErrCodeRateLimited,
	service.ErrCodeDailyLimit,
	service.ErrInvalidTarget,
}

// respondError 是应用 API 唯一的错误出口。
//
// 它自己构造 ErrorCode，而不是把 err 交给 gowk.Response：后者会就地改写传入
// ErrorCode 的 Status 字段，而服务层哨兵错误是全局单例，并发请求下会互相改写
// 同一个对象（-race 可观测的数据竞争）。每次新建对象则天然无竞争。
func respondError(ctx *gin.Context, status int, err error) {
	message := apiErrorMessage(status, err)
	if status >= http.StatusInternalServerError {
		slog.ErrorContext(ctx, "api request failed",
			"status", status, "method", ctx.Request.Method, "path", ctx.FullPath(), "err", err)
	}
	ctx.JSON(status, &gowk.ErrorCode{Status: status, Code: status, Msg: message})
	ctx.Abort()
}

// respondInvalidBody 用于请求体/查询参数不合法：统一文案，不透出 validator 的
// "Key: 'X.Y' Error:Field validation for 'Y' failed on the 'z' tag"。
func respondInvalidBody(ctx *gin.Context) {
	respondError(ctx, http.StatusBadRequest, nil)
}

// APIErrorMessage 决定给客户端看什么：
// 5xx 一律通用文案；4xx 命中业务白名单用原文案，否则也用通用文案。
func apiErrorMessage(status int, err error) string {
	if status >= http.StatusInternalServerError {
		return genericMessages[http.StatusInternalServerError]
	}
	if message, ok := clientSafeMessage(err); ok {
		return message
	}
	if message, ok := genericMessages[status]; ok {
		return message
	}
	return "请求失败"
}

// clientSafeMessage 判断错误是否属于"可以原样告诉用户"的那一类。
// 服务层用 fmt.Errorf("%w（%d 个用户）", sentinel, n) 包装过的错误同样命中：
// errors.Is 沿包装链找到哨兵，而 err.Error() 保留了有用的补充说明。
func clientSafeMessage(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	for _, safe := range clientSafeErrors {
		if errors.Is(err, safe) {
			return err.Error(), true
		}
	}
	// handler 自己用 gowk.NewError 构造的错误（code 99）文案是手写的，可原样返回。
	// 数据库驱动、json、validator 的错误都不是 ErrorCode，走不到这里。
	var coded *gowk.ErrorCode
	if errors.As(err, &coded) && coded.Code == 99 {
		return coded.Msg, true
	}
	return "", false
}

// isNoRows 判定"目标行不存在"。规则只有一处：service.IsNotFound。
// 两处各写一份 errors.Is(pgx/sql) 的组合，将来加第三种驱动就会漏。
func isNoRows(err error) bool {
	return service.IsNotFound(err)
}

// writeAuthError 把登录/注册路径的错误映射成 HTTP 状态。
func writeAuthError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrInvalidCredentials),
		errors.Is(err, service.ErrAccountDisabled):
		respondError(ctx, http.StatusUnauthorized, err)

	case errors.Is(err, service.ErrEmailTaken):
		// 注册时目标邮箱已存在：资源冲突，用 409 而不是 400。
		respondError(ctx, http.StatusConflict, err)

	case errors.Is(err, service.ErrCodeRateLimited),
		errors.Is(err, service.ErrCodeDailyLimit):
		// 频率限制不是"请求写错了"，而是短时间内请求过多，用 429。
		// 带上 Retry-After 告诉客户端最短等待时间（RFC 9110 §15.5.30 建议）。
		if errors.Is(err, service.ErrCodeRateLimited) {
			ctx.Header("Retry-After", strconv.FormatInt(service.VerificationResendSeconds(), 10))
		}
		respondError(ctx, http.StatusTooManyRequests, err)

	case errors.Is(err, service.ErrCodeInvalid),
		errors.Is(err, service.ErrCodeExpired),
		errors.Is(err, service.ErrCodeTooManyAttempts),
		errors.Is(err, service.ErrInvalidTarget),
		errors.Is(err, service.ErrChannelNotConfigured):
		respondError(ctx, http.StatusBadRequest, err)

	case errors.Is(err, service.ErrUserNotFound):
		respondError(ctx, http.StatusNotFound, err)

	default:
		respondError(ctx, http.StatusInternalServerError, err)
	}
}

// writeClientError 映射 OAuth2 client 管理接口的错误：
// 不存在 404、id 冲突 409、参数问题 400、其余 500。
func writeClientError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrOAuth2ClientNotFound):
		respondError(ctx, http.StatusNotFound, err)
	case errors.Is(err, service.ErrOAuth2ClientExists):
		respondError(ctx, http.StatusConflict, err)
	default:
		if isBadRequestError(err) {
			respondError(ctx, http.StatusBadRequest, err)
			return
		}
		respondError(ctx, http.StatusInternalServerError, err)
	}
}

// isBadRequestError 判断错误是否属于"调用方参数问题"。
// handler 自己用 gowk.NewError 造的错误是 code 99；服务层做参数校验时也用
// 同一个构造，因此可以据此把它们归到 400，而把驱动/第三方库错误留给 500。
func isBadRequestError(err error) bool {
	var coded *gowk.ErrorCode
	return errors.As(err, &coded) && coded.Code == 99
}
