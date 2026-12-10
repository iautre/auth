package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/gowk"
)

// 这些用例盯的是"错误契约"，而不是某个具体接口：内部错误细节一旦回给客户端，
// 就等于把表结构、驱动和实现语言暴露出去，所以用测试把门槛钉住。

func newErrorProbe(t *testing.T, handler gin.HandlerFunc) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/probe", nil)
	handler(ctx)
	return ctx, recorder
}

func decodeBody(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %q: %v", recorder.Body.String(), err)
	}
	return body
}

func TestInternalErrorsNeverLeakImplementationDetails(t *testing.T) {
	// 这几种错误都是真实会发生的：SQL 语法/约束、缺表、驱动返回的空结果。
	leaky := []error{
		errors.New("sql: no rows in result set"),
		errors.New("constraint failed: UNIQUE constraint failed: auth_identity_provider.name (2067)"),
		fmt.Errorf("list OTP credentials: %w", errors.New("no such table: auth_otp_credential")),
	}
	for _, err := range leaky {
		_, recorder := newErrorProbe(t, func(ctx *gin.Context) {
			respondError(ctx, http.StatusInternalServerError, err)
		})
		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", recorder.Code)
		}
		body := decodeBody(t, recorder)
		message, _ := body["message"].(string)
		if message != genericMessages[http.StatusInternalServerError] {
			t.Fatalf("5xx message leaked internals: %q", message)
		}
		for _, forbidden := range []string{"sql", "constraint", "auth_", "(2067)"} {
			if strings.Contains(strings.ToLower(message), forbidden) {
				t.Fatalf("5xx message contains %q: %q", forbidden, message)
			}
		}
	}
}

func TestBusinessErrorsKeepActionableMessages(t *testing.T) {
	cases := []struct {
		err    error
		status int
		want   string
	}{
		{service.ErrLastAuthenticationMethod, http.StatusConflict, service.ErrLastAuthenticationMethod.Error()},
		{service.ErrProviderNameTaken, http.StatusConflict, service.ErrProviderNameTaken.Error()},
		{service.ErrCodeExpired, http.StatusBadRequest, service.ErrCodeExpired.Error()},
		// 包装后的哨兵仍要保留补充说明（例如还剩几个用户绑定）。
		{fmt.Errorf("%w（%d 个用户）", service.ErrProviderInUse, 3), http.StatusConflict, "3 个用户"},
	}
	for _, testCase := range cases {
		_, recorder := newErrorProbe(t, func(ctx *gin.Context) {
			respondError(ctx, testCase.status, testCase.err)
		})
		body := decodeBody(t, recorder)
		message, _ := body["message"].(string)
		if !strings.Contains(message, testCase.want) {
			t.Fatalf("message = %q, want it to contain %q", message, testCase.want)
		}
		// 错误体的 code 必须与 HTTP 状态码一致，success 必须为 false。
		if code, _ := body["code"].(float64); int(code) != testCase.status {
			t.Fatalf("code = %v, want %d", body["code"], testCase.status)
		}
		if success, _ := body["success"].(bool); success {
			t.Fatalf("success = true for error response: %v", body)
		}
	}
}

func TestUnknownClientErrorFallsBackToGenericMessage(t *testing.T) {
	// 校验器/JSON 解析的错误原文含结构体路径，不能直接回给客户端。
	_, recorder := newErrorProbe(t, func(ctx *gin.Context) {
		respondError(ctx, http.StatusBadRequest, errors.New("Key: 'SendVerificationCodeParams.Purpose' Error:Field validation for 'Purpose' failed on the 'oneof' tag"))
	})
	body := decodeBody(t, recorder)
	message, _ := body["message"].(string)
	if message != genericMessages[http.StatusBadRequest] {
		t.Fatalf("message = %q, want generic", message)
	}
}

func TestRespondErrorDoesNotMutateSharedSentinel(t *testing.T) {
	// gowk.Response 会就地改写传入 ErrorCode 的 Status；服务层哨兵是全局单例，
	// 并发请求下会互相改写。respondError 必须新建对象，不能污染哨兵。
	sentinel := gowk.NewError("共享错误")
	before := sentinel.Status
	_, _ = newErrorProbe(t, func(ctx *gin.Context) {
		respondError(ctx, http.StatusConflict, sentinel)
	})
	if sentinel.Status != before {
		t.Fatalf("sentinel status was mutated: %d -> %d", before, sentinel.Status)
	}
}

func TestAPIResponsePolicyAddsChallengeAndNoStore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(APIResponsePolicy())
	router.GET("/probe", func(ctx *gin.Context) {
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "denied"})
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/probe", nil))

	if got := recorder.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer") {
		t.Fatalf("WWW-Authenticate = %q, want Bearer challenge", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestAPIResponsePolicyKeepsExistingChallenge(t *testing.T) {
	// 已经自己写了挑战头的响应（例如 RFC 6750 的 error="invalid_token"）不能被覆盖。
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(APIResponsePolicy())
	router.GET("/probe", func(ctx *gin.Context) {
		ctx.Header("WWW-Authenticate", `Bearer error="invalid_token"`)
		ctx.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/probe", nil))

	if got := recorder.Header().Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
		t.Fatalf("WWW-Authenticate was overwritten: %q", got)
	}
}

func TestRespondListSerialisesEmptySliceAsArray(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/probe", nil)

	respondList(ctx, []string(nil), 0)

	// 集合端点必须回 {"items":[],"total":0}，不能是 null——客户端普遍直接 .map()。
	if !strings.Contains(recorder.Body.String(), `"items":[]`) {
		t.Fatalf("body = %s, want empty array", recorder.Body.String())
	}
}

func TestWriteProviderErrorMapsNotFoundAndConflict(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
	}{
		{"provider 不存在", service.ErrFederatedProviderNotFound, http.StatusNotFound},
		{"provider 重名", service.ErrProviderNameTaken, http.StatusConflict},
		{"provider 仍被绑定", service.ErrProviderInUse, http.StatusConflict},
		{"缺 client_secret", service.ErrProviderSecretNeeded, http.StatusBadRequest},
		{"数据库故障", errors.New("connection refused"), http.StatusInternalServerError},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, recorder := newErrorProbe(t, func(ctx *gin.Context) {
				writeProviderError(ctx, testCase.err)
			})
			if recorder.Code != testCase.status {
				t.Fatalf("status = %d, want %d", recorder.Code, testCase.status)
			}
		})
	}
}

func TestWriteClientErrorMapsConflictAndNotFound(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
	}{
		{"client 不存在", service.ErrOAuth2ClientNotFound, http.StatusNotFound},
		{"client_id 冲突", service.ErrOAuth2ClientExists, http.StatusConflict},
		{"参数错误", gowk.NewError("client_id 只能包含字母"), http.StatusBadRequest},
		{"数据库故障", errors.New("pq: connection reset"), http.StatusInternalServerError},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, recorder := newErrorProbe(t, func(ctx *gin.Context) {
				writeClientError(ctx, testCase.err)
			})
			if recorder.Code != testCase.status {
				t.Fatalf("status = %d, want %d", recorder.Code, testCase.status)
			}
		})
	}
}
