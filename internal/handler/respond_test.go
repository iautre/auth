package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// 创建类端点必须返回 201 且保留 data。gowk.Response(201,...) 会把 data 丢掉
// 当成错误体，respondCreated 就是为绕开这一点；这里固化它的行为。
func TestRespondCreatedKeepsDataAndStatus(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)

	respondCreated(ctx, map[string]any{"id": 7}, "/api/v1/users/7")

	if ctx.IsAborted() != true {
		t.Fatal("respondCreated 应终止后续 handler")
	}
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/api/v1/users/7" {
		t.Fatalf("Location = %q", loc)
	}
	body := rec.Body.String()
	if !contains(body, `"code":0`) || !contains(body, `"id":7`) {
		t.Fatalf("201 响应体丢了成功码或 data: %s", body)
	}
}

// 删除类端点返回 204 空体；内置页面的 requestJSON 已据此跳过 body 解析。
func TestRespondNoContent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.DELETE("/x", respondNoContent)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/x", nil))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("204 不应有响应体: %q", rec.Body.String())
	}
}

// Location 必须跟随宿主的 API 前缀。宿主把 auth 挂到 /api/auth 时，
// 写死 /api/v1/... 会让客户端拿到不存在的地址。
func TestAPILocationFollowsMountPrefix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/api/auth/api/v1/oauth-clients", func(ctx *gin.Context) {
		respondCreated(ctx, map[string]any{"id": "x"}, apiLocation(ctx, "/oauth-clients/x"))
	})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/api/v1/oauth-clients", nil))

	if loc := rec.Header().Get("Location"); loc != "/api/auth/api/v1/oauth-clients/x" {
		t.Fatalf("Location = %q, want mounted path", loc)
	}
}

// URL 里的 :id 是确认端点的事实来源；body 不再强制带 flow_token。
func TestBindPasskeyFinishUsesURLID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Params = gin.Params{{Key: "id", Value: "challenge-from-url"}}
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/passkey-authentications/challenge-from-url/verify",
		strings.NewReader(`{"credential":"e30="}`))
	ctx.Request.Header.Set("Content-Type", "application/json")

	request, ok := bindPasskeyFinish(ctx)
	if !ok {
		t.Fatal("bindPasskeyFinish 不应因 body 缺 flow_token 而失败")
	}
	if request.FlowToken != "challenge-from-url" {
		t.Fatalf("FlowToken = %q, want URL id", request.FlowToken)
	}
}

// 内置页面是 REST API 的第一方客户端，不能残留 PUT 调用。
func TestBrowserTemplatesUseRESTMethods(t *testing.T) {
	entries, err := browserPageFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := browserPageFS.ReadFile("templates/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "method: 'PUT'") || strings.Contains(string(data), `method:"PUT"`) {
			t.Errorf("%s 仍在使用 PUT，应用 PATCH", entry.Name())
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
