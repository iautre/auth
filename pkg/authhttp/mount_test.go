package authhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/pkg/authhttp"
)

func TestMountAPIRegistersOnlyApplicationRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()

	module := authhttp.MountAPI(router, authhttp.APIOptions{Prefix: "api/auth/"})
	if module == nil || module.Group == nil || module.CheckLogin == nil || module.UserAuth == nil || module.CheckAdmin == nil {
		t.Fatal("MountAPI 返回的 Module 字段不完整")
	}

	const base = "/api/auth/api/v1"
	want := map[string]bool{
		"POST " + base + "/sessions":                                 false,
		"DELETE " + base + "/sessions/current":                       false,
		"POST " + base + "/registrations":                            false,
		"POST " + base + "/verification-codes":                       false,
		"GET " + base + "/users/me":                                  false,
		"PATCH " + base + "/users/me":                                false,
		"GET " + base + "/users/me/identities":                       false,
		"DELETE " + base + "/users/me/identities/:provider":          false,
		"GET " + base + "/users/me/otp-credentials":                  false,
		"GET " + base + "/users/me/otp-credentials/:id":              false,
		"POST " + base + "/users/me/otp-enrollments":                 false,
		"POST " + base + "/users/me/otp-enrollments/:id/confirm":     false,
		"DELETE " + base + "/users/me/otp-credentials/:id":           false,
		"GET " + base + "/users/me/passkey-credentials":              false,
		"GET " + base + "/users/me/passkey-credentials/:id":          false,
		"POST " + base + "/users/me/passkey-enrollments":             false,
		"POST " + base + "/users/me/passkey-enrollments/:id/confirm": false,
		"GET " + base + "/sessions/current":                          false,
		"PATCH " + base + "/users/me/passkey-credentials/:id":        false,
		"DELETE " + base + "/users/me/passkey-credentials/:id":       false,
		"POST " + base + "/passkey-authentications":                  false,
		"POST " + base + "/passkey-authentications/:id/verify":       false,
		"GET " + base + "/federated-providers":                       false,
		"GET " + base + "/settings":                                  false,
		"PATCH " + base + "/settings":                                false,
		"GET " + base + "/users":                                     false,
		"GET " + base + "/users/:id":                                 false,
		"PATCH " + base + "/users/:id":                               false,
		"POST " + base + "/users/:id/otp-credential-resets":          false,
		"GET " + base + "/identity-providers":                        false,
		"GET " + base + "/identity-providers/:id":                    false,
		"POST " + base + "/identity-providers":                       false,
		"PATCH " + base + "/identity-providers/:id":                  false,
		"DELETE " + base + "/identity-providers/:id":                 false,
		"GET " + base + "/oauth-clients":                             false,
		"POST " + base + "/oauth-clients":                            false,
		"GET " + base + "/oauth-clients/:id":                         false,
		"PATCH " + base + "/oauth-clients/:id":                       false,
		"DELETE " + base + "/oauth-clients/:id":                      false,
		"POST " + base + "/oauth-clients/:id/secret-rotations":       false,
		// EMQX webhook 是协议端点，不进版本前缀。
		"POST /api/auth/mqtt/auth": false,
	}

	for _, registered := range router.Routes() {
		key := registered.Method + " " + registered.Path
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for route, found := range want {
		if !found {
			t.Errorf("route %s was not mounted", route)
		}
	}
	for _, registered := range router.Routes() {
		if strings.Contains(registered.Path, "/oauth2/") || strings.Contains(registered.Path, "/oidc/") || strings.Contains(registered.Path, "/.well-known/") {
			t.Errorf("OAuth/OIDC route %s %s must not be mounted by MountAPI", registered.Method, registered.Path)
		}
		if registered.Method == http.MethodGet && (registered.Path == "/api/auth/login" || registered.Path == "/api/auth/account") {
			t.Errorf("browser page %s %s must not be mounted by MountAPI", registered.Method, registered.Path)
		}
	}
}

func TestMountOAuthRegistersProtocolRoutesAndDiscovery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	authhttp.MountOAuth(router, authhttp.OAuthOptions{})

	want := map[string]bool{
		"GET /oauth2/authorize":                 false,
		"POST /oauth2/token":                    false,
		"GET /.well-known/openid-configuration": false,
		"GET /oidc/userinfo":                    false,
		"GET /oidc/jwks":                        false,
	}
	// OAuth2 client 管理是后台 CRUD，属于应用 API（/api/v1/oauth-clients），
	// 不是协议端点，MountOAuth 不应再注册它们。
	for _, registered := range router.Routes() {
		if strings.Contains(registered.Path, "/oauth2/clients") || strings.Contains(registered.Path, "/oauth-clients") {
			t.Errorf("client management route %s %s must not be mounted by MountOAuth", registered.Method, registered.Path)
		}
	}
	for _, registered := range router.Routes() {
		key := registered.Method + " " + registered.Path
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for route, found := range want {
		if !found {
			t.Errorf("route %s was not mounted", route)
		}
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if origin := recorder.Header().Get("Access-Control-Allow-Origin"); origin != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want *", origin)
	}

	var response struct {
		Issuer        string `json:"issuer"`
		TokenEndpoint string `json:"token_endpoint"`
		Data          any    `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Issuer == "" {
		t.Fatal("issuer is empty")
	}
	if !strings.HasSuffix(response.TokenEndpoint, "/oauth2/token") {
		t.Fatalf("token_endpoint = %q", response.TokenEndpoint)
	}
	if response.Data != nil {
		t.Fatalf("standard discovery must not use gowk data envelope: %#v", response.Data)
	}
}

func TestMountOAuthProtocolRoutesStayAtRoot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	authhttp.MountAPI(router, authhttp.APIOptions{Prefix: "/api/auth"})
	authhttp.MountOAuth(router, authhttp.OAuthOptions{})

	want := map[string]bool{
		"GET /oauth2/authorize":                 false,
		"POST /oauth2/token":                    false,
		"GET /.well-known/openid-configuration": false,
	}
	for _, registered := range router.Routes() {
		key := registered.Method + " " + registered.Path
		if _, ok := want[key]; ok {
			want[key] = true
		}
		if strings.HasPrefix(registered.Path, "/api/auth/oauth2/") || strings.HasPrefix(registered.Path, "/api/auth/oidc/") {
			t.Errorf("protocol route must not inherit API prefix: %s %s", registered.Method, registered.Path)
		}
	}
	for route, found := range want {
		if !found {
			t.Errorf("route %s was not mounted at the root", route)
		}
	}
}

func TestMountOAuthUsesHostLoginURLOrReturnsUnauthorized(t *testing.T) {
	gin.SetMode(gin.TestMode)

	redirectRouter := gin.New()
	authhttp.MountOAuth(redirectRouter, authhttp.OAuthOptions{LoginURL: "/login"})
	redirect := httptest.NewRecorder()
	redirectRouter.ServeHTTP(redirect, httptest.NewRequest(http.MethodGet, "/oauth2/authorize?client_id=test", nil))
	if redirect.Code != http.StatusFound || !strings.HasPrefix(redirect.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("redirect status/location = %d/%q", redirect.Code, redirect.Header().Get("Location"))
	}

	apiRouter := gin.New()
	authhttp.MountOAuth(apiRouter, authhttp.OAuthOptions{})
	unauthorized := httptest.NewRecorder()
	request := "/oauth2/authorize?response_type=code&client_id=test&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=openid"
	apiRouter.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, request, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("status without LoginURL = %d, want 401", unauthorized.Code)
	}
}

func TestMountOAuthRejectsExternalLoginURL(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected external LoginURL to panic")
		}
	}()
	authhttp.MountOAuth(gin.New(), authhttp.OAuthOptions{LoginURL: "https://evil.example/login"})
}
