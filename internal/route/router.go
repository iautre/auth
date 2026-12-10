package route

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/handler"
)

// 版本前缀的常量本体放在 handler 包（handler.APIVersion）：Location 推导和
// 页面注入的接口地址都要用它，两处各定义一份迟早漂移，而漂移只会在运行时
// 表现为 404。OAuth/OIDC 协议端点与联邦登录回调不在版本前缀下。

func routeGroup(r *gin.RouterGroup, relativePath ...string) *gin.RouterGroup {
	var ro *gin.RouterGroup
	if len(relativePath) > 0 {
		ro = r.Group(relativePath[0])
	} else {
		ro = r
	}

	return ro
}

// API registers Auth's application-facing REST API below /api/v1.
// It intentionally excludes OAuth/OIDC protocol endpoints and browser pages
// so host applications do not accidentally expose an authorization server
// below their business API prefix.
//
// Paths are resource-oriented (plural nouns, standard HTTP verbs). Commands
// that are not naturally CRUD are modelled as resources: session creation is
// POST /sessions, OTP/passkey enrolment is a create-then-confirm pair, and
// authentication challenges are passkey-authentications resources.
func API(r *gin.RouterGroup, relativePath ...string) *gin.RouterGroup {
	ro := routeGroup(r, relativePath...).Group(handler.APIVersion)

	// 统一响应头：Cache-Control: no-store，以及 401 时的 WWW-Authenticate。
	ro.Use(handler.APIResponsePolicy())

	// Create handlers with context
	ctx := context.Background()
	u := handler.NewUserHandler(ctx)
	p := handler.NewPasskeyHandler()
	otp := handler.NewOTPHandler()
	auth := handler.NewAuthHandler()
	identity := handler.NewIdentityHandler()
	provider := handler.NewIdentityProviderHandler()
	oc := handler.NewOAuth2ClientHandler(ctx)

	// 会话：创建（账号+动态口令 或 目标+验证码）、读取当前会话、撤销当前会话。
	// POST /login 与 POST /login/code 合并为同一个会话创建端点，handler 按
	// 请求体里带的是 account 还是 target 分派到 TOTP 登录 / 邮件验证码登录。
	// GET /sessions/current 让 201 的 Location 有落脚点——能被创建的资源必须能被读回。
	ro.POST("/sessions", auth.CreateSession)
	ro.GET("/sessions/current", handler.RequireLogin, auth.SessionCurrent)
	ro.DELETE("/sessions/current", handler.RequireLogin, handler.BrowserSameOrigin, u.Logout)

	// 注册与验证码：一次性验证码是资源；注册即登录，产出新用户。
	ro.POST("/registrations", auth.RegisterWithCode)
	ro.POST("/verification-codes", auth.SendCode)

	// 当前用户
	ro.GET("/users/me", handler.RequireLogin, u.UserInfo)
	ro.PATCH("/users/me", handler.RequireLogin, handler.BrowserSameOrigin, u.UpdateProfile)

	// 当前用户绑定的第三方身份
	ro.GET("/users/me/identities", handler.RequireLogin, identity.List)
	ro.DELETE("/users/me/identities/:provider", handler.RequireLogin, handler.BrowserSameOrigin, identity.Unlink)

	// 当前用户的 OTP 凭据与注册流程
	ro.GET("/users/me/otp-credentials", handler.RequireLogin, otp.Credentials)
	ro.GET("/users/me/otp-credentials/:id", handler.RequireLogin, otp.GetCredential)
	ro.POST("/users/me/otp-enrollments", handler.RequireLogin, handler.BrowserSameOrigin, otp.EnrollmentBegin)
	ro.POST("/users/me/otp-enrollments/:id/confirm", handler.RequireLogin, handler.BrowserSameOrigin, otp.EnrollmentFinish)
	ro.DELETE("/users/me/otp-credentials/:id", handler.RequireLogin, handler.BrowserSameOrigin, otp.DeleteCredential)

	// 当前用户的 Passkey 凭据：注册走创建-确认两段式，改名/删除是标准子资源操作。
	// 注册流程单独占用 passkey-enrollments 集合：begin 产生的是"注册流程"而不是
	// 凭据，把流程 id 放进 passkey-credentials/:id 会让 URL 指向一个不存在的凭据，
	// 与 OTP 的 otp-enrollments 保持一致。
	ro.GET("/users/me/passkey-credentials", handler.RequireLogin, p.Credentials)
	ro.GET("/users/me/passkey-credentials/:id", handler.RequireLogin, p.GetCredential)
	ro.POST("/users/me/passkey-enrollments", handler.RequireLogin, handler.BrowserSameOrigin, p.RegisterBegin)
	ro.POST("/users/me/passkey-enrollments/:id/confirm", handler.RequireLogin, handler.BrowserSameOrigin, p.RegisterFinish)
	ro.PATCH("/users/me/passkey-credentials/:id", handler.RequireLogin, handler.BrowserSameOrigin, p.UpdateCredentialName)
	ro.DELETE("/users/me/passkey-credentials/:id", handler.RequireLogin, handler.BrowserSameOrigin, p.DeleteCredential)

	// Passkey 认证挑战：begin 创建挑战，verify 提交断言完成登录。
	ro.POST("/passkey-authentications", p.LoginBegin)
	ro.POST("/passkey-authentications/:id/verify", p.LoginFinish)

	// 联邦登录方式元数据（公开，登录页渲染按钮用）。回调与 login 仍在根路径。
	ro.GET("/federated-providers", handler.NewFederatedHandler("").Providers)

	// 系统设置与用户管理（管理员）
	ro.GET("/settings", handler.RequireLogin, handler.AdminMiddleware, handler.GetSettings)
	ro.PATCH("/settings", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, handler.UpdateSettings)
	ro.GET("/users", handler.RequireLogin, handler.AdminMiddleware, handler.ListUsers)
	ro.GET("/users/:id", handler.RequireLogin, handler.AdminMiddleware, u.GetUser)
	ro.PATCH("/users/:id", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, handler.UpdateUser)
	// 重置 OTP 会产生一个一次性新密钥，按"创建重置记录"建模：DELETE 不该带响应体。
	ro.POST("/users/:id/otp-credential-resets", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, u.ResetOTPCode)

	// 第三方登录方式管理（管理员）
	ro.GET("/identity-providers", handler.RequireLogin, handler.AdminMiddleware, provider.List)
	ro.GET("/identity-providers/:id", handler.RequireLogin, handler.AdminMiddleware, provider.Get)
	ro.POST("/identity-providers", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, provider.Create)
	ro.PATCH("/identity-providers/:id", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, provider.Update)
	ro.DELETE("/identity-providers/:id", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, provider.Delete)

	// OAuth2 客户端管理（管理员）——这是后台 CRUD，不是协议端点。
	// 鉴权用平台登录态而非 access token：否则全新部署永远无法建第一个 client。
	ro.POST("/oauth-clients", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, oc.CreateOAuth2Client)
	ro.GET("/oauth-clients", handler.RequireLogin, handler.AdminMiddleware, oc.ListOAuth2Clients)
	ro.GET("/oauth-clients/:id", handler.RequireLogin, handler.AdminMiddleware, oc.GetOAuth2Client)
	ro.PATCH("/oauth-clients/:id", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, oc.UpdateOAuth2Client)
	ro.DELETE("/oauth-clients/:id", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, oc.DisableOAuth2Client)
	ro.POST("/oauth-clients/:id/secret-rotations", handler.RequireLogin, handler.AdminMiddleware, handler.BrowserSameOrigin, oc.RegenerateClientSecret)

	return ro
}

// OAuth registers the OAuth2/OIDC authorization-server protocol surface.
// Paths are fixed by their RFCs and are never versioned or mounted below a
// host application's API prefix.
func OAuth(r *gin.RouterGroup, loginURL string, mcpPath string, protectedResourcePath string, deviceFlow bool) *gin.RouterGroup {
	ro := r
	ctx := context.Background()
	o := handler.NewOAuth2Handler(ctx)
	cors := handler.CredentialEndpointCORS

	// OAuth2 endpoints
	login := handler.OAuth2BrowserLogin(loginURL)
	ro.GET("/oauth2/authorize", login, o.OAuth2Auth)
	ro.POST("/oauth2/authorize", login, o.OAuth2AuthDecision)
	// Token 开放 CORS：浏览器端 MCP 客户端换 token 时是跨域请求。
	ro.POST("/oauth2/token", cors, o.OIDCToken)
	ro.OPTIONS("/oauth2/token", cors)
	// RFC 7591 动态客户端注册：MCP 客户端自助登记，不必人工建 client。
	ro.POST("/oauth2/register", cors, o.OAuth2Register)
	ro.OPTIONS("/oauth2/register", cors)
	// RFC 7009 撤销、RFC 7662 内省：供接入方主动失效与校验 token。
	ro.POST("/oauth2/revoke", o.OAuth2Revoke)
	ro.POST("/oauth2/introspect", o.OAuth2Introspect)
	// OIDC RP-Initiated Logout：清浏览器会话并跳回登记过的地址。
	ro.GET("/oauth2/end_session", o.OIDCEndSession)

	// OIDC endpoints
	ro.GET("/.well-known/openid-configuration", o.OIDCDiscovery)
	ro.GET("/oidc/userinfo", cors, handler.OAuth2TokenMiddleware, o.OIDCUserInfo)
	ro.OPTIONS("/oidc/userinfo", cors)
	ro.GET("/oidc/jwks", o.OIDCJwks)

	// RFC 9728 保护资源元数据：客户端在 /mcp 收到 401 后按这里的地址来找授权服务器。
	resourcePath := protectedResourcePath
	if resourcePath == "" {
		resourcePath = mcpPath
	}
	if resourcePath != "" {
		ro.GET("/.well-known/oauth-protected-resource", handler.ProtectedResourceMetadata(""))
		ro.GET(handler.ProtectedResourceMetadataPath(resourcePath), handler.ProtectedResourceMetadata(resourcePath))
	}

	// RFC 8628 设备授权：给没有浏览器、没有回调地址的客户端。
	if deviceFlow {
		ro.POST("/oauth2/device_authorization", cors, o.DeviceAuthorization)
		ro.OPTIONS("/oauth2/device_authorization", cors)
		ro.POST("/oauth2/device_poll", cors, o.PollDeviceToken)
		ro.OPTIONS("/oauth2/device_poll", cors)
		ro.GET("/device", login, o.DeviceConfirmPage)
		ro.POST("/device", login, o.DeviceConfirmDecision)
	}

	return ro
}

// Federated registers third-party OIDC login endpoints: auth acts as the
// relying party and lets users sign in with an external provider.
// Callback URLs must be registered with each provider, so login/callback stay
// at the root. The public provider list is an application API at /api/v1.
func Federated(r *gin.RouterGroup, loginURL string) *gin.RouterGroup {
	ro := r
	f := handler.NewFederatedHandler(loginURL)

	ro.GET("/federated/:provider/login", f.BeginLogin)
	ro.GET("/federated/:provider/callback", f.Callback)

	return ro
}
