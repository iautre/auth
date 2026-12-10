package constant

const (
	// User context keys
	ContextUserID            = "user_id"
	ContextIsAdmin           = "is_admin"
	ContextTargetUserID      = "target_user_id"
	ContextAuthenticatedUser = "authenticated_user"

	// OAuth2 context keys
	ContextOAuth2Token = "oauth2_token"

	// Error messages：这些文案会原样出现在响应体的 message 里，由前端直接展示，
	// 因此统一为中文，与其余错误体保持同一种语言。
	ErrAuthRequired       = "未登录或登录状态已失效"
	ErrAdminRequired      = "需要管理员权限"
	ErrInvalidCredentials = "账号或凭据不正确"
	ErrUserNotFound       = "用户不存在"
	ErrInvalidToken       = "登录状态无效或已过期"
	ErrInsufficientScope  = "权限不足"
	ErrAccessDenied       = "无权访问"
	ErrInvalidParameter   = "参数不合法"
)

// 用户状态
const (
	DISABLE uint = iota //停用
	ENABLE              //启用
)

// 用户组
const (
	USER_GROUP_ADMIN   = "ADMIN"
	USER_GROUP_DEFAULT = "DEFAULT"
)
