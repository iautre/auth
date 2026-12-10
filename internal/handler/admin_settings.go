package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/gowk"
)

// settingsPageData 是系统设置页需要注入的接口地址。
type settingsPageData struct {
	AccountPath   string
	ProvidersPath string
	SettingsPath  string
	UsersPath     string
}

// SettingsPage 渲染系统设置页：第三方登录、注册开关、用户管理。
// 只有管理员能进，鉴权由路由上的 CheckLogin + CheckAdmin 完成。
func SettingsPage(ctx *gin.Context) {
	basePath := strings.TrimSuffix(ctx.Request.URL.Path, "/admin/settings")
	apiBase := basePath + APIVersion
	setBrowserPageHeaders(ctx)
	if err := browserPageTemplate.ExecuteTemplate(ctx.Writer, "settings.html", settingsPageData{
		AccountPath:   basePath + "/account",
		ProvidersPath: apiBase + "/identity-providers",
		SettingsPath:  apiBase + "/settings",
		UsersPath:     apiBase + "/users",
	}); err != nil {
		ctx.Error(err)
	}
}

// ProvidersPageRedirect 把旧的 /admin/providers 指到系统设置页，保留已有书签。
func ProvidersPageRedirect(ctx *gin.Context) {
	basePath := strings.TrimSuffix(ctx.Request.URL.Path, "/admin/providers")
	ctx.Redirect(http.StatusFound, basePath+"/admin/settings")
}

func GetSettings(ctx *gin.Context) {
	gowk.Response(ctx, http.StatusOK, service.GetSystemSettings(ctx.Request.Context()), nil)
}

// settingsParams 是 PATCH /settings 的请求体。字段用指针：
// PATCH 只改传上来的项，未传的保持原值——用 bool 会让"没传"被当成 false，
// 把注册开关意外关掉。
type settingsParams struct {
	RegistrationOpen *bool `json:"registration_open"`
}

func UpdateSettings(ctx *gin.Context) {
	var params settingsParams
	if err := ctx.ShouldBindJSON(&params); err != nil {
		respondInvalidBody(ctx)
		return
	}
	if params.RegistrationOpen == nil {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("没有要修改的字段"))
		return
	}
	current := service.GetSystemSettings(ctx.Request.Context())
	current.RegistrationOpen = *params.RegistrationOpen
	if err := service.UpdateSystemSettings(ctx.Request.Context(), current); err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	gowk.Response(ctx, http.StatusOK, service.GetSystemSettings(ctx.Request.Context()), nil)
}

func ListUsers(ctx *gin.Context) {
	limit, _ := strconv.Atoi(ctx.Query("limit"))
	offset, _ := strconv.Atoi(ctx.Query("offset"))
	users, total, err := (&service.UserService{}).ListUsers(ctx.Request.Context(), ctx.Query("q"), limit, offset)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	respondList(ctx, users, total)
}

type updateUserParams struct {
	Enabled *bool   `json:"enabled"`
	Group   *string `json:"group"`
}

func UpdateUser(ctx *gin.Context) {
	id, err := strconv.ParseInt(ctx.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("无效的用户 ID"))
		return
	}
	// 不许改自己：否则唯一的管理员可能把自己禁用或降级，之后就没人能进后台了。
	// 服务器理解请求也允许这类操作，只是拒绝执行，属于 403 而不是 400。
	if id == gowk.LoginId(ctx) {
		respondError(ctx, http.StatusForbidden, gowk.NewError("不能修改自己的账号"))
		return
	}
	var params updateUserParams
	if err := ctx.ShouldBindJSON(&params); err != nil || (params.Enabled == nil && params.Group == nil) {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("没有要修改的字段"))
		return
	}
	userService := &service.UserService{}
	if err := userService.UpdateUser(ctx.Request.Context(), id, params.Enabled, params.Group); err != nil {
		switch {
		case errors.Is(err, service.ErrUserNotFound), isNoRows(err):
			respondError(ctx, http.StatusNotFound, err)
		case isBadRequestError(err):
			// 分组名不合法等参数问题才是 400。
			respondError(ctx, http.StatusBadRequest, err)
		default:
			respondError(ctx, http.StatusInternalServerError, err)
		}
		return
	}
	// PATCH 回传更新后的资源表示，调用方无需再发一次 GET。
	updated, err := userService.GetById(ctx.Request.Context(), id)
	if err != nil {
		if isNoRows(err) {
			respondError(ctx, http.StatusNotFound, service.ErrUserNotFound)
			return
		}
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	gowk.Response(ctx, http.StatusOK, userResponseWithPasskey(ctx, updated), nil)
}
