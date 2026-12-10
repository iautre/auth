package handler

import (
	"errors"
	"net/http"
	"reflect"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/iautre/auth/internal/service"
	"github.com/iautre/auth/pkg/dto"
	"github.com/iautre/gowk"
)

// IdentityProviderHandler 是第三方登录方式的管理接口（仅管理员）。
type IdentityProviderHandler struct{}

func NewIdentityProviderHandler() *IdentityProviderHandler { return &IdentityProviderHandler{} }

// List 返回全部配置，密钥只回"是否已配置"。
func (h *IdentityProviderHandler) List(ctx *gin.Context) {
	var providerService service.IdentityProviderService
	list, err := providerService.List(ctx)
	if err != nil {
		respondError(ctx, http.StatusInternalServerError, err)
		return
	}
	respondList(ctx, list, int64(len(list)))
}

// Get 按 ID 读取单个第三方登录方式，用于 201 的 Location 指向可访问资源。
func (h *IdentityProviderHandler) Get(ctx *gin.Context) {
	id, ok := parseProviderID(ctx)
	if !ok {
		return
	}
	var providerService service.IdentityProviderService
	item, err := providerService.Get(ctx, id)
	if err != nil {
		writeProviderError(ctx, err)
		return
	}
	gowk.Response(ctx, http.StatusOK, item, nil)
}

// Create 新增第三方登录方式。
func (h *IdentityProviderHandler) Create(ctx *gin.Context) {
	var params dto.IdentityProviderParams
	// 只接受 JSON：与管理端其余写操作保持一致，避免同一 API 里有的能收表单有的不能。
	if err := ctx.ShouldBindJSON(&params); err != nil {
		respondInvalidBody(ctx)
		return
	}

	var providerService service.IdentityProviderService
	created, err := providerService.Create(ctx, &params)
	if err != nil {
		writeProviderError(ctx, err)
		return
	}
	respondCreated(ctx, created, apiLocation(ctx, "/identity-providers/"+strconv.FormatInt(created.ID, 10)))
}

// Update 局部修改第三方登录方式（PATCH）：未提供的字段保持原值，
// client_secret 留空表示不修改。
func (h *IdentityProviderHandler) Update(ctx *gin.Context) {
	id, ok := parseProviderID(ctx)
	if !ok {
		return
	}

	var params dto.IdentityProviderUpdateParams
	if err := ctx.ShouldBindJSON(&params); err != nil {
		respondInvalidBody(ctx)
		return
	}
	// 空 body 的 PATCH 是无意义的请求：其余 PATCH 端点（/users/me、/settings）
	// 都回 400，这里不能静默回 200 让调用方以为改成功了。
	if reflect.DeepEqual(params, dto.IdentityProviderUpdateParams{}) {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("没有要修改的字段"))
		return
	}

	var providerService service.IdentityProviderService
	updated, err := providerService.Update(ctx, id, &params)
	if err != nil {
		writeProviderError(ctx, err)
		return
	}
	gowk.Response(ctx, http.StatusOK, updated, nil)
}

// Delete 删除第三方登录方式。仍有用户绑定时会被拒绝。
func (h *IdentityProviderHandler) Delete(ctx *gin.Context) {
	id, ok := parseProviderID(ctx)
	if !ok {
		return
	}

	var providerService service.IdentityProviderService
	if err := providerService.Delete(ctx, id); err != nil {
		writeProviderError(ctx, err)
		return
	}
	respondNoContent(ctx)
}

func parseProviderID(ctx *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(ctx.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		respondError(ctx, http.StatusBadRequest, gowk.NewError("无效的 provider id"))
		return 0, false
	}
	return id, true
}

// writeProviderError 映射第三方登录方式管理接口的错误。
// 不存在必须是 404：此前落到 default 分支统一 500，把"查不到"报成服务故障。
func writeProviderError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrFederatedProviderNotFound):
		respondError(ctx, http.StatusNotFound, err)
	case errors.Is(err, service.ErrProviderNameTaken),
		errors.Is(err, service.ErrProviderInUse):
		respondError(ctx, http.StatusConflict, err)
	case errors.Is(err, service.ErrProviderNameInvalid),
		errors.Is(err, service.ErrProviderIssuerBad),
		errors.Is(err, service.ErrProviderSecretNeeded),
		errors.Is(err, service.ErrProviderLabelInvalid),
		errors.Is(err, service.ErrProviderClientIDInvalid):
		respondError(ctx, http.StatusBadRequest, err)
	default:
		if isBadRequestError(err) {
			respondError(ctx, http.StatusBadRequest, err)
			return
		}
		respondError(ctx, http.StatusInternalServerError, err)
	}
}
