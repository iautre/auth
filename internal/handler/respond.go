package handler

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iautre/gowk"
)

// 本文件补充 gowk.Response 覆盖不到的 REST 状态，并统一应用 API 的响应头。
// gowk.Response 只对 200 保留 data，传 201 会把 data 丢掉、当成错误体；
// 因此成功创建用 respondCreated 直接 ctx.JSON(201, gowk.Result(data))，
// 删除用 respondNoContent 写 204 空体。二者都保持与 200 相同的响应包络
// {success, code, message, data}，只是外层 HTTP 状态码不同。

// respondCreated 返回 201 Created，可选带 Location 指向新资源。
func respondCreated(ctx *gin.Context, data any, location string) {
	if location != "" {
		ctx.Header("Location", location)
	}
	ctx.JSON(http.StatusCreated, gowk.Result(data))
	ctx.Abort()
}

// respondAccepted 返回 202 Accepted：请求已受理并触发了副作用（如发信），
// 但没有生成一个可按地址访问的独立资源，因此不伪装成 201 Created。
func respondAccepted(ctx *gin.Context, data any) {
	ctx.JSON(http.StatusAccepted, gowk.Result(data))
	ctx.Abort()
}

// respondNoContent 返回 204，无响应体。
func respondNoContent(ctx *gin.Context) {
	ctx.Status(http.StatusNoContent)
	ctx.Abort()
}

// listResponse 是集合端点的统一表示。
//
// 所有列表都回 {items, total}，而不是有的回裸数组、有的回对象：裸数组没法在
// 不破坏兼容的前提下补总数、游标或聚合字段，客户端也得为每个端点写两套解析。
// total 为满足筛选条件的总数，items 为本次返回的切片。
type listResponse[T any] struct {
	Items []T   `json:"items"`
	Total int64 `json:"total"`
}

// respondList 返回集合资源。items 为空时必须序列化成 []，不能是 null——
// 客户端普遍直接 .map()，null 会炸。
func respondList[T any](ctx *gin.Context, items []T, total int64) {
	if items == nil {
		items = []T{}
	}
	gowk.Response(ctx, http.StatusOK, listResponse[T]{Items: items, Total: total}, nil)
}

// APIVersion 是应用 REST API 的版本前缀。定义在这里而不是页面文件：
// 它是 API 契约的一部分，Location 推导与路由注册都依赖它，只能有一份。
const APIVersion = "/api/v1"

// apiBasePath 从当前匹配到的路由推导实际挂载位置。宿主可以把整组 API 挂在
// /api/auth 这类前缀下，因此 Location 不能写死 /api/v1，必须按请求路由还原。
// 用 LastIndex 而不是 Index：宿主前缀自身也可能含 "/api/v1"，只有最后出现的
// 那一段才是 auth 自己的版本层。
func apiBasePath(ctx *gin.Context) string {
	full := ctx.FullPath()
	if index := strings.LastIndex(full, APIVersion); index >= 0 {
		return strings.TrimRight(full[:index], "/") + APIVersion
	}
	return APIVersion
}

// apiLocation 生成相对于同源根目录的 Location，参数写 API 内部的资源路径。
func apiLocation(ctx *gin.Context, path string) string {
	if path == "" {
		return ""
	}
	return strings.TrimRight(apiBasePath(ctx), "/") + "/" + strings.TrimLeft(path, "/")
}

// APIResponsePolicy 统一应用 API 的两类响应头：
//
//  1. Cache-Control: no-store —— 这些响应含个人数据与一次性凭据（token、新密钥），
//     不允许任何中间层缓存，否则共享代理可能把 A 用户的资料发给 B 用户。
//  2. 401 时补 WWW-Authenticate —— RFC 9110 §15.5.2 要求 401 告知客户端该用哪种
//     认证方案；缺这个头时不少客户端不会重试认证。
//
// 头必须在响应写出前设置，而 401 由 gowk 中间件直接写出，因此这里包一层
// ResponseWriter，在 WriteHeader(401) 的瞬间注入挑战头。
func APIResponsePolicy() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		ctx.Header("Cache-Control", "no-store")
		ctx.Writer = &challengeWriter{ResponseWriter: ctx.Writer}
		ctx.Next()
	}
}

type challengeWriter struct {
	gin.ResponseWriter
}

func (w *challengeWriter) WriteHeader(code int) {
	if code == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
	}
	w.ResponseWriter.WriteHeader(code)
}

// RequireLogin 是应用 API 的登录校验入口。
//
// gowk 的 CheckLogin 现在已统一成"code 与状态码一致 + 中文文案"的响应体，
// 因此这里不再自己判"有没有带凭据"：那段判断要和 gowk 支持的 Bearer /
// Basic / oidc_jwt cookie 三种来源逐一对齐，重复实现一次就会漏掉一种。
// 保留这个包装函数是为了让路由不直接依赖 gowk，将来换实现只改这一处。
func RequireLogin(ctx *gin.Context) {
	gowk.CheckLogin(ctx)
}
