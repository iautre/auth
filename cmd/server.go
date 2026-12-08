package cmd

import (
	"log"

	"github.com/iautre/auth/internal/config"
	"github.com/iautre/auth/pkg/authhttp"
	"github.com/iautre/gowk"
)

func Run() {
	// 端口由 gowk 直接从 HTTP_SERVER_ADDR 环境变量读取（默认值见 Dockerfile ENV），
	// 此处无需再读取或设置。
	r := gowk.New()

	// Auth 的用户、OTP、passkey、OAuth2 client 与签名私钥都落在数据库里，没有数据库无法服务。
	// 具体后端由 gowk 按 DATABASE_DRIVER / DATABASE_DSN 决定：配置了 DSN 走 PostgreSQL，
	// 未配置则回落到 SQLite（默认 ./data/sqlite.db）。
	if !gowk.HasDatabase() {
		log.Fatalf("auth 需要数据库：请配置 DATABASE_DSN（PostgreSQL）或设置 SQLITE_PATH（SQLite），"+
			"当前驱动为 %s", gowk.DatabaseDriver())
	}

	// 独立部署：业务 API + OAuth2/OIDC 协议端点 + 第三方 OIDC 登录 + 内置页面。
	// 登录页地址按 {APIPrefix}/login 推导，协议端点与 /federated/* 固定在根路径。
	authhttp.Setup(r, authhttp.SetupOptions{
		APIPrefix:  config.AuthAPIPrefix(),
		MCPPath:    "/mcp",
		OAuth:      true,
		Federated:  config.FederatedEnabled(),
		DeviceFlow: config.DeviceFlowEnabled(),
		Pages:      true,
	})

	// /health 由 gowk.New() 统一注册（存活探测），此处不再重复。
	gowk.RunHTTP(r)
}
