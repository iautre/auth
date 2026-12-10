# Auth

用 Go 写的 OIDC 授权服务器，同时可以作为库被其他 Go 服务直接引用。登录方式有邮箱验证码（无密码）、Passkey、TOTP 验证器，以及第三方 OIDC 联邦登录（Google / GitLab / Keycloak 等）。因为对外就是标准 OAuth2/OIDC，它也可以直接给 MCP 客户端当授权服务器用。

同一套表结构、同一套类型支持两种形态：

- **独立部署**：跑起来就是一个完整的登录站点，带内置登录页和账号中心。
- **当包用**：`authhttp.Setup()` 挂到宿主的 gin 引擎上，宿主复用它的登录能力和鉴权中间件。

## 独立部署

支持 PostgreSQL 与 SQLite。默认未配置 `DATABASE_DSN` 时使用 SQLite，库文件在 `./data/sqlite.db`；配置了 DSN 或显式设 `DATABASE_DRIVER=postgres` 时走 PostgreSQL。`DATABASE_ENABLED=false` 会让进程拒绝启动——这个项目所有数据都依赖数据库。

```bash
make build && ./bin/server   # 环境变量从 shell 继承
make deploy                  # 构建 linux/amd64 镜像 → 推 cnb → 服务器拉取重启
```

`make deploy` 需要 `.env` 里的 `DEPLOY_HOST`（`user@host`）；Makefile 会自动 include 同目录的 `.env`。服务器上敏感项（`AUTH_ENCRYPTION_KEY`、`AUTH_SMTP_*`）走 `--env-file /app/docker/auth/auth.env` 注入，不走命令行——`docker --env-file` 逐行读取、不做变量展开，密码里的 `$` 等字符能原样保留。

表结构由进程启动时自动迁移，不需要手工执行 SQL。第一个注册的账号会自动成为管理员（库内没有管理员时提权，靠 advisory lock 保证并发安全），所以**部署完先把自己的账号注册掉**，否则任何先来的人都会拿到管理员。

内置页面（挂在 `AUTH_API_PREFIX` 下，默认根路径）：

| 路径 | 用途 |
| --- | --- |
| `/login` | 登录页（邮箱验证码 / Passkey） |
| `/account` | 账号中心：已绑定的第三方身份、OTP、Passkey 凭据 |
| `/admin/providers` | 第三方登录方式管理，仅管理员 |

## 生成代码

双后端各自有一套 sqlc 配置，改完 `sql/queries*` 后要分别生成：

```bash
sqlc generate -f sqlc.yaml          # PostgreSQL -> internal/db
sqlc generate -f sqlc.sqlite.yaml   # SQLite     -> internal/dbsqlite
```

SQLite 那份生成完会多出一条误加的 `"github.com/jackc/pgtype"` 导入（sqlc 对
`overrides` 里的 `pgtype.*` 会同时写两个包），它在本项目里没有依赖、也不被使用，
生成后删掉这一行即可，否则编译会报 `no required module provides package`。

写 SQLite 查询时注意：**不要对时间列套 `COALESCE`**。`COALESCE` 会让驱动丢掉列上
声明的 `DATETIME` 类型，返回值退化成一个字符串，而 `pgtype.Timestamptz` 只认
RFC 3339，扫描阶段就会报 `invalid PostgreSQL date/time value`。可空时间列直接选原列，
空值由 Go 侧的 `Valid` 判断处理。

## 当包引用

```go
import (
    "github.com/iautre/auth/pkg/authctx"
    "github.com/iautre/auth/pkg/authhttp"
    "github.com/iautre/gowk"
)

r := gowk.New()

module := authhttp.Setup(r, authhttp.SetupOptions{
    APIPrefix: "/auth",   // 业务 API 前缀，空表示根路径
    OAuth:     true,      // 挂 OAuth2/OIDC 协议端点（固定根路径）
    Federated: true,      // 挂第三方 OIDC 登录（固定根路径 /federated/...）
    MCPPath:   "/mcp",    // 挂 Auth 自带的 MCP 端点，空表示关闭
    // ProtectedResourcePath 只发布元数据、不注册端点。宿主自己实现 /mcp 时
    // 设它并留空 MCPPath，再给宿主路由挂 authhttp.MCPAuth("/mcp")。
    DeviceFlow: true,     // 挂 RFC 8628 设备授权端点（CLI / SSH / 容器 / 对话里的 agent）
    Pages:     true,      // 挂内置登录页与账号中心
})

// 宿主自己的业务路由复用 Auth 的中间件
r.GET("/api/orders", module.CheckLogin, module.UserAuth, func(c *gin.Context) {
    user := authctx.ContextUser(c) // Id / Nickname / Group
    c.JSON(200, gin.H{"owner": user.Nickname, "admin": user.IsAdmin()})
})

gowk.RunHTTP(r)
```

`Module` 提供三个中间件：`CheckLogin` 只验 token 并把登录 ID 写进上下文，不查库；`UserAuth` 在其上按 ID 查出用户对象（`authctx.ContextUser` 才能取到值）；`CheckAdmin` 要求管理员组。

宿主想自己实现 `/mcp`、只借用 Auth 的鉴权与元数据时：

```go
module := authhttp.Setup(r, authhttp.SetupOptions{
    OAuth:                 true,
    ProtectedResourcePath: "/mcp", // 只发布元数据，不注册端点
})

r.POST("/mcp", authhttp.MCPAuth("/mcp"), myMCPHandler) // OAuth token 或浏览器会话双认
```

`authhttp.MCPAuth(resourcePath)` 与 Auth 内置 MCP 端点用的是同一份实现：先认 `Authorization: Bearer` 的 OAuth2 access token，再回落浏览器会话，都不成立时回 401 并在 `WWW-Authenticate` 里给出元数据地址。

需要在进程内校验 token（而不是绕一趟 `/oidc/userinfo`）：

```go
info, err := authhttp.ValidateAccessToken(ctx, token)                 // 只验有效性
info, err = authhttp.ValidateAccessTokenFor(ctx, token, "https://host.example/mcp") // 同时要求 audience 匹配
// info.UserID / ClientID / Scope / Audience / Expires
// 错误用 errors.Is 判 authhttp.ErrAccessTokenInvalid / ErrAccessTokenAudience
```

两种校验都不发 HTTP 请求，直接查库（走 token 缓存时连库都不查）。前提是宿主已通过 `gowk` 初始化 PostgreSQL。`audience` 传空、或 token 本身没绑定资源时不做匹配，避免把不支持 RFC 8707 的客户端一并拒掉。

### 设备授权（RFC 8628）

给没有浏览器、没有回调地址的客户端（CLI、SSH 里、容器、CI、对话里的 agent）用。开启 `DeviceFlow` 后多出三个协议端点和一个确认页：

- `POST /oauth2/device_authorization`：客户端凭 `client_id`（public，无 secret）或 `client_secret` 认证，返回 `device_code`、`user_code`、`verification_uri_complete`、`expires_in`、`interval`。
- `POST /oauth2/device_poll`：客户端拿 `device_code` 轮询，直到 `status=approved`。
- `POST /oauth2/token`：`grant_type=urn:ietf:params:oauth:grant-type:device_code`，换 access / refresh token。
- `GET/POST /device?user_code=...`：面向真人的确认页，展示客户端名、申请的 scope、大号的 `user_code`，给「允许 / 拒绝」。

安全模型：`device_code` 只存 sha256，明文不落库；`user_code` 是 8 位免混淆短码（`XXXX-XXXX`），页面大号展示让用户核对；确认靠原子 `UPDATE ... WHERE status='pending'` 保证只生效一次；换 token 时 `approved -> consumed` 也是原子的，一个 `device_code` 只能换出一套 token。

确认页四种失效情况——已用、已拒、过期、码不存在——对外都是同一句「链接已失效」，不泄露「谁在请求什么」。未登录打开确认页会先跳登录页，登录后回跳。轮询限速：低于 3 秒的连续轮询回 `slow_down`。

三个容易踩的点：

1. **迁移只会在 `gowk.Run` / `RunHTTP` / `RunGRPC` 里执行。** 自己 `r.Run()` 启动的话表永远不会建，接口会一路报错。
2. **协议端点固定在根路径**，不跟 `APIPrefix` 走。`/oauth2/*`、`/.well-known/*`、`/oidc/*`、`/federated/*` 都是约定俗成的路径，挪到前缀下面会让 issuer 和 discovery 语义变乱。
3. **`BASE_URL` 必须和客户端配置的 Issuer 完全一致**（含协议、端口，不带尾斜杠），否则 ID Token 的 `iss` 校验必然失败。

接入完成后，客户端侧可以用 `pkg/oidcclient` 省掉协议细节：

```go
client, _ := oidcclient.New(ctx, oidcclient.Config{
    Issuer: "https://auth.example.com", ClientID: "console",
    ClientSecret: "...", RedirectURL: "https://console.example.com/auth/callback",
})
authURL, verifier := client.AuthCodeURL(state, oidcclient.AuthURLOptions{})
// 回调里：
token, _ := client.Exchange(ctx, code, verifier)
info, _ := client.UserInfo(ctx, token.AccessToken)
```

## 端点

业务 API（挂在 `APIPrefix`（独立部署时为 `AUTH_API_PREFIX`）下的 `/api/v1`，资源型 REST）：
路径均为复数资源名 + 标准 HTTP 方法，请求体只接受 `application/json`。状态码按 RFC 9110 语义区分：

- **201 Created**：确实新建了可寻址资源，并带 `Location`（按实际挂载前缀生成，能 GET 回该资源）。
  登录/注册签发的是会话，`Location` 指向 `/sessions/current`（token 本身不进 URL）。
- **200 OK**：读取、局部更新、以及"命令式动作结果"（一次性密钥、停用后的资源表示）。
- **202 Accepted**：已产生副作用（发验证码）但没有独立资源。
- **204 No Content**：删除/退出成功，无响应体。
- **400 Bad Request**：请求体或参数不合法。
- **401 Unauthorized**：没有凭据、凭据无效、或凭据对应的用户已不存在；响应带
  `WWW-Authenticate: Bearer realm="api"`。
- **403 Forbidden**：已认证但无权执行（非管理员、跨站写操作、修改自己的账号）。
- **404 Not Found**：路径里的资源不存在（含 OTP/Passkey 绑定流程已过期）。
- **409 Conflict**：目标已被占用、或当前状态不允许该操作（如解绑最后一种登录方式）。
- **429 Too Many Requests**：验证码发送过于频繁或超出当日上限，`Retry-After` 给出最短等待秒数。
- **500 Internal Server Error**：服务端故障。响应只给通用文案，不返回 SQL/驱动/校验器原文。
- **局部更新一律 PATCH**；请求体字段用指针/可选类型表达「未提供即不改」。

响应包络统一为 `{success, code, message, data}`：成功时 `code=0`、`success=true`；
失败时 `code` 等于 HTTP 状态码、`success=false`，`message` 是可直接展示的中文提示。
集合端点统一回 `{"items": [...], "total": N}`（空集合是 `[]` 而不是 `null`）；
`total` 是满足筛选条件的总数，`/users` 额外支持 `limit`/`offset` 分页。
所有应用 API 响应都带 `Cache-Control: no-store`——里面可能含个人数据与一次性凭据。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/sessions` | 创建会话：body 带 `account`+`code` 走 TOTP，带 `target`+`code` 走邮箱验证码（不存在时按 `AUTH_AUTO_REGISTER` 建号）；201 + `Location: /sessions/current`，token 只在 body 里 |
| GET | `/sessions/current` | 读回当前会话（`user_id`/`created_at`/`expires_at`，不含 token） |
| DELETE | `/sessions/current` | 退出并清会话（204） |
| POST | `/verification-codes` | 发送邮箱验证码（202，无独立资源） |
| POST | `/registrations` | 邮箱验证码注册（注册即登录，201 + Location `/users/me`） |
| GET | `/users/me` | 当前用户信息（含 `has_passkey`） |
| PATCH | `/users/me` | 修改昵称/手机号/邮箱：只传要改的字段；手机号邮箱冲突回 409 |
| GET/DELETE | `/users/me/identities[/:provider]` | 已绑定的第三方身份，可解绑（204） |
| GET | `/users/me/passkey-credentials` | 凭据列表 |
| POST | `/users/me/passkey-enrollments` | 发起注册流程，返回 `id` 与 WebAuthn 选项（200） |
| POST | `/users/me/passkey-enrollments/:id/confirm` | 提交 attestation 完成注册（201 + Location 指向新凭据，该地址可 GET） |
| GET/PATCH/DELETE | `/users/me/passkey-credentials/:id` | 单个读取 / 改名（PATCH）/ 删除（204） |
| POST | `/passkey-authentications` | 生成认证挑战（200，返回挑战参数） |
| POST | `/passkey-authentications/:id/verify` | 提交断言完成登录（201 + `Location: /sessions/current`，失败回 401） |
| GET | `/users/me/otp-credentials` | TOTP 凭据列表 |
| POST | `/users/me/otp-enrollments` | 发起 OTP 绑定，返回 `id`（后续 confirm 用）、密钥与二维码地址（200） |
| POST | `/users/me/otp-enrollments/:id/confirm` | 提交 6 位口令完成绑定（201 + Location 指向新凭据，该地址可 GET；流程失效回 404） |
| GET/DELETE | `/users/me/otp-credentials/:id` | 单个读取 / 删除（204） |
| GET/PATCH | `/settings` | 系统设置读写（管理员） |
| GET | `/users`、`/users/:id` | 用户列表 / 单个用户（管理员） |
| PATCH | `/users/:id` | 局部更新指定用户（管理员） |
| POST | `/users/:id/otp-credential-resets` | 重置指定用户 OTP，回传一次性新密钥（管理员，200） |
| GET/POST | `/identity-providers` | 第三方登录方式列表 / 新增（201 + Location） |
| GET/PATCH/DELETE | `/identity-providers/:id` | 单个读取 / 局部更新 / 删除（204） |
| GET/POST | `/oauth-clients` | OAuth2 客户端列表 / 新增（201 + Location） |
| GET/PATCH/DELETE | `/oauth-clients/:id` | 单个读取 / 局部更新 / 停用（软删除保留审计，DELETE 回 200 + `enabled:false` 的表示，而不是 204——记录仍在，回 204 无法与真删除区分） |
| POST | `/oauth-clients/:id/secret-rotations` | 轮换密钥，回传一次性新 secret（200） |
| GET | `/federated-providers` | 可用的第三方登录方式（公开） |

以下为协议端点，**不在** `/api/v1` 前缀下，路径由规范或外部系统固定：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/mqtt/auth` | EMQX 认证回调（挂在 `APIPrefix` 下，但不属于版本化应用 API） |

OAuth2 / OIDC：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | discovery |
| GET | `/.well-known/oauth-protected-resource[/mcp]` | RFC 9728 保护资源元数据 |
| GET | `/oidc/jwks` | 签名公钥 |
| GET | `/oidc/userinfo` | 用户信息（需 Bearer） |
| GET | `/oauth2/authorize` | 授权端点；未同意过的客户端先渲染确认页 |
| POST | `/oauth2/authorize` | 确认页提交（允许 / 拒绝） |
| POST | `/oauth2/token` | 授权码、刷新、client_credentials |
| POST | `/oauth2/register` | RFC 7591 动态客户端注册 |
| POST | `/oauth2/revoke` | RFC 7009 撤销 |
| POST | `/oauth2/introspect` | RFC 7662 内省 |
| GET | `/oauth2/end_session` | OIDC 登出 |

联邦登录：`GET /federated/:provider/login`、`GET /federated/:provider/callback` 固定在根路径（回调地址要提前在对方平台登记）；公开的可选 provider 列表是应用 API `GET /api/v1/federated-providers`。

## 环境变量

| 变量 | 必需性 | 说明 |
| --- | --- | --- |
| `DATABASE_DRIVER` | 可选 | `postgres` / `sqlite` / `none`；未设置时按 `DATABASE_DSN` 是否为空自动选择 |
| `DATABASE_DSN` | PostgreSQL 必需 | PostgreSQL 连接串；与 `DATABASE_DRIVER=postgres` 二选一即可确定后端 |
| `SQLITE_PATH` | 仅 SQLite | SQLite 文件路径，默认 `./data/sqlite.db` |
| `SQLITE_READ_CONNS` | 仅 SQLite | 读池连接数，默认 8；SQLite 单写者，读并发由这里控制 |
| `DATABASE_ENABLED` | 可选 | 默认 `true`；设为 `false` 时禁用数据库，auth 会拒绝启动 |
| `BASE_URL` | 必需 | 对外访问地址，OIDC issuer 基准 |
| `AUTH_ENCRYPTION_KEY` | 生产必需 | 32 字节（base64 或 hex），加密第三方 provider 的 secret。`BASE_URL` 是 http 时可不配，会降级明文存储并告警 |
| `HTTP_SERVER_ADDR` | 可选 | 默认 `:8087` |
| `AUTH_API_PREFIX` | 可选 | 业务 API 前缀，默认根路径 |
| `AUTH_AUTO_REGISTER` | 可选 | 默认 `true`：验证码登录时账号不存在自动建号 |
| `AUTH_FEDERATED_ENABLED` | 可选 | 默认 `true`，关闭后不挂 `/federated/*` |
| `AUTH_SMTP_ADDR` | 发验证码必需 | `host:port`。465 端口走隐式 TLS，其余端口走 STARTTLS |
| `AUTH_SMTP_USERNAME` / `AUTH_SMTP_PASSWORD` / `AUTH_SMTP_FROM` | 同上 | SMTP 凭据与发件人 |
| `PASSKEY_RP_ID` | 用 Passkey 必需 | 域名，不带协议和端口 |
| `PASSKEY_ORIGINS` | 用 Passkey 必需 | 允许的源，逗号分隔 |
| `PASSKEY_RP_DISPLAY_NAME` | 可选 | 认证器里显示的名字 |
| `OTP_ISSUER` | 可选 | TOTP 显示的发证方 |
| `REDIS_ADDR` | 可选 | `OAUTH2_TOKEN_CACHE=redis` 时必需 |
| `REDIS_DB` / `REDIS_PASSWORD` | 可选 | Redis 库序号（默认 0）与密码 |
| `OAUTH2_TOKEN_CACHE` | 可选 | 设为 `redis` 启用 token 只读缓存；配了但连不上会直接启动失败，不静默退化 |
| `EMQX_AUTH_KEY` / `EMQX_DEVICE_CREDENTIALS` | 仅 MQTT | EMQX 回调签名密钥、常驻设备静态凭据（`clientid:secret`，逗号分隔） |
| `DEPLOY_HOST` | 仅 `make deploy` | `user@host` |

## 接入第三方 MCP 客户端

MCP 客户端是用户机器上的独立进程，没有浏览器 cookie，也不知道授权服务器在哪，所以整条链靠一次 401 自举：

1. 客户端直接请求 `/mcp`，被拒。401 的 `WWW-Authenticate` 里带 `resource_metadata` 地址，指向 `/.well-known/oauth-protected-resource/mcp`。
2. 读元数据拿到授权服务器地址，再读 `/.well-known/openid-configuration`，发现 `registration_endpoint` 后自行注册（`POST /oauth2/register`），拿到 `client_id`——动态注册只接受 public client，不下发 secret，安全性由 PKCE 提供。
3. 拉起浏览器走授权码 + PKCE S256，换到 token 后每次请求带 `Authorization: Bearer ...`。

`/mcp` 上的工具目前只有三个：`auth_oidc_discovery`、`auth_oidc_jwks`、`auth_user_info`。都是只读的，前两个本来就是公开信息。

**浏览器端客户端**：`/oauth2/token`、`/oauth2/register`、`/oidc/userinfo` 已开放 CORS（含 `OPTIONS` 预检），跑在页面里的 MCP 客户端可以跨域换 token。这三个端点只认 `Authorization` 头和 client 认证、不读 cookie，所以回的是 `Access-Control-Allow-Origin: *` 而不是回显 Origin。

**资源绑定（RFC 8707）**：授权请求与 token 请求都可以带 `resource` 参数，签发的 token 会把该值写进 `audience`，刷新时继承。`ValidateAccessTokenFor` 传入期望资源即可拒绝跨服务使用。不带 `resource` 的客户端拿到的 token 没有 audience，校验方按「未绑定」放行——这是为了兼容不支持该扩展的客户端，想强制隔离就不要对这类 token 开口子。

## 安全须知

- **动态注册是开放的**，任何人都能注册一个 public client。但这不等于能拿到你的身份——第一次授权会弹确认页，写明是哪个客户端在申请访问；允许后按 client 记 30 天 cookie，之后同一客户端不再打扰，拒绝则带 `access_denied` 回跳。
- **第三方 provider 的 secret 加密存库**（AES-256-GCM，`enc:v1:` 前缀）。没配 `AUTH_ENCRYPTION_KEY` 而 `BASE_URL` 不是 http 时进程拒绝启动，避免生产环境静默存明文。
- **动态注册的 `redirect_uri`** 只允许 https，或回环地址上的 http（原生客户端端口随机，所以不限端口），禁止 fragment 和 userinfo。
- **`/mcp` 的鉴权顺序**是先 OAuth2 access token、再回落浏览器会话。`client_credentials` 签出的 token（`user_id=0`）会被直接拒——MCP 授权必须落到具体用户。
