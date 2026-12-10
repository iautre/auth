package service

import (
	"encoding/json"

	db2 "github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/pkg/dto"
)

// buildOAuth2ClientResponse 把 db 实体转换为对外 DTO（默认隐藏 secret）。
//
// 该转换依赖 internal/db，刻意放在 service 包内而非 pkg/dto：
// 使 pkg/dto 保持为纯数据结构、不依赖 internal/db，从而能被第三方
// 直接 import，而不会牵连进服务端的 internal/db。
func buildOAuth2ClientResponse(client db2.AuthOauth2Client) *dto.OAuth2ClientResponse {
	return buildOAuth2ClientResponseWithSecret(client, false)
}

func buildOAuth2ClientResponseWithSecret(client db2.AuthOauth2Client, includeSecret bool) *dto.OAuth2ClientResponse {
	secret := ""
	if includeSecret {
		secret = client.Secret
	}
	return &dto.OAuth2ClientResponse{
		ID:              client.ID,
		Name:            client.Name,
		Secret:          secret,
		RedirectURIs:    decodeStringList(client.RedirectUris),
		Scopes:          decodeStringList(client.Scopes),
		GrantTypes:      decodeStringList(client.GrantTypes),
		AccessTokenTTL:  client.AccessTokenTtl,
		RefreshTokenTTL: client.RefreshTokenTtl,
		Enabled:         client.Enabled,
		Created:         formatTime(client.Created),
		Updated:         formatTime(client.Updated),
	}
}

// decodeStringList 把库里存的 JSON 数组文本还原成切片。
//
// 历史上这些列直接以字符串塞进响应，客户端拿到的是 "[\"https://…\"]" 这种
// 二次编码文本。现在统一解码成数组：请求传数组、响应回数组，往返对称。
// 空串与非法 JSON 都退化成空切片而不是 null，客户端不必再判空。
func decodeStringList(raw string) []string {
	if raw == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}
