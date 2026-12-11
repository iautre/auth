package service

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/iautre/auth/internal/db"
	"github.com/iautre/gowk"
	"github.com/jackc/pgx/v5/pgtype"
)

// access token 的编码格式。opaque 是 RFC 6749 §1.4 允许的最简形态（对客户端不透明，
// 每次校验回源）；jwt 按 RFC 9068 签发自包含令牌，资源服务器可离线验签。
const (
	// AccessTokenFormatEnv 选择签发格式：jwt（缺省）| opaque。
	// 保留 opaque 是为了灰度与回滚：切回后新签发的 token 回到随机串，
	// 已签发的 JWT 在过期前仍被 ValidateAccessToken 接受。
	AccessTokenFormatEnv = "OAUTH2_ACCESS_TOKEN_FORMAT"

	accessTokenFormatJWT    = "jwt"
	accessTokenFormatOpaque = "opaque"
)

const (
	// AccessTokenJWTType 是 RFC 9068 §2.1 强制的 header typ。
	// 它同时是「资源服务器该不该接受这枚 token」的判据：ID Token 的 typ 是 JWT，
	// 两者共用 JWKS 时靠这个值区分。
	AccessTokenJWTType = "at+jwt"

	// jwkPurposeIDToken / jwkPurposeAccessToken 区分两把签名密钥。
	jwkPurposeIDToken     = "id_token"
	jwkPurposeAccessToken = "access_token"
)

// TokenTypeAccessToken 是 RFC 8693 §3 的 token 类型标识，用于 token exchange
// 的 subject_token_type 与响应里的 issued_token_type。
const TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

// GrantTypeTokenExchange 是 RFC 8693 §2.1 定义的授予类型。
const GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

// errNotJWT 表示「这串东西不是 JWT」，不是「JWT 无效」。
// 校验侧据此决定回落到按原文查库（兼容存量 opaque token），而不是直接拒绝。
var errNotJWT = errors.New("token is not a jwt")

// accessTokenClaims 是 access token 的有效载荷。字段名按 RFC 9068 §2.2。
type accessTokenClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	ClientID string `json:"client_id"`
	Jti      string `json:"jti"`
	Scope    string `json:"scope"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// accessTokenFormat 返回当前配置的签发格式。非法值按 jwt 处理——静默退回
// opaque 会让资源服务器（EMQX）拿不到 JWT 而集体掉线，是更难排查的故障。
func accessTokenFormat() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(AccessTokenFormatEnv))) {
	case "", accessTokenFormatJWT:
		return accessTokenFormatJWT
	case accessTokenFormatOpaque:
		return accessTokenFormatOpaque
	default:
		return accessTokenFormatJWT
	}
}

// jwtACLEntry 是 EMQX 6.x JWT 认证器 acl_claim_name 指向的规则格式。
// 认证器返回的 ACL 直接参与授权，不依赖 acl.conf / 内置数据库，因此规则随
// token 走、由签名保护、随 token 过期——EMQX 侧不需要为任何设备单独配规则。
type jwtACLEntry struct {
	Permission string `json:"permission"` // allow | deny
	Action     string `json:"action"`     // publish | subscribe | all
	Topic      string `json:"topic"`
}

// mqttTokenExtras 是机器身份签发 MQTT token 时的附加信息。
// 只带 device_id：ACL 规则由 mqttACL 按 client 身份在代码里推导，不额外存字段。
type mqttTokenExtras struct {
	deviceID string
}

// mqttClientAttrs 把 client 登记的设备标识映射成 EMQX 客户端属性。
// device_id 为空表示该 client 不用于 MQTT 授权，不写这个 claim。
func mqttClientAttrs(deviceID string) map[string]string {
	if deviceID == "" {
		return nil
	}
	return map[string]string{"device_id": deviceID}
}

// mqttACL 按 client 身份推导 MQTT 权限。角色由 client_id 决定，设备范围由
// device_id 决定，两者都已在 client 表里，不引入额外字段。
//
// console 是服务端，需要收集所有设备的数据，给通配读取权限；规则放它前面是因为
// 服务端 client 没有 device_id，不能落在下面的空值检查之后。
func mqttACL(clientID, deviceID string) []jwtACLEntry {
	switch {
	case clientID == "console":
		return []jwtACLEntry{
			{Permission: "allow", Action: "all", Topic: "device/+/#"},
			{Permission: "allow", Action: "all", Topic: "pi/+/metrics"},
			{Permission: "allow", Action: "all", Topic: "sms/+/#"},
		}
	case deviceID == "":
		return nil
	case clientID == "pi-reporter" || strings.HasPrefix(clientID, "pi-"):
		return []jwtACLEntry{
			{Permission: "allow", Action: "publish", Topic: "pi/" + deviceID + "/metrics"},
		}
	case clientID == "sms-agent" || strings.HasPrefix(clientID, "sms-"):
		return []jwtACLEntry{
			{Permission: "allow", Action: "subscribe", Topic: "sms/+/collector/cmd"},
			{Permission: "allow", Action: "subscribe", Topic: "device/" + deviceID + "/cmd/#"},
			{Permission: "allow", Action: "publish", Topic: "device/" + deviceID + "/event/#"},
		}
	default:
		return nil
	}
}

// signAccessToken 签一枚 RS256 JWT。
//
// sub 的取值：有用户时是用户 id，机器身份（client_credentials）时是 client_id。
// aud 是 RFC 8707 的资源标识；为空则不写该 claim——此时 token 未绑定资源，
// 需要 aud 的资源服务器会拒收，这是预期行为而不是缺陷。
//
// clientAttrs 写进 client_attrs claim（EMQX 6.x 的客户端属性），acl 写进 acl claim
// （认证器返回的授权规则）；两者为空则不写对应 claim。
func (o *OAuth2Service) signAccessToken(ctx context.Context, clientID string, userID int64, scope, audience, jti string, clientAttrs map[string]string, acl []jwtACLEntry, issuedAt, expires time.Time) (string, error) {
	key, kid, err := DefaultOIDCService().getRSAPrivateKey(ctx, jwkPurposeAccessToken)
	if err != nil {
		return "", err
	}

	subject := clientID
	if userID > 0 {
		subject = strconv.FormatInt(userID, 10)
	}

	payload := map[string]interface{}{
		"iss":       gowk.BaseURL(),
		"sub":       subject,
		"client_id": clientID,
		"jti":       jti,
		"iat":       issuedAt.Unix(),
		"exp":       expires.Unix(),
	}
	if audience != "" {
		payload["aud"] = audience
	}
	if scope != "" {
		payload["scope"] = scope
	}
	if len(clientAttrs) > 0 {
		payload["client_attrs"] = clientAttrs
	}
	if len(acl) > 0 {
		payload["acl"] = acl
	}
	return signJWT(key, kid, AccessTokenJWTType, payload)
}

// verifyAccessTokenJWT 验签并校验标准 claim。
//
// 返回 errNotJWT 表示输入不是 JWT（三段式且 header 可解析），调用方应回落查库；
// 其余错误都表示「这是一枚 JWT，但不该被接受」。
func (o *OAuth2Service) verifyAccessTokenJWT(ctx context.Context, raw string) (*accessTokenClaims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errNotJWT
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errNotJWT
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, errNotJWT
	}

	// 只接受 RS256：none / HS256 这类降级尝试在这里就被拦掉（RFC 9068 §2.1、§5）。
	if header.Alg != "RS256" {
		return nil, invalidGrant("unsupported access token signing algorithm")
	}
	if !strings.EqualFold(header.Typ, AccessTokenJWTType) {
		return nil, invalidGrant("token is not an access token")
	}
	if header.Kid == "" {
		return nil, invalidGrant("access token is missing kid")
	}

	jwk, err := o.getQueries(ctx).GetOIDCJwk(ctx, header.Kid)
	if err != nil {
		return nil, invalidGrant("unknown signing key")
	}
	pub, err := rsaPublicKeyFromJWK(jwk.N, jwk.E)
	if err != nil {
		return nil, invalidGrant("malformed signing key")
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, invalidGrant("malformed access token signature")
	}
	hashed := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hashed[:], signature); err != nil {
		return nil, invalidGrant("invalid access token signature")
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, invalidGrant("malformed access token payload")
	}
	var claims accessTokenClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, invalidGrant("malformed access token payload")
	}
	if claims.Issuer != gowk.BaseURL() {
		return nil, invalidGrant("unexpected token issuer")
	}
	if claims.Expires == 0 || time.Now().Unix() >= claims.Expires {
		return nil, invalidGrant("access token expired")
	}
	if claims.Jti == "" || claims.ClientID == "" {
		return nil, invalidGrant("access token is missing required claims")
	}
	return &claims, nil
}

// lookupAccessToken 按 token 语义回源到数据库：
// JWT 走 jti（token 原文不参与索引），opaque 走原文。
func (o *OAuth2Service) lookupAccessToken(ctx context.Context, accessToken string) (db.AuthOauth2Token, error) {
	claims, err := o.verifyAccessTokenJWT(ctx, accessToken)
	if err == nil {
		return o.getQueries(ctx).GetOAuth2TokenByJti(ctx, pgtype.Text{String: claims.Jti, Valid: true})
	}
	if !errors.Is(err, errNotJWT) {
		return db.AuthOauth2Token{}, err
	}
	return o.getQueries(ctx).GetOAuth2Token(ctx, accessToken)
}

// signJWT 用给定私钥按 RS256 签一枚 JWT。
// typ 由调用方决定：ID Token 是 "JWT"，access token 是 "at+jwt"（RFC 9068 §2.1）。
func signJWT(key *rsa.PrivateKey, kid, typ string, payload map[string]interface{}) (string, error) {
	header := map[string]interface{}{
		"alg": "RS256",
		"typ": typ,
		"kid": kid,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal jwt payload: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	hashed := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hashed[:])
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// rsaPublicKeyFromJWK 从 JWK 的 n / e（base64url 无填充）还原公钥。
func rsaPublicKeyFromJWK(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, err
	}
	exponent := new(big.Int).SetBytes(eBytes)
	if !exponent.IsInt64() {
		return nil, errors.New("exponent out of range")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(exponent.Int64())}, nil
}
