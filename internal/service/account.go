package service

import (
	"context"
	"errors"
	"net/mail"
	"strings"

	db2 "github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/pkg/dto"
	"github.com/iautre/gowk"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// 资料更新相关的可判别错误：HTTP 层据此返回 409 / 404，
// 而不是把冲突和"用户不存在"都笼统当成 400 参数错误。
var (
	ErrProfileConflict = errors.New("手机号或邮箱已被其他账号使用")
	ErrUserNotFound    = errors.New("用户不存在")
)

// UpdateProfile 局部更新用户资料（PATCH 语义）。
//
// 未携带的字段沿用库内当前值；显式传空字符串表示清空手机号 / 邮箱。
// 昵称是展示必需项，不接受清空。校验全部前置，非法输入不会触达数据库。
func (u *UserService) UpdateProfile(ctx context.Context, userID int64, params dto.ProfileUpdateParams) (db2.AuthUser, error) {
	if userID <= 0 {
		return db2.AuthUser{}, gowk.NewError("invalid user ID")
	}
	if params.Phone == nil && params.Email == nil && params.Nickname == nil {
		return db2.AuthUser{}, gowk.NewError("没有要修改的字段")
	}

	phone, err := normalizePhonePatch(params.Phone)
	if err != nil {
		return db2.AuthUser{}, err
	}
	email, err := normalizeEmailPatch(params.Email)
	if err != nil {
		return db2.AuthUser{}, err
	}
	nickname, err := normalizeNicknamePatch(params.Nickname)
	if err != nil {
		return db2.AuthUser{}, err
	}

	// 合并需要旧值：未提供的字段保持原值，因此先读当前记录。
	current, err := u.GetById(ctx, userID)
	if err != nil {
		return db2.AuthUser{}, ErrUserNotFound
	}
	if !phone.set {
		phone.value = current.Phone.String
	}
	if !email.set {
		email.value = current.Email.String
	}
	if !nickname.set {
		nickname.value = current.Nickname.String
	}

	rows, err := u.getQueries(ctx).UpdateUserProfile(ctx, db2.UpdateUserProfileParams{
		ID:       userID,
		Phone:    pgtype.Text{String: phone.value, Valid: phone.value != ""},
		Email:    pgtype.Text{String: email.value, Valid: email.value != ""},
		Nickname: pgtype.Text{String: nickname.value, Valid: true},
	})
	if err != nil {
		if isUniqueViolation(err) {
			return db2.AuthUser{}, ErrProfileConflict
		}
		return db2.AuthUser{}, err
	}
	if rows != 1 {
		return db2.AuthUser{}, ErrUserNotFound
	}
	return u.GetById(ctx, userID)
}

// patchField 表示一个 PATCH 字段：set 为 false 时沿用旧值，为 true 时以 value 覆盖。
type patchField struct {
	set   bool
	value string
}

func normalizePhonePatch(raw *string) (patchField, error) {
	if raw == nil {
		return patchField{}, nil
	}
	phone := strings.TrimSpace(*raw)
	if phone == "" {
		return patchField{set: true}, nil
	}
	if !isValidPhone(phone) {
		return patchField{}, gowk.NewError("手机号格式不正确")
	}
	return patchField{set: true, value: phone}, nil
}

func normalizeEmailPatch(raw *string) (patchField, error) {
	if raw == nil {
		return patchField{}, nil
	}
	email := strings.ToLower(strings.TrimSpace(*raw))
	if email == "" {
		return patchField{set: true}, nil
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || len(email) > 254 {
		return patchField{}, gowk.NewError("邮箱格式不正确")
	}
	return patchField{set: true, value: email}, nil
}

func normalizeNicknamePatch(raw *string) (patchField, error) {
	if raw == nil {
		return patchField{}, nil
	}
	nickname := strings.TrimSpace(*raw)
	if nickname == "" || len([]rune(nickname)) > 50 {
		return patchField{}, gowk.NewError("昵称需要填写且不能超过 50 个字符")
	}
	return patchField{set: true, value: nickname}, nil
}

// isUniqueViolation 判断唯一约束冲突。PostgreSQL 走 SQLSTATE 23505，
// SQLite（modernc）只在错误文本里给出约束信息。
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "constraint failed")
}
