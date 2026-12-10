package service

import (
	"context"
	"strings"

	db2 "github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/pkg/constant"
	"github.com/iautre/gowk"
	"github.com/jackc/pgx/v5/pgtype"
)

// AdminUser 是用户管理列表的一行。
type AdminUser struct {
	ID       int64  `json:"id"`
	Email    string `json:"email"`
	Phone    string `json:"phone"`
	Nickname string `json:"nickname"`
	Group    string `json:"group"`
	Enabled  bool   `json:"enabled"`
	// 时间统一输出 RFC 3339 UTC 字符串，未登录过则留空。
	// 直接暴露 time.Time 会把零值序列化成 0001-01-01T00:00:00Z，
	// 调用方无法区分"从没登录过"和"时间解析错了"。
	// 时间统一 RFC 3339 UTC 字符串；从未登录过则省略字段（不返回零值）。
	LastLoginAt string `json:"last_login_at,omitempty"`
	Created     string `json:"created"`
}

// ListUsers 按关键词分页查询用户。关键词同时匹配邮箱、手机号、昵称。
func (u *UserService) ListUsers(ctx context.Context, query string, limit, offset int) ([]AdminUser, int64, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	pattern := "%" + strings.TrimSpace(query) + "%"

	queries := u.getQueries(ctx)
	if queries == nil {
		return nil, 0, gowk.NewError("database unavailable")
	}

	total, err := queries.CountUsersAdmin(ctx, pattern)
	if err != nil {
		return nil, 0, err
	}

	rows, err := queries.ListUsersAdmin(ctx, db2.ListUsersAdminParams{
		Email:  pgtype.Text{String: pattern, Valid: true},
		Group:  pgtype.Text{String: constant.USER_GROUP_DEFAULT, Valid: true},
		Limit:  int32(limit),
		Offset: int32(offset),
	})
	if err != nil {
		return nil, 0, err
	}

	users := make([]AdminUser, 0, len(rows))
	for _, row := range rows {
		users = append(users, AdminUser{
			ID:          row.ID,
			Email:       row.Email,
			Phone:       row.Phone,
			Nickname:    row.Nickname,
			Group:       row.Group.String,
			Enabled:     row.Enabled,
			LastLoginAt: formatTime(row.LastLoginAt),
			Created:     formatTime(row.Created),
		})
	}
	return users, total, nil
}

// UpdateUser 修改用户的启用状态与分组；传 nil 表示不改该项。
func (u *UserService) UpdateUser(ctx context.Context, id int64, enabled *bool, group *string) error {
	if id <= 0 {
		return gowk.NewError("invalid user ID")
	}
	if group != nil {
		normalized := strings.ToUpper(strings.TrimSpace(*group))
		if normalized != constant.USER_GROUP_ADMIN && normalized != constant.USER_GROUP_DEFAULT {
			return gowk.NewError("invalid group")
		}
		*group = normalized
	}

	queries := u.getQueries(ctx)
	if queries == nil {
		return gowk.NewError("database unavailable")
	}

	affected := int64(0)
	if enabled != nil {
		n, err := queries.UpdateUserEnabled(ctx, db2.UpdateUserEnabledParams{ID: id, Enabled: *enabled})
		if err != nil {
			return err
		}
		affected += n
	}
	if group != nil {
		n, err := queries.UpdateUserGroup(ctx, db2.UpdateUserGroupParams{
			ID:    id,
			Group: pgtype.Text{String: *group, Valid: true},
		})
		if err != nil {
			return err
		}
		affected += n
	}
	if affected == 0 {
		return ErrUserNotFound
	}
	return nil
}
