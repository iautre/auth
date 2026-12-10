package service

import (
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5"
)

// isNoRows 判定"查询没有命中任何行"。
//
// 两种驱动返回的是不同类型：pgx 回 pgx.ErrNoRows，database/sql（SQLite）回
// sql.ErrNoRows。只判其中一种，另一种后端就会把"没查到"当成真实故障：
// 轻则 500，重则走错业务分支（例如验证码登录把"用户不存在"当成查询失败，
// 永远走不到自动注册）。
//
// 所有空结果判断都必须走这里，不要再直接 errors.Is(err, pgx.ErrNoRows)。
// 唯一约束冲突另有 isUniqueViolation（account.go），它已经覆盖两种驱动。
func isNoRows(err error) bool {
	return errors.Is(err, pgx.ErrNoRows) || errors.Is(err, sql.ErrNoRows)
}

// IsNotFound 是 isNoRows 的导出形式。装配层（pkg/authhttp）和 handler 都要判
// 同一个条件，各自写一遍 errors.Is 迟早会漏掉一种驱动，因此统一转调这里。
func IsNotFound(err error) bool {
	return isNoRows(err)
}
