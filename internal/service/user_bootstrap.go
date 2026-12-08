package service

import (
	"context"

	db2 "github.com/iautre/auth/internal/db"
	"github.com/iautre/auth/internal/store"
	"github.com/iautre/auth/pkg/constant"
	"github.com/jackc/pgx/v5/pgtype"
)

// bootstrapAdminLockKey 是「首个管理员」判定用的咨询锁编号，取值来自 "auth_adm"，
// 只在本项目内使用，避免与其他业务的自增锁编号相撞。
const bootstrapAdminLockKey = int64(0x61757468_5F61646D)

// createUserWithBootstrapAdmin 建号，并在系统还没有任何管理员时把新账号提为管理员。
//
// 首次部署（或管理员被全部删除后）没有任何途径创建管理员：注册入口建出来的账号
// 都是 DEFAULT，而配置第三方 provider、管理 OAuth2 client 都要求管理员，会形成死锁。
// 这里让第一个出现的账号直接拿到 ADMIN，独立部署与作为库嵌入共用同一段逻辑。
//
// 判定放在事务里：两个请求同时首建时，若各自读到「无管理员」就会双双提权，
// 因此 PostgreSQL 侧额外加咨询锁串行化；SQLite 侧写事务本身排他，无需再加。
func createUserWithBootstrapAdmin(ctx context.Context, params db2.CreateUserParams) (db2.AuthUser, error) {
	var user db2.AuthUser
	err := store.WithTx(ctx, func(queries *store.Queries) error {
		if err := queries.AdvisoryLock(ctx, bootstrapAdminLockKey); err != nil {
			return err
		}
		hasAdmin, err := queries.HasAdminUser(ctx)
		if err != nil {
			return err
		}
		if !hasAdmin {
			params.Group = pgtype.Text{String: constant.USER_GROUP_ADMIN, Valid: true}
		}
		user, err = queries.CreateUser(ctx, params)
		if err != nil {
			return friendlyUniqueViolation(err)
		}
		return nil
	})
	if err != nil {
		return db2.AuthUser{}, err
	}
	return user, nil
}
