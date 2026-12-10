package service

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/iautre/auth/internal/store"
)

// 过期数据清理间隔。授权码 10 分钟过期、access/refresh token 数小时到数十天，
// 每 10 分钟扫一遍足够，代价是三条带索引的 DELETE。
const defaultCleanupInterval = 10 * time.Minute

// 首次清理的延迟。StartCleanup 在路由挂载阶段被调用，而 gowk 的建池与迁移
// 发生在随后的 RunHTTP 里：立即清理会撞上"表还没建好"，在每次冷启动时打出
// 一条 no such table 的 WARN。等一小段时间再清，语义不变，也不会误报。
const defaultCleanupInitialDelay = 30 * time.Second

var cleanupOnce sync.Once

// StartCleanup 启动后台清理，重复调用只生效一次。
// 数据库是授权码与令牌的真相源（缓存层不影响写入），因此无论是否启用缓存都需要清理。
func StartCleanup() {
	cleanupOnce.Do(func() {
		go func() {
			// 启动后先清一次历史积压，但要等迁移完成；之后按固定间隔执行。
			initial := time.NewTimer(defaultCleanupInitialDelay)
			defer initial.Stop()
			ticker := time.NewTicker(defaultCleanupInterval)
			defer ticker.Stop()
			for {
				select {
				case <-initial.C:
					cleanupOnceNow()
				case <-ticker.C:
					cleanupOnceNow()
				}
			}
		}()
	})
}

func cleanupOnceNow() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	runCleanup(ctx)
}

func runCleanup(ctx context.Context) {
	queries := store.From(ctx)
	if queries == nil {
		return
	}

	if err := queries.CleanupExpiredAuthorizationCodes(ctx); err != nil {
		slog.WarnContext(ctx, "cleanup expired authorization codes failed", "err", err)
	}
	if err := queries.CleanupExpiredTokens(ctx); err != nil {
		slog.WarnContext(ctx, "cleanup expired access tokens failed", "err", err)
	}
	if err := queries.CleanupExpiredRefreshTokens(ctx); err != nil {
		slog.WarnContext(ctx, "cleanup expired refresh tokens failed", "err", err)
	}
	if err := queries.CleanupExpiredDeviceCodes(ctx); err != nil {
		slog.WarnContext(ctx, "cleanup expired device codes failed", "err", err)
	}
}
