// Command relythra-notifier drains one explicitly configured delivery target.
package main

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Weiki886/relythra/internal/config"
	"github.com/Weiki886/relythra/internal/notify"
	"github.com/Weiki886/relythra/internal/security/secrets"
	"github.com/Weiki886/relythra/internal/store"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("notifier stopped", "reason", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	targets, err := notify.Targets(os.Getenv)
	if err != nil || len(targets) != 1 {
		return errors.New("configure exactly one notification target per process")
	}
	target := targets[0]
	bot, err := notify.NewBot(target.Channel, os.Getenv, secrets.NewResolver(nil, nil))
	if err != nil {
		return err
	}
	cfg, err := config.LoadAPI(os.Getenv)
	if err != nil {
		return errors.New("invalid notifier database configuration")
	}
	db, err := sql.Open("pgx", cfg.DatabaseURL.Reveal())
	if err != nil {
		return errors.New("open notifier database failed")
	}
	defer db.Close()
	repo := store.NewPostgres(db)
	interval := time.Second
	if target.Channel == notify.WeCom {
		interval = 3 * time.Second
	}
	timer := time.NewTicker(interval)
	defer timer.Stop()
	slog.Info("notification dispatcher ready", "channel", target.Channel)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if notify.Dispatch(ctx, repo, target, bot) != nil && ctx.Err() == nil {
				slog.Error("notification queue unavailable", "channel", target.Channel)
			}
		}
	}
}
