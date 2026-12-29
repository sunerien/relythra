package demo

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Weiki886/relythra/internal/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

//go:embed queries/stock.sql queries/delay.sql
var queryFiles embed.FS

type staticQuery struct {
	statement   string
	fingerprint string
}

func embeddedQuery(path string) staticQuery {
	data, err := queryFiles.ReadFile(path)
	if err != nil {
		// Both paths are required at compile time by go:embed.
		panic(err)
	}
	statement := string(data)
	digest := sha256.Sum256([]byte("internal/demo/" + path + "\n" + statement))
	return staticQuery{statement: statement, fingerprint: fmt.Sprintf("%x", digest)}
}

var (
	stockQuery = embeddedQuery("queries/stock.sql")
	delayQuery = embeddedQuery("queries/delay.sql")
)

type postgresStock struct {
	db    *sql.DB
	waits *waitObserver
}

func (s postgresStock) Stock(ctx context.Context) (int, error) {
	var q int
	err := s.db.QueryRowContext(ctx, stockQuery.statement).Scan(&q)
	return q, err
}
func (s postgresStock) SlowQuery(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, delayQuery.statement)
	return err
}

func openPostgresStock(url string) (postgresStock, error) {
	config, err := pgx.ParseConfig(url)
	if err != nil {
		return postgresStock{}, errors.New("invalid demo database config")
	}
	// The observer has its own untraced connection. It cannot queue behind
	// the blocked inventory calls or increment their pool wait counter.
	observer := &waitObserver{db: stdlib.OpenDB(*config)}
	observer.db.SetMaxOpenConns(1)
	observer.db.SetConnMaxIdleTime(30 * time.Second)
	config.Tracer = observer
	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	return postgresStock{db: db, waits: observer}, nil
}

func (s postgresStock) close() {
	s.db.Close()
	s.waits.db.Close()
}

// Run is shared process wiring; service identity is fixed by each binary.
func Run(service string) error {
	container, err := os.Hostname()
	if err != nil {
		return errors.New("read container identity failed")
	}
	cfg := Config{Service: service, Project: "relythra-demo", Environment: "demo", Release: os.Getenv("DEMO_RELEASE"), Host: os.Getenv("DEMO_HOST_ID"), Container: container, InventoryURL: os.Getenv("DEMO_INVENTORY_URL"), EnableFaults: os.Getenv("DEMO_ENABLE_FAULTS") == "true", MemoryGrowthEnabled: os.Getenv("DEMO_MEMORY_GROWTH_ENABLED") == "true"}
	cfg.StockTimeout = os.Getenv("DEMO_STOCK_TIMEOUT")
	cfg.ObserveWorkingSet = os.Getenv("DEMO_OBSERVE_WORKING_SET") == "true"
	logfile, err := NewRotatingLog("/var/log/demo/"+service+".log", 4*1024*1024)
	if err != nil {
		return errors.New("open demo log failed")
	}
	defer logfile.Close()
	logger := slog.New(slog.NewJSONHandler(io.MultiWriter(os.Stdout, logfile), nil))
	var stock StockStore
	if service == "inventory" {
		dbCfg, err := config.LoadAPI(os.Getenv)
		if err != nil {
			return errors.New("invalid demo database config")
		}
		pg, err := openPostgresStock(dbCfg.DatabaseURL.Reveal())
		if err != nil {
			return errors.New("open demo database failed")
		}
		defer pg.close()
		stock = pg
	}
	handler, err := NewHandler(cfg, stock, nil, logger)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: ":8080", Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 1)
	go func() { errs <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("demo HTTP server failed")
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return server.Shutdown(shutdown)
}
