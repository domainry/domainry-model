package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/domainry/domainry-model/internal/httpapi"
	"github.com/domainry/domainry-model/internal/persistence"
	"github.com/domainry/domainry-model/internal/service"
	"github.com/domainry/domainry-model/internal/serviceauth"
)

const servicePort = "31940"

func main() {
	if err := run(); err != nil {
		slog.Error("domainry-model stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	dataDirectory := environment("DOMAINRY_MODEL_DATA_DIRECTORY", "data")
	store, err := persistence.Open(filepath.Join(dataDirectory, "model.db"))
	if err != nil {
		return err
	}
	defer store.Close()
	app, err := service.New(store)
	if err != nil {
		return err
	}
	auth, err := serviceauth.Load(environment("DOMAINRY_MODEL_CALLERS_FILE", "config/service-callers.json"))
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              net.JoinHostPort(environment("DOMAINRY_MODEL_BIND_HOST", "0.0.0.0"), servicePort),
		Handler:           httpapi.New(app, auth, store.Ping),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	shutdownContext, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-shutdownContext.Done()
		context, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(context)
	}()
	slog.Info("domainry-model listening", "address", server.Addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func environment(name, fallback string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	return value
}
