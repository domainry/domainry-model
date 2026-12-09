package settlementworker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	domain "github.com/domainry/praxis-llm-gateway/internal/domain/modelgateway"
	handlers "github.com/domainry/praxis-llm-gateway/internal/handlers/modelgateway"
)

func TestWorkerDrainsFullBatchesBeforeIdleWait(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dispatches := 0
	var waits []time.Duration
	worker := testWorker(
		func(context.Context) (handlers.SettlementDispatchResult, error) {
			dispatches++
			if dispatches == 1 {
				return handlers.SettlementDispatchResult{Claimed: 10, Settled: 10}, nil
			}
			return handlers.SettlementDispatchResult{Claimed: 2, Settled: 2}, nil
		},
		func(_ context.Context, delay time.Duration) error {
			waits = append(waits, delay)
			cancel()
			return context.Canceled
		},
	)
	if err := worker.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if dispatches != 2 || !reflect.DeepEqual(waits, []time.Duration{time.Second}) {
		t.Fatalf("dispatches=%d waits=%v", dispatches, waits)
	}
}

func TestWorkerRetriesDispatchFailureWithBoundedBackoff(t *testing.T) {
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dispatches := 0
	var waits []time.Duration
	worker := testWorker(
		func(context.Context) (handlers.SettlementDispatchResult, error) {
			dispatches++
			if dispatches == 1 {
				return handlers.SettlementDispatchResult{}, errors.New("Authorization: Bearer must-not-leak")
			}
			return handlers.SettlementDispatchResult{}, nil
		},
		func(_ context.Context, delay time.Duration) error {
			waits = append(waits, delay)
			if len(waits) == 2 {
				cancel()
				return context.Canceled
			}
			return nil
		},
	)
	if err := worker.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if dispatches != 2 || !reflect.DeepEqual(waits, []time.Duration{5 * time.Second, time.Second}) {
		t.Fatalf("dispatches=%d waits=%v", dispatches, waits)
	}
	if strings.Contains(logs.String(), "Bearer") || strings.Contains(logs.String(), "must-not-leak") {
		t.Fatalf("raw dispatch error leaked to logs: %s", logs.String())
	}
}

func TestWorkerRejectsInvalidConfigurationAndStopsCleanly(t *testing.T) {
	config := validConfig()
	config.ErrorBackoff = 0
	if _, err := New(&queueStub{}, &settlerStub{}, clockStub{}, config); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("invalid config error=%v", err)
	}
	worker := testWorker(
		func(context.Context) (handlers.SettlementDispatchResult, error) {
			t.Fatal("dispatch called after cancellation")
			return handlers.SettlementDispatchResult{}, nil
		},
		waitFor,
	)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := worker.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func testWorker(dispatch dispatchFunction, wait waitFunction) *Worker {
	return &Worker{dispatch: dispatch, wait: wait, config: validConfig()}
}

func validConfig() Config {
	return Config{
		Dispatch: handlers.SettlementDispatchConfig{
			WorkerID: "worker-a", Lease: time.Minute, Limit: 10,
			RetryBase: 2 * time.Second, MaxRetryDelay: time.Minute,
		},
		PollInterval: time.Second,
		ErrorBackoff: 5 * time.Second,
	}
}

type queueStub struct{}

func (*queueStub) ClaimSettlements(context.Context, string, time.Time, time.Duration, int) ([]domain.SettlementEnvelope, error) {
	return nil, nil
}

func (*queueStub) MarkSettlementSettled(context.Context, string, string, string, time.Time) error {
	return nil
}

func (*queueStub) MarkSettlementRetry(context.Context, string, string, string, string, time.Time, time.Time) error {
	return nil
}

func (*queueStub) MarkSettlementFailed(context.Context, string, string, string, string, time.Time) error {
	return nil
}

type settlerStub struct{}

func (*settlerStub) Settle(context.Context, domain.SettlementEvidence) error { return nil }

type clockStub struct{}

func (clockStub) Now() time.Time { return time.Now().UTC() }
