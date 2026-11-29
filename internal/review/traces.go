package review

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/krateo-platformops/nightly-review/internal/autopilot"
	"github.com/krateo-platformops/nightly-review/internal/evidence"
	"github.com/krateo-platformops/nightly-review/internal/py"
	"github.com/krateo-platformops/nightly-review/internal/targets"
	"github.com/krateo-platformops/nightly-review/internal/tracing"
)

// THE RUN IS ONE TRACE.
//
//	nightly-review.run                         the root: one per CronJob run
//	  <kube> GET/PATCH/POST                    the pre-gather reads and writes (in-progress check, create, mirror)
//	  nightly-review.gather                    a step: one child per source
//	    nightly-review.source.<name>           clickhouse, kagent-sessions, kubernetes, incidents, compositions, sync-stall
//	      nightly-review.clickhouse.query      one per configured query
//	        clickhouse POST                    the HTTP call
//	      nightly-review.db.query              one per kagent Postgres read
//	      kube GET                             one per apiserver read
//	  nightly-review.analyse                   a step: one model call per agent
//	    nightly-review.model.call
//	      <gateway host> POST                  the A2A call through the agent gateway
//	  nightly-review.ask                       the main review's model call
//	  nightly-review.validate
//	  nightly-review.publish                   a zero-length span when the run is a dry run (Skipped)
//	  nightly-review.record
//
// ATTRIBUTES ARE NAMES, COUNTS AND IDS. Never a prompt, a reply, a proposal's text, a credential, an
// Authorization header, a SQL statement, a user, or an error's text (which can quote any of them): a
// failure is a span status of Error with no description, and the run's own record carries the reason.

// setupTracing is tracing.Setup. A variable so a test can install an in-memory pipeline in its place.
var setupTracing = tracing.Setup

// flushTimeout bounds the export on the way out: a collector that does not answer must not hold a
// finished review's Job past its end.
const flushTimeout = 10 * time.Second

var (
	exitMu    sync.Mutex
	exitTrace func(code int) // ends the root span and flushes; set while a run is in flight
)

// startTrace sets up the pipeline (a no-op unless tracing is enabled), wraps the HTTP clients the run
// dials with, and opens the root span. finish(code) ends the root span, flushes the exporter, and
// restores the clients. It is safe to call from a SIGTERM handler's goroutine as well as from Main:
// the first call does the work.
func startTrace(ctx context.Context) (context.Context, func(code int)) {
	shutdown, err := setupTracing(ctx)
	if err != nil {
		// Tracing is a convenience: a collector that cannot be configured must not stop the review.
		logLine(ctx, fmt.Sprintf("[run] tracing is off: the exporter could not be set up: %s", py.ExcString(err)))
		shutdown = func(context.Context) error { return nil }
	}
	restore := instrumentClients()
	ctx, root := tracing.Start(ctx, "nightly-review.run",
		trace.WithAttributes(
			attribute.Int("nightly_review.window_hours", WindowHours),
			attribute.Bool("nightly_review.dry_run", DryRun),
			attribute.String("k8s.job.name", JobName)))

	var once sync.Once
	finish := func(code int) {
		once.Do(func() {
			root.SetAttributes(attribute.Int("nightly_review.exit_code", code))
			if code != 0 {
				root.SetStatus(codes.Error, "")
			}
			root.End()
			// A fresh context: the run's may be cancelled, and the spans are all that is left of it.
			fctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
			defer cancel()
			if err := shutdown(fctx); err != nil {
				logLine(ctx, fmt.Sprintf("[run] could not flush the trace: %s", py.ExcString(err)))
			}
			restore()
			exitMu.Lock()
			exitTrace = nil
			exitMu.Unlock()
		})
	}
	exitMu.Lock()
	exitTrace = finish
	exitMu.Unlock()
	return ctx, finish
}

// abandonTrace ends and flushes the run's trace for a process about to exit without returning to Main
// (the SIGTERM path). A no-op when no run is in flight.
func abandonTrace(code int) {
	exitMu.Lock()
	f := exitTrace
	exitMu.Unlock()
	if f != nil {
		f(code)
	}
}

// instrumentClients puts a client span on every HTTP client the run dials with, when tracing is on, and
// returns the function that puts the transports back.
//
//   - ClickHouse and the model gateway are in-cluster: they get traceparent.
//   - GitHub's API (the target check) is not: it gets a client span and no trace header.
//
// The apiserver client is wrapped where it is built (kube.InCluster); Postgres has no HTTP and is
// spanned in package pg.
func instrumentClients() (restore func()) {
	if !tracing.Enabled() {
		return func() {}
	}
	type wrapped struct {
		c  *http.Client
		rt http.RoundTripper
	}
	var saved []wrapped
	for _, w := range []struct {
		c     *http.Client
		label string
	}{
		{evidence.HTTPClient, "clickhouse"},
		{targets.HTTPClient, "github"},
		{autopilot.HTTPClient, ""}, // the authn exchange and the A2A stream: named by host
	} {
		saved = append(saved, wrapped{w.c, w.c.Transport})
		w.c.Transport = tracing.WrapTransport(w.c.Transport, w.label)
	}
	return func() {
		for _, s := range saved {
			s.c.Transport = s.rt
		}
	}
}

// sourceSpan opens the span of one evidence source under ctx. end records the source's stats on it —
// whether it answered, and how many rows — and closes it. A source that did not answer is an Error span
// with no description: the stats' error text is on the run, not on the trace.
func sourceSpan(ctx context.Context, name string) (context.Context, func(stats map[string]any)) {
	ctx, span := tracing.Start(ctx, "nightly-review.source."+name,
		trace.WithAttributes(attribute.String("nightly_review.source", name)))
	return ctx, func(stats map[string]any) {
		ok := py.Truthy(stats["ok"])
		span.SetAttributes(attribute.Bool("nightly_review.source.ok", ok))
		if n, isInt := py.AsInt(stats["returned"]); isInt {
			span.SetAttributes(attribute.Int64("nightly_review.source.returned", n))
		}
		if !ok {
			span.SetStatus(codes.Error, "")
		}
		span.End()
	}
}
