package tracing_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/krateo-platformops/nightly-review/internal/tracing"
)

// A CronJob exits right after its last span, and the batch processor holds spans for five seconds. The
// ShutdownFunc Setup returns must therefore deliver them: with it called, the collector has the batch
// before it returns; without it, nothing has arrived.
// MUTATION: Setup returning a no-op shutdown fails the second half.
func TestShutdownDeliversTheSpansTheBatcherStillHolds(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		posts.Add(1)
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(srv.Close)
	t.Setenv(tracing.EnvTracingEnabled, "true")
	t.Setenv(tracing.EnvOTLPEndpoint, srv.URL)
	t.Setenv(tracing.EnvOTLPTracesEndpoint, "")
	prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	t.Cleanup(func() { otel.SetTracerProvider(prevTP); otel.SetTextMapPropagator(prevProp) })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	shutdown, err := tracing.Setup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, span := tracing.Start(ctx, "nightly-review.run")
	span.End()
	time.Sleep(200 * time.Millisecond) // far inside the 5s batch timeout
	if n := posts.Load(); n != 0 {
		t.Fatalf("the collector had %d posts before shutdown: the batcher is not holding spans, so this test proves nothing", n)
	}
	if err := shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if n := posts.Load(); n != 1 {
		t.Fatalf("the collector had %d posts after shutdown, want 1", n)
	}
}

func TestTheResourceNamesTheServiceTheReleaseAndTheJob(t *testing.T) {
	t.Setenv(tracing.EnvServiceName, "")
	t.Setenv(tracing.EnvServiceVersion, "1.2.3")
	t.Setenv(tracing.EnvJobName, "nightly-review-29000000")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
	got := map[string]string{}
	for _, a := range tracing.Resource(context.Background()).Attributes() {
		got[string(a.Key)] = a.Value.Emit()
	}
	if got["service.name"] != "nightly-review" || got["service.version"] != "1.2.3" || got["k8s.job.name"] != "nightly-review-29000000" {
		t.Fatalf("%v", got)
	}
	t.Setenv(tracing.EnvServiceName, "custom")
	for _, a := range tracing.Resource(context.Background()).Attributes() {
		if a.Key == "service.name" && a.Value.Emit() != "custom" {
			t.Errorf("OTEL_SERVICE_NAME does not win: %s", a.Value.Emit())
		}
	}
}
