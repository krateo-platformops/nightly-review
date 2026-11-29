package logging_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/krateo-platformops/nightly-review/internal/logging"
	"github.com/krateo-platformops/nightly-review/internal/tracing"
	"github.com/krateo-platformops/nightly-review/internal/tracing/tracingtest"
)

func line(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &m); err != nil {
		t.Fatalf("%v: %q", err, buf.String())
	}
	return m
}

// A record logged inside a span carries that span's ids; one logged outside any span, or with tracing
// off, is exactly what it was before (no trace_id key).
// MUTATION: dropping traceHandler from New fails the first half.
func TestARecordCarriesTheIdsOfTheSpanItIsLoggedIn(t *testing.T) {
	rec := tracingtest.Install(t)
	var buf bytes.Buffer
	log := logging.New(&buf)

	ctx, span := tracing.Start(context.Background(), "nightly-review.gather")
	log.InfoContext(ctx, "[run] in a span")
	span.End()
	m := line(t, &buf)
	if m["trace_id"] != span.SpanContext().TraceID().String() || m["span_id"] != span.SpanContext().SpanID().String() {
		t.Fatalf("record %v does not name span %s", m, span.SpanContext().SpanID())
	}
	if m["msg"] != "[run] in a span" {
		t.Errorf("the message changed: %v", m["msg"])
	}

	buf.Reset()
	log.InfoContext(context.Background(), "[run] outside")
	if m := line(t, &buf); m["trace_id"] != nil || m["span_id"] != nil {
		t.Errorf("a record outside any span carries ids: %v", m)
	}
	_ = rec
}

func TestTheRecordIsUnchangedWhileTracingIsOff(t *testing.T) {
	t.Setenv(tracing.EnvTracingEnabled, "false")
	var buf bytes.Buffer
	logging.New(&buf).InfoContext(context.Background(), "[run] x")
	m := line(t, &buf)
	if len(m) != 3 { // time, level, msg
		t.Fatalf("%v", m)
	}
}
