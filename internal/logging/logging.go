// Package logging is the service's one logger: log/slog, JSON lines on stdout, where the Python service
// printed. Each message is the exact line the Python service printed ("[run] …", "[publish] …"), so
// anything that searched the old logs still finds the same text, now inside a structured record.
//
// LOG <-> TRACE. Every call takes a context.Context, and the handler adds trace_id and span_id to a record
// whose context carries a valid span, the field names provider-runtime's OTel handler writes for
// alert-provider. A record logged outside a span, and every record when tracing is off, is byte for byte
// what it was before. (provider-runtime is not a dependency of this module, so the few lines that do this
// are here.)
package logging

import (
	"context"
	"io"
	"log/slog"
	"os"

	"go.opentelemetry.io/otel/trace"
)

// Default is the logger every package writes through.
var Default = New(os.Stdout)

// New returns a JSON logger writing to w.
func New(w io.Writer) *slog.Logger {
	return slog.New(traceHandler{slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})})
}

// traceHandler adds the ids of the span in the record's context.
type traceHandler struct{ slog.Handler }

func (h traceHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return traceHandler{h.Handler.WithAttrs(a)}
}
func (h traceHandler) WithGroup(n string) slog.Handler { return traceHandler{h.Handler.WithGroup(n)} }

// Printf logs one line at info level.
func Print(ctx context.Context, msg string) { Default.InfoContext(ctx, msg) }
