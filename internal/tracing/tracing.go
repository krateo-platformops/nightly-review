// Package tracing wires nightly-review's OpenTelemetry trace pipeline. It follows the platform contract
// snowplow, access-review and alert-provider use:
//
//	OTEL_ENABLED                        master switch                 (default false)
//	OTEL_TRACING_ENABLED                gates tracing (default: the value of OTEL_ENABLED)
//	OTEL_EXPORTER_OTLP_ENDPOINT         the collector's OTLP/HTTP base URL, e.g. http://<node>:4318
//	OTEL_EXPORTER_OTLP_TRACES_ENDPOINT  the traces URL, used as-is; wins over the base URL
//	OTEL_SERVICE_NAME                   service.name                  (default nightly-review)
//	OTEL_RESOURCE_ATTRIBUTES            resource attributes; win over the ones below (OTel spec)
//	SERVICE_VERSION                     service.version               (the chart sets the image tag)
//	JOB_NAME                            k8s.job.name                  (the Job this pod belongs to)
//	OTEL_TRACES_SAMPLER(_ARG)           the sampler, read by the SDK itself
//
// GATING. Setup is a no-op unless tracing resolves to enabled. When it is off nothing is registered: the
// global TracerProvider stays the no-op default, Start returns spans with no SpanContext, and
// WrapTransport returns its argument unchanged, so the off path is the pre-OTel binary.
//
// A CRONJOB MUST FLUSH BEFORE IT EXITS. The batch processor holds spans for up to five seconds, and this
// process lives for minutes and then exits; Setup returns the ShutdownFunc that flushes them, and the
// run calls it on every path out, the SIGTERM path included.
//
// WHAT IS NEVER RECORDED. No header, body, prompt, completion, token or error text is set as an
// attribute or event: the spans carry names, counts and ids. The exporter strips the query string of
// every URL attribute (redact.go), and the transport injects traceparent only toward in-cluster hosts
// (transport.go).
package tracing

import (
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	// EnvEnabled is the master OTel switch. Default false.
	EnvEnabled = "OTEL_ENABLED"
	// EnvTracingEnabled gates the trace pipeline. Unset, it takes the value of EnvEnabled.
	EnvTracingEnabled = "OTEL_TRACING_ENABLED"
	// EnvOTLPEndpoint is the collector's OTLP/HTTP base URL. The traces path is appended
	// (tracesEndpointURL).
	EnvOTLPEndpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"
	// EnvOTLPTracesEndpoint is the traces-specific OTLP/HTTP URL. When set it wins over EnvOTLPEndpoint
	// and is used as-is (OTel spec: a per-signal endpoint URL is not modified).
	EnvOTLPTracesEndpoint = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	// EnvServiceName overrides service.name.
	EnvServiceName = "OTEL_SERVICE_NAME"
	// EnvServiceVersion is service.version; the chart sets it to the image tag.
	EnvServiceVersion = "SERVICE_VERSION"
	// EnvJobName is the Job this pod belongs to.
	EnvJobName = "JOB_NAME"

	// DefaultServiceName is service.name when OTEL_SERVICE_NAME is unset.
	DefaultServiceName = "nightly-review"

	// tracesPath is the OTLP/HTTP traces path (OTLP spec, "OTLP/HTTP Request").
	tracesPath = "/v1/traces"
	// scope is the instrumentation scope of every span this module starts.
	scope = "github.com/krateo-platformops/nightly-review"
)

// ShutdownFunc flushes and stops the trace pipeline. It is never nil.
type ShutdownFunc func(context.Context) error

func envBool(name string, def bool) bool {
	v, ok := os.LookupEnv(name)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return b
}

// Enabled reports whether tracing resolves to enabled: OTEL_TRACING_ENABLED, defaulting to OTEL_ENABLED,
// defaulting to false.
func Enabled() bool {
	return envBool(EnvTracingEnabled, envBool(EnvEnabled, false))
}

// Setup registers the OTLP/HTTP trace pipeline, with the W3C TraceContext and Baggage propagators, when
// tracing is enabled (Register). When it is not, it registers nothing and returns a no-op ShutdownFunc.
//
// No sampler is installed: the SDK reads OTEL_TRACES_SAMPLER and OTEL_TRACES_SAMPLER_ARG, which the
// chart sets.
func Setup(ctx context.Context) (ShutdownFunc, error) {
	noop := func(context.Context) error { return nil }
	if !Enabled() {
		return noop, nil
	}
	var opts []otlptracehttp.Option
	if ep, ok := tracesEndpointURL(); ok {
		opts = append(opts, otlptracehttp.WithEndpointURL(ep))
	}
	exp, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return noop, err
	}
	tp := NewTracerProvider(exp, sdktrace.WithResource(Resource(ctx)))
	Register(tp)
	return tp.Shutdown, nil
}

// Resource is the resource of every span: service.name, service.version when SERVICE_VERSION is set, and
// k8s.job.name when JOB_NAME is. OTEL_RESOURCE_ATTRIBUTES and OTEL_SERVICE_NAME win, as the OTel spec
// has them.
func Resource(ctx context.Context) *resource.Resource {
	name := DefaultServiceName
	if v := os.Getenv(EnvServiceName); v != "" {
		name = v
	}
	attrs := []attribute.KeyValue{semconv.ServiceName(name)}
	if v := os.Getenv(EnvServiceVersion); v != "" {
		attrs = append(attrs, semconv.ServiceVersion(v))
	}
	if v := os.Getenv(EnvJobName); v != "" {
		attrs = append(attrs, semconv.K8SJobName(v))
	}
	res, err := resource.New(ctx, resource.WithAttributes(attrs...), resource.WithFromEnv())
	if err != nil && res == nil { // a partial resource with a merge error is kept
		res = resource.Default()
	}
	return res
}

// Register makes tp the trace pipeline of the whole process: the OTel global, with the W3C propagators.
func Register(tp *sdktrace.TracerProvider) {
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(Propagator())
}

// Propagator is the composite W3C TraceContext + Baggage propagator Setup installs.
func Propagator() propagation.TextMapPropagator {
	return propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{})
}

// NewTracerProvider is the one constructor of a TracerProvider in this module: a batcher (5s) over exp
// wrapped in the redacting exporter, so no span leaves the process with a URL query in it. Setup passes
// the OTLP exporter; tests pass an in-memory one and exercise the same pipeline.
func NewTracerProvider(exp sdktrace.SpanExporter, opts ...sdktrace.TracerProviderOption) *sdktrace.TracerProvider {
	return sdktrace.NewTracerProvider(append([]sdktrace.TracerProviderOption{
		sdktrace.WithBatcher(redactingExporter{exp}, sdktrace.WithBatchTimeout(5*time.Second)),
	}, opts...)...)
}

// tracesEndpointURL is the URL the exporter posts to, and whether one is configured at all (if not,
// Setup passes no option and the exporter keeps its own default).
//
// OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, when set, is returned verbatim. Without this branch the
// WithEndpointURL option built from the generic variable would override it, since exporter options take
// precedence over the environment, and the generic variable would win against the OTel spec. Otherwise
// OTEL_EXPORTER_OTLP_ENDPOINT goes through endpointURL.
func tracesEndpointURL() (string, bool) {
	if ep := os.Getenv(EnvOTLPTracesEndpoint); ep != "" {
		return ep, true
	}
	if ep := os.Getenv(EnvOTLPEndpoint); ep != "" {
		return endpointURL(ep), true
	}
	return "", false
}

// endpointURL is the traces URL for the generic OTLP base endpoint. WithEndpointURL takes its URL
// literally (since otlptracehttp v1.45.0 an empty path posts to "/", which the collector answers 404),
// so an empty or "/" path gets /v1/traces, as the OTLP spec appends it to the generic endpoint. A
// non-root path is kept: it already names the signal.
func endpointURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = tracesPath
	}
	return u.String()
}

// Tracer is the module's tracer, resolved from the global provider on every call, so it follows a
// provider registered after the caller was built.
func Tracer() trace.Tracer {
	return otel.Tracer(scope)
}

// Start opens a span named name on ctx.
func Start(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span) {
	return Tracer().Start(ctx, name, opts...)
}
