package review

// The run as a trace: the root and step spans and their parents, what a span may carry, where traceparent
// goes, the ids on log records, and that the spans leave the process on every way out of it.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"syscall"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/krateo-platformops/nightly-review/internal/autopilot"
	"github.com/krateo-platformops/nightly-review/internal/evidence"
	"github.com/krateo-platformops/nightly-review/internal/failures"
	"github.com/krateo-platformops/nightly-review/internal/fake"
	"github.com/krateo-platformops/nightly-review/internal/logging"
	"github.com/krateo-platformops/nightly-review/internal/py"
	"github.com/krateo-platformops/nightly-review/internal/synchealth"
	"github.com/krateo-platformops/nightly-review/internal/targets"
	"github.com/krateo-platformops/nightly-review/internal/tracing"
	"github.com/krateo-platformops/nightly-review/internal/tracing/tracingtest"
)

// installTracing turns tracing on with an in-memory exporter behind the production pipeline, and makes
// Main's setup hand back that pipeline's shutdown, as Setup hands back the OTLP one's.
func installTracing(t *testing.T) *tracingtest.Recorder {
	t.Helper()
	rec := tracingtest.Install(t)
	set(t, &setupTracing, func(context.Context) (tracing.ShutdownFunc, error) { return rec.Provider().Shutdown, nil })
	return rec
}

func byName(spans tracetest.SpanStubs, name string) []tracetest.SpanStub {
	var out []tracetest.SpanStub
	for _, s := range spans {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

func the(t *testing.T, spans tracetest.SpanStubs, name string) tracetest.SpanStub {
	t.Helper()
	got := byName(spans, name)
	if len(got) != 1 {
		t.Fatalf("%d spans named %q, want 1; exported: %v", len(got), name, tracingtest.Names(spans))
	}
	return got[0]
}

func under(t *testing.T, child, parent tracetest.SpanStub) {
	t.Helper()
	tracingtest.Under(t, child, parent)
}

func attrs(s tracetest.SpanStub) map[string]attribute.Value {
	m := map[string]attribute.Value{}
	for _, a := range s.Attributes {
		m[string(a.Key)] = a.Value
	}
	return m
}

// tree renders the span tree, children in start order, for the test log.
func tree(spans tracetest.SpanStubs) string {
	kids := map[trace.SpanID][]tracetest.SpanStub{}
	var roots []tracetest.SpanStub
	for _, s := range spans {
		if s.Parent.IsValid() {
			kids[s.Parent.SpanID()] = append(kids[s.Parent.SpanID()], s)
		} else {
			roots = append(roots, s)
		}
	}
	var b strings.Builder
	var walk func(s tracetest.SpanStub, depth int)
	walk = func(s tracetest.SpanStub, depth int) {
		b.WriteString(strings.Repeat("  ", depth) + s.Name + "\n")
		c := kids[s.SpanContext.SpanID()]
		sort.SliceStable(c, func(i, j int) bool { return c[i].StartTime.Before(c[j].StartTime) })
		for _, k := range c {
			walk(k, depth+1)
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	return b.String()
}

// THE SHAPE: one root span per run, one child per step, a span per source under the gather, a span per
// ClickHouse query and per Postgres read under their source, and a span per model call under the step
// that made it. And the spans are in the exporter when Main returns, with no flush from the test: Main
// flushed them.
// MUTATION: Main not calling the shutdown leaves the exporter empty here (the batcher holds them 5s).
func TestARunIsOneTraceWithAChildPerStepAndTheSpansAreFlushedWhenMainReturns(t *testing.T) {
	rec := installTracing(t)
	drive(t, false)
	spans := rec.Exported() // NOT rec.Spans(): that flushes, and would hide a Main that did not

	root := the(t, spans, "nightly-review.run")
	if root.Parent.IsValid() {
		t.Error("the run span has a parent: it is not a root")
	}
	for _, s := range spans {
		if s.SpanContext.TraceID() != root.SpanContext.TraceID() {
			t.Errorf("%s is in another trace", s.Name)
		}
	}
	steps := map[string]tracetest.SpanStub{}
	for _, name := range []string{"gather", "analyse", "ask", "validate", "publish", "record"} {
		steps[name] = the(t, spans, "nightly-review."+name)
		under(t, steps[name], root)
		if got := attrs(steps[name])["nightly_review.step.phase"].AsString(); got != "Succeeded" {
			t.Errorf("step %s phase %q", name, got)
		}
	}
	for _, src := range []string{"clickhouse", "kagent-sessions", "kubernetes", failures.IncidentsSource, failures.CompositionsSource, synchealth.Source} {
		s := the(t, spans, "nightly-review.source."+src)
		under(t, s, steps["gather"])
		if _, ok := attrs(s)["nightly_review.source.ok"]; !ok {
			t.Errorf("source %s records no ok", src)
		}
	}
	q := the(t, spans, "nightly-review.clickhouse.query")
	under(t, q, the(t, spans, "nightly-review.source.clickhouse"))
	if a := attrs(q); a["nightly_review.query.name"].AsString() != "errors" || a["nightly_review.query.rows"].AsInt64() != 2 {
		t.Errorf("query span %v", a)
	}
	dbs := byName(spans, "nightly-review.db.query")
	if len(dbs) == 0 {
		t.Error("no Postgres span")
	}
	for _, s := range dbs {
		if s.SpanKind != trace.SpanKindClient {
			t.Errorf("db span kind %v", s.SpanKind)
		}
	}
	main, analysed := 0, 0
	for _, s := range byName(spans, "nightly-review.model.call") {
		if attrs(s)["nightly_review.model.scope"].AsString() == "" {
			under(t, s, steps["ask"])
			main++
		} else {
			under(t, s, steps["analyse"])
			analysed++
		}
	}
	if main != 1 || analysed == 0 {
		t.Errorf("model calls: %d main, %d analysing", main, analysed)
	}
	if got := attrs(root)["nightly_review.phase"].AsString(); got != "Completed" && got != "PartiallyCompleted" {
		t.Errorf("run phase %q", got)
	}
	if attrs(root)["nightly_review.exit_code"].AsInt64() != 0 || root.Status.Code == codes.Error {
		t.Error("a clean run is marked as failed")
	}
	t.Logf("span tree of one run:\n%s", tree(spans))
}

func TestAFailedRunIsAnErrorSpanAndItsFailedStepsAreToo(t *testing.T) {
	rec := installTracing(t)
	drive(t, true)
	spans := rec.Exported()
	root := the(t, spans, "nightly-review.run")
	if root.Status.Code != codes.Error || attrs(root)["nightly_review.exit_code"].AsInt64() != 1 {
		t.Errorf("root %v %v", root.Status, attrs(root))
	}
	if ask := the(t, spans, "nightly-review.ask"); ask.Status.Code != codes.Error {
		t.Errorf("ask %v", ask.Status)
	}
}

// The attribute keys a span may carry. A key not here fails the test below, so a new attribute is a
// decision made in this list and not a side effect.
var allowedKeys = map[string]bool{
	"nightly_review.run": true, "nightly_review.window_hours": true, "nightly_review.dry_run": true,
	"nightly_review.exit_code": true, "nightly_review.phase": true,
	"nightly_review.proposals.created": true, "nightly_review.proposals.deduplicated": true,
	"nightly_review.proposals.superseded": true, "nightly_review.sources.degraded": true,
	"nightly_review.step.phase": true,
	"nightly_review.source":     true, "nightly_review.source.ok": true, "nightly_review.source.returned": true,
	"nightly_review.query.name": true, "nightly_review.query.rows": true,
	"nightly_review.db.rows": true, "db.system": true,
	// What otelhttp records on a client span. url.full is stripped of its query by the exporter, so these
	// are a method, a host, a status and the path of a request this service made.
	"http.request.method": true, "url.full": true, "server.address": true, "server.port": true,
	"network.protocol.version": true, "http.response.status_code": true, "error.type": true,
	"http.request.resend_count":  true,
	"nightly_review.model.scope": true, "nightly_review.model.prompt_chars": true, "nightly_review.model.response_chars": true,
	"k8s.job.name": true,
}

// NOTHING A SPAN MUST NOT CARRY. A canary is planted in the service JWT, in a ClickHouse row (which
// reaches the prompt), in a proposal's body, in the model's raw reply and in the text of a model failure;
// no span name, attribute, event, link, status description or resource carries it, on a run that
// completes or on one that fails. Every attribute key is on the allowlist besides.
// MUTATION: a span.SetAttributes with the prompt, the reply, the token, or span.RecordError(err) fails this.
func TestNoSpanCarriesAPromptAReplyAProposalATokenOrAnErrorText(t *testing.T) {
	const canary = "CANARY-7f3a9c"
	for _, askFails := range []bool{false, true} {
		rec := installTracing(t)
		driveCanary = canary
		t.Cleanup(func() { driveCanary = "" })
		body := with(prop("Alert", "canary/subject", "kind: Alert # "+canary+"-proposal-body", "krateo-platformops/snowplow", "c.yaml", "yaml"), "confidence", "high")
		d := drive(t, askFails, body)
		driveCanary = ""

		// The canary reached what it is meant to be tested against.
		if !strings.Contains(mainMessage(t, d), canary+"-row") {
			t.Fatal("the canary never reached the prompt, so this proves nothing")
		}
		spans := rec.Exported()
		if len(spans) < 10 {
			t.Fatalf("only %d spans", len(spans))
		}
		for _, s := range spans {
			blob, err := json.Marshal(struct {
				Name   string
				Attrs  []attribute.KeyValue
				Events []sdktrace.Event
				Links  []sdktrace.Link
				Status string
				Res    []attribute.KeyValue
			}{s.Name, s.Attributes, s.Events, s.Links, s.Status.Description, s.Resource.Attributes()})
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{canary, "Bearer", "uthorization"} {
				if strings.Contains(string(blob), bad) {
					t.Errorf("span %q carries %q: %s", s.Name, bad, blob)
				}
			}
			if len(s.Events) != 0 {
				t.Errorf("span %q has events %v: an event is where RecordError puts an error's text", s.Name, s.Events)
			}
			if s.Status.Description != "" {
				t.Errorf("span %q has a status description %q", s.Name, s.Status.Description)
			}
			for _, a := range s.Attributes {
				if !allowedKeys[string(a.Key)] {
					t.Errorf("span %q carries attribute %q, which is not on the allowlist", s.Name, a.Key)
				}
			}
		}
	}
}

// THE LOG LINE AND THE SPAN: a record logged in a step carries that step's span id and the run's trace
// id; with tracing off no record carries either.
// MUTATION: logging.New without its trace handler fails the first half.
func TestLogRecordsNameTheSpanTheyWereLoggedIn(t *testing.T) {
	rec := installTracing(t)
	d := drive(t, false)
	spans := rec.Exported()
	root := the(t, spans, "nightly-review.run")
	stepIDs := map[string]bool{}
	for _, s := range spans {
		stepIDs[s.SpanContext.SpanID().String()] = true
	}
	with, without := 0, 0
	for _, ln := range strings.Split(strings.TrimSpace(d.logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("%v: %q", err, ln)
		}
		id, _ := m["trace_id"].(string)
		sp, _ := m["span_id"].(string)
		if id == "" {
			without++
			continue
		}
		with++
		if id != root.SpanContext.TraceID().String() || !stepIDs[sp] {
			t.Errorf("record %q names trace %s span %s, which are not this run's", m["msg"], id, sp)
		}
	}
	if with == 0 {
		t.Fatalf("no record carries a trace id (%d without)", without)
	}
}

func TestWithTracingOffNoRecordCarriesAnId(t *testing.T) {
	d := drive(t, false)
	if strings.Contains(d.logs.String(), "trace_id") || strings.Contains(d.logs.String(), "span_id") {
		t.Fatal("ids on a record while tracing is off")
	}
}

// capture records the headers of each request and answers 200.
type capture struct{ headers []http.Header }

func (c *capture) RoundTrip(r *http.Request) (*http.Response, error) {
	c.headers = append(c.headers, r.Header.Clone())
	return fake.Response(r, 200, ""), nil
}

// WHERE traceparent GOES, through the clients the run really dials with: ClickHouse and the model
// gateway are in the cluster and get it; GitHub's API is not and does not. All three get a client span.
// instrumentClients puts the transports back.
// MUTATION: propagating to every host fails the GitHub case; not wrapping a client fails its case.
func TestTraceparentReachesTheGatewayAndClickhouseAndNeverGithub(t *testing.T) {
	rec := installTracing(t)
	chC, ghC, gwC := &capture{}, &capture{}, &capture{}
	set(t, &evidence.HTTPClient, &http.Client{Transport: chC})
	set(t, &targets.HTTPClient, &http.Client{Transport: ghC})
	set(t, &autopilot.HTTPClient, &http.Client{Transport: gwC})
	restore := instrumentClients()

	ctx, parent := tracing.Start(context.Background(), "nightly-review.gather")
	do := func(c *http.Client, method, url string) {
		req, _ := http.NewRequestWithContext(ctx, method, url, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	do(evidence.HTTPClient, http.MethodPost, "http://clickhouse.krateo-system.svc:8123/?max_result_rows=5")
	do(targets.HTTPClient, http.MethodHead, "https://api.github.com/repos/o/r")
	do(autopilot.HTTPClient, http.MethodPost, "http://krateo-agent-gateway.krateo-system.svc:8080/")
	parent.End()

	if len(chC.headers) != 1 || chC.headers[0].Get("traceparent") == "" {
		t.Errorf("ClickHouse: %v", chC.headers)
	}
	if len(gwC.headers) != 1 || gwC.headers[0].Get("traceparent") == "" {
		t.Errorf("gateway: %v", gwC.headers)
	}
	if len(ghC.headers) != 1 || ghC.headers[0].Get("traceparent") != "" || ghC.headers[0].Get("baggage") != "" {
		t.Errorf("GitHub got trace headers: %v", ghC.headers)
	}
	var names []string
	for _, s := range rec.ChildrenOf(parent.SpanContext()) {
		names = append(names, s.Name)
		if s.SpanKind != trace.SpanKindClient {
			t.Errorf("%s is not a client span", s.Name)
		}
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "clickhouse POST,github HEAD,krateo-agent-gateway.krateo-system.svc POST" {
		t.Errorf("client spans: %s", got)
	}

	restore()
	do(evidence.HTTPClient, http.MethodPost, "http://clickhouse.krateo-system.svc:8123/")
	if h := chC.headers[len(chC.headers)-1]; h.Get("traceparent") != "" {
		t.Error("the transport was not put back")
	}
}

func TestTheClientsAreLeftAloneWhileTracingIsOff(t *testing.T) {
	t.Setenv(tracing.EnvTracingEnabled, "false")
	c := &capture{}
	set(t, &evidence.HTTPClient, &http.Client{Transport: c})
	restore := instrumentClients()
	defer restore()
	if evidence.HTTPClient.Transport != http.RoundTripper(c) {
		t.Fatalf("wrapped while off: %T", evidence.HTTPClient.Transport)
	}
}

// THE SIGTERM PATH EXITS WITHOUT RETURNING TO Main, so it flushes for itself: by the time Exit is called
// the run's root span, ended, is in the exporter.
// MUTATION: dropping abandonTrace from terminate fails this.
func TestTheSpansAreFlushedBeforeTheProcessExitsOnSigterm(t *testing.T) {
	rec := installTracing(t)
	set(t, &logging.Default, logging.New(&bytes.Buffer{}))
	ctx, finish := startTrace(context.Background())
	defer finish(0)
	_, step := tracing.Start(ctx, "nightly-review.ask")
	step.End()

	var atExit []string
	exited := -1
	set(t, &Exit, func(c int) {
		exited = c
		atExit = tracingtest.Names(rec.Exported())
	})
	r := &run{api: fake.NewAPI(), name: "rr-x", ev: py.NewOMap(), st: map[string]any{"phase": "Running", "steps": []any{}}}
	terminate(ctx, r, syscall.SIGTERM)

	if exited != 143 {
		t.Fatalf("exit %d", exited)
	}
	if got := strings.Join(atExit, ","); !strings.Contains(got, "nightly-review.run") || !strings.Contains(got, "nightly-review.ask") {
		t.Fatalf("at Exit the exporter held %q: the spans were still in the batcher", got)
	}
	root := the(t, rec.Exported(), "nightly-review.run")
	if root.Status.Code != codes.Error || attrs(root)["nightly_review.exit_code"].AsInt64() != 143 {
		t.Errorf("root %v %v", root.Status, attrs(root))
	}
}

// A collector that cannot be configured must not stop the review.
func TestARunGoesOnWhenTheExporterCannotBeSetUp(t *testing.T) {
	set(t, &setupTracing, func(context.Context) (tracing.ShutdownFunc, error) {
		return nil, py.Errorf("Exception", "no such collector")
	})
	d := drive(t, false)
	if !strings.Contains(d.logs.String(), "tracing is off") {
		t.Fatal("the failure to set up tracing is not logged")
	}
}
