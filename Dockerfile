# Build environment
# -----------------
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS builder
LABEL stage=builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download

COPY main.go main.go
COPY internal/ internal/

# Build. Deliberately few dependencies: this binary assembles a corpus and hands it to a model, and every
# extra module is more code with access to that corpus before it is redacted. lib/pq rather than a cgo
# driver: pure Go, so no libpq and a static binary, for the one read-only database this service queries.
#
# ONE ACCEPTED EXCEPTION: the OpenTelemetry SDK and its OTLP/HTTP exporter (internal/tracing). They are
# linked into this process, and the exporter pulls in the gRPC, grpc-gateway and protobuf stack, which this
# service never calls (measured: 298 non-stdlib packages against 128 before, 66 of them grpc). No corpus
# text reaches any of it: the exporter is handed span data only, and spans carry only allowlisted ids,
# counts and sizes, which TestNoSpanCarriesAPromptAReplyAProposalATokenOrAnErrorText
# (internal/review/traces_test.go) asserts with a canary and an attribute-key allowlist, and
# TestTheExporterStripsQueryStrings (internal/tracing) asserts for URLs. Tracing is off by default
# (otel.enabled: false). Every other module stays under the rule above.
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /bin/nightly-review main.go

# Deployment environment
# ----------------------
FROM gcr.io/distroless/static:nonroot

COPY --from=builder /bin/nightly-review /bin/nightly-review

USER 65532:65532

# Runs once and exits. The schedule lives in the CronJob, not in a loop inside the process, so a run
# that wedges is visible as a Job that never completed rather than a pod that looks healthy.
ENTRYPOINT ["/bin/nightly-review"]
