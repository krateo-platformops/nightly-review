# nightly-review

Once a night, reads the platform's own telemetry and its agents' activity, and **proposes** changes:
new alerts, portal widgets, agent-prompt corrections, gateway policy tuning, missing documentation.
Every proposal becomes a `Proposal` object. Nothing is applied, and this service opens no pull
requests. **The portal opens one per proposal**, when a person decides to.

## The shape, and why

```
CronJob ─▶ gather ─▶ analyse ─▶ ask ─▶ validate ─▶ publish ─▶ record
           evidence   one call   the     schema, redact,   skipped:   Proposals +
           (fixed     per agent, reviewer alert kind,      dryRun     ReviewRun
           queries)   whole      agent    dedup/supersede,
                      conver-    (no      target exists?
                      sations    tools)
```

Each stage is recorded on the run as `status.steps[]`, with its own start, finish and outcome, so a
failed run says *where* it stopped, and in particular whether the model was ever called.

**The agent proposes; the service writes.** The reviewer is a dedicated kagent Agent holding **no
tools** (`templates/agent.yaml`). It cannot delegate, fetch or write; it reads the evidence it is given
and returns JSON. That JSON is schema-checked, redacted and validated before any of it is written.
A prompt injection can therefore produce a bad `Proposal`, never a commit.

**Conversations are read in full, but not by the main review.** The `analyse` stage makes one call
per agent, to the same tool-less reviewer, over that agent's conversations in the window: what people
asked, what the agent answered, which tools it called and what they returned, against the prompt the
agent runs with today. What reaches the main review is each call's bounded **assessment**, never a
transcript. See [What the agents did](#what-the-agents-did).

**The corpus is untrusted.** It contains telemetry and data derived from real people's use of agents,
so anyone who can write a log line or talk to an agent can put text in tomorrow's prompt. It is fenced
with a per-run nonce as data, and the model is told to *report* rather than obey anything that tries
to steer it.

## It stays in dry run, permanently

`dryRun: true` is the shipped default and the intended mode. The run writes `Proposal` objects; the
`publish` step is recorded as `Skipped`. Pull requests are opened from the portal, per proposal, by
the person acting on it, so the decision and the pull request share a name.

The non-dry-run path still exists: it renders each proposal as a `BuilderPublish` claim to the
platform's own publish chain (Repository → Repo → LocalResource → PullRequest), the same chain
portal-builder and blueprint-builder use. **This service holds no GitHub token** and never did since
#13. The only git credential on the platform is git-provider's, configured once at install level.

**There is no repository allowlist any more.** It existed to bound a GitHub write credential this
service no longer holds, and it blocked proposals before a human could read them. The reviewer may name
any repository; what bounds that is the human reading the pull request. See the epitaph in
`internal/proposals/proposals.go`.

## Two objects, and why they are two

| kind | is | lifecycle |
|---|---|---|
| `ReviewRun` | one nightly execution | an **event**, pruned after `retention.runDays` |
| `Proposal` | one suggested change | a **decision record**: `Proposed → PrOpen → Merged \| Rejected \| Superseded` |

A `Proposal` carries **no `ownerReference`** to its run. That wiring looks obvious and would let the
run's expiry garbage-collect the decision. An open proposal is never collected at all: it is an
undecided question, and deleting those is how a review loop quietly stops mattering.

Portal admins act on proposals through the `nightly-review-<namespace>-portal-admin` ClusterRole (read both kinds,
get/patch a Proposal, get/patch/update `proposals/status`). It is **bound** to the groups in
`portalAdminAccess.groups` (default `admins`), not aggregated, because Krateo's admins hold
cluster-admin through their group rather than the built-in `admin` ClusterRole that `aggregate-to-admin`
feeds.

## A person's decision: `spec.decision`

The portal records a decision in the **spec**, because snowplow's `/call` builds only the
main-resource path and cannot reach `proposals/status`. It is the same pattern as `spec.lifecycle` on a
TroubleshootingReport. The portal sends a merge-patch with the user's own token:

```json
{"spec": {"decision": {"phase": "Rejected", "reason": "why, in the person's words"}}}
{"spec": {"decision": {"phase": "PrOpen", "claim": "<BuilderPublish claim name>"}}}
```

- **Admission keeps it honest** (`templates/decision-policy.yaml`, `decisionPolicy.enabled`, on by
  default). The policies cover the proposals in the release's own namespace. For anyone but this service's ServiceAccount, a ValidatingAdmissionPolicy refuses any
  other spec change, refuses removing a decision, and refuses changing one, with one exception:
  `PrOpen → Rejected`, because a change request closed unmerged is a rejection. An identical resend is
  allowed and changes nothing. A MutatingAdmissionPolicy stamps `decidedBy` from
  `request.userInfo.username` and `decidedAt` from the apiserver's clock, so the portal neither sends
  nor can forge them. It is rendered only where `admissionregistration.k8s.io/v1`
  MutatingAdmissionPolicy is served (Kubernetes 1.36+). Elsewhere the validating policy still requires
  `decidedBy` to equal the requesting user, and the client must send both fields.
- **The definitions stay when their release is deleted** (`helm.sh/resource-policy: keep`), and every
  proposal and review run with them. They still name the deleted release: Helm installs them again under
  the same release name and namespace, and under another one only with `--take-ownership`. Krateo's
  controller takes them over by itself.
- **The run mirrors it onto status** at the start of every run (phase, decidedBy, decidedAt, reason),
  and the claim onto the `review.krateo.io/publish-claim` label. It writes only what differs, so it is
  idempotent. Status stays the service's record; the decision is the person's input.
- **The decision is authoritative before the mirror runs.** Dedup and supersession read
  `spec.decision` first. A decided proposal (and one whose status is already `Rejected` or `Merged`) is
  never superseded and never deduplicated into. The same fingerprint coming back is counted as
  *already decided* in the validate step and is not written, because the object is named after its
  fingerprint and writing it would reset the answer to `Proposed`.

## What a finding is, and how night two relates to night one

- **`spec.subject`** is what a proposal is *about*: `component/signal` in lowercase kebab, e.g.
  `installer-chart-inspector/rbac-generation-http-500`. The model chooses the target repository afresh
  every night, so the target is a weak identity. One failure used to arrive as several unrelated
  proposals in several repositories. The subject is normalised in code, never trusted as typed.
- **A fingerprint** over (kind + target + normalised content) catches exact repeats. They are dropped,
  and counted as `deduplicated`.
- **Supersession.** A new proposal with the same kind and subject as a `Proposed` one from an earlier
  run, or the same kind and target file with a different body, **supersedes** it. The old one gets
  `phase: Superseded` and `status.supersededBy`. `PrOpen` proposals are not superseded by subject,
  because a person's pull request hangs off them. Proposals with no subject (everything written before
  the field existed) **never** match each other.
- **`TargetResolved`** records whether `target.repo` exists, with one `HEAD` per repository per run.
  With `config.targetCheck.tokenSecret` (values.yaml: `gh-token`/`token`; no schema default) the check is authenticated: the
  kubelet injects that one Secret key as an env var (`secretKeyRef`, `optional: true`), so the
  ServiceAccount still has no Secret read, and the token is used only as the check's `Authorization`
  header — never logged, never in a prompt or a status (a test drives a whole run with a fake token to
  hold that). Authenticated, a private repository the token can see is `True/RepoFound` and a 404 is
  `False/RepoNotFound`; a rejected token (401) is `Unknown/CheckFailed`, never "not found". Without a
  token, `False/NotFoundOrPrivate` (missing, or private — an anonymous check cannot tell). False is a
  normal state, not a rejection: the finding stands and wants re-aiming.
  `False/NoDestination` means the values name no destination (below) and `target.repo` is empty.

## Where proposals land

**From the chart's values, and only from there.** The model never chooses a repository: whatever
`target.repo` it returns is replaced or cleared, and only the file name of `target.path` survives
(sanitised — it becomes a path in a pull request). rr-20260930-0200 is why: its proposals went to
repositories built as `krateo-platformops/<component>` — `kagent`, `installer-chart-inspector`,
`github-provider` — none of which exist, and its Alerts to `krateo-observability`, which has no owner.

Precedence, first match wins:

1. **`config.targets.<kind>`** — a kind override (values.yaml: `Alert` -> `krateo-platformops/observability`
   under `charts/krateo-observability/templates`, because every Alert is an `observability.krateo.io` CR
   whatever it is about).
2. **`config.destinations.components.<component>`** — the subject's `component/` half, normalised like
   the subject. A proposal lands in `repo` under `pathPrefix`. A **Prompt** proposal lands in
   `prompt.repo` at `prompt.path`, exactly; a component with no `prompt` is no destination for one.
3. **None.** `target.repo` is cleared, the path keeps only its file name, the proposal records
   `TargetResolved False/NoDestination` — "no destination configured for component X; add it to
   config.destinations" — and it is never published. It is still written: the finding is real.

Every move and every clearing is a line in the run's `ValidationNotes`, and the fingerprint is recomputed
over the target the proposal ends up with. The model is told destinations are configured, and is given
the configured component names so it spells a known component the way the map does.

```yaml
config:
  destinations:
    components:
      snowplow:  { repo: krateo-platformops/snowplow, pathPrefix: docs }
      autopilot: { repo: krateo-agentiko/agentiko, pathPrefix: docs,
                   prompt: { repo: krateo-agentiko/agentiko, path: chart/files/prompts-eng.yaml } }
```

**Adding a component.** Take the name from a `NoDestination` message (it is the subject's component, as
the evidence spells it: a Deployment, a ClickHouse `ServiceName`, a kagent agent name), check the
repository exists (`gh api repos/<owner>/<name>`, and `.../contents/<path>` for a prompt), and add the key.
A component seen under two spellings needs two keys. Helm merges maps, so an install adds a key by
setting it and drops a seeded one with `<component>: null`. There is **no schema default** at any depth
under `config.destinations` or `config.targets`: core-provider copies schema defaults into the live
composition spec, so a default would be a destination nobody typed. The seeded map in values.yaml says
where each entry was verified, and what was left out because no repository could be.

**The map cannot drift silently.** A stale entry pointing at a real-but-wrong repository would resolve
`RepoFound` and publish to the wrong place, quieter than a 404. The `drift` workflow
(`.github/workflows/drift.yaml`: every pull request, every push to main, and daily, because what drifts
is the installer) reads `chart/files/component-pins.yaml` and `ociRepo` from krateo-platformops/installer
main and reports when a pinned component has neither an entry nor a reasoned line in
`drift/unmapped-components.yaml`, when an entry's organisation (or its prompt's) differs from the one the
pins publish that component from, or when the allowlist names a component that is mapped or no longer
pinned. A change that touches the map or the check fails on it. Any other pull request gets a warning; on main
and in the daily run one issue says so, with a link to the run that lists what to add, and closes itself when the two agree again.
A comparison that could not run is recorded there too, and fails a pull request.

## What keeps it honest

- **Evidence is required**, `minItems: 1`. The **queries** a reviewer should re-run are the ones this
  service issued, recorded on the run under `status.evidence.clickhouse.queries`. They are not a
  paraphrase from the model. (That field was pruned by the CRD from 0.1.14 until it was declared; a
  test now drives a whole run and fails on any written field the CRDs would prune.)
- **Confidence is the model's own estimate**, and the CRD says so. The old cap was arithmetic on
  model-authored counts and never fired once (#14).
- **One alert kind.** `observability.krateo.io/v1alpha1` `Alert` is the only alert this platform
  evaluates, and its live spec is in the prompt. A PrometheusRule or a `monitoring.krateo.io` object is
  refused with a note. All thirteen Alert proposals on a production cluster before this change were one of those two.
- **Proposing nothing is a valid night**, and no evidence at all is a `Failed` run. "No proposals" from
  a healthy night and from a blind one look identical and mean opposite things.
  **`PartiallyCompleted` is its own phase** for a run where some source failed.
- **Token usage is recorded only when the agent reports it** (`kagent_usage_metadata` on the A2A
  stream from kagent's python runtime, `adk_usage_metadata` from its Go runtime, which the reviewer
  runs on). It is absent otherwise, never zeros; the Go runtime's OpenAI provider reports no total, so
  `totalTokens` is absent there. There is no model name: the response does not carry one.

## Reading the platform

| source | how | why that way |
|---|---|---|
| ClickHouse | fixed SQL from chart values, `{from}`/`{to}` bound to the window | a model is never asked to author SQL against a store that has held live credentials; an unwindowed query is refused |
| kagent sessions | session **metadata**, and the text of **user-authored** messages in the window, from kagent's Postgres, with a role granted SELECT on `session` and `event` (revoked on `task`) | reports which deployed agents are idle or never used, and what people asked, so a question asked again and again with no written answer becomes a Documentation proposal. All users; the run records `scope` saying so. Questions only, never agent replies or tool output; redacted before the prompt; capped per conversation and in total, with every cut recorded (`truncated`, `droppedMessages`, `droppedSessions`); no user ids. `shapes` counts how the stored events parsed, so an unreadable corpus fails the source instead of reading as a quiet night. The questions of agents the analysis read in full are folded to a pointer (`questionsFolded`) |
| agent analysis | whole conversations of every agent with sessions in the window (same Postgres role; `event` already holds replies and tool output), and each agent's prompt from its `Agent` object | the only source that can say whether people were **served**, and why the prompt made it so. Read by a separate call per agent; the main review gets the assessment. See below |
| existing Alerts and pages | Kubernetes API: Alerts, and page roots (Flex widgets named `page-*`; there is no Page kind), each read failing on its own | so it proposes gaps rather than duplicates |
| resources out of sync | Kubernetes API: every kind discovered in `config.syncStall.groups`, cluster-wide, read-only; Configurations named by `configurationRef` | a counted check, not a judgement, so its findings are written as Proposals by the service itself. See [Resources out of sync](#resources-out-of-sync) |

The review window is bounded, and that is a safety control rather than a cost one: spans ingested
before the collector's JWT redaction landed can still carry live credentials.

## Resources out of sync

`internal/synchealth/synchealth.go`, run in the `gather` stage. On 2026-10-01 the GitHub token in
`krateo-system/git-provider-credentials` expired. Every github.krateo.io Repository and PullRequest and every
git.krateo.io Repo and LocalResource went `Synced=False` with a 401 and stayed there for hours (0 of 24
Repositories synced), and nothing reported it. Someone noticed only because a publish stalled. An expired,
revoked or re-scoped token and a deleted repository all show up the same way.

- **What it checks.** Every kind the API serves in `config.syncStall.groups`, found by **discovery** at run
  time, so a provider that adds a kind is covered from the next run on. A group's `kinds` can narrow the
  list. An object counts when its `Synced` condition is False, or when it has no `Synced` verdict and its
  `Ready` is False for one of `readyErrorReasons` (`ReconcileError`), and it has been that way for longer
  than `thresholdMinutes` (15), going by the condition's own `lastTransitionTime`. `Synced=True` always
  wins: an old or odd-looking `Ready` beside it is not reported. `ignoreReasons` (`ReconcilePaused`)
  covers states someone set on purpose.
- **What it reports.** Objects are grouped by the group's `component` and by what the message says went
  wrong, checked in this order: a local Secret missing (`secrets "x" not found`), rate limited (GitHub sends
  this as a 403), credential rejected (401), permission denied (403), remote not found (404), request
  rejected (422), unreachable. A status code counts only in HTTP context, either next to its reason phrase or
  after a word like `status`, so a number in an object's name is never read as a status. Any other message
  is named by its first clause, with URLs, paths, quoted names and numbers removed. Each group becomes **one Documentation Proposal** under `<component>/<pattern>`, e.g.
  `git-provider/credential-rejected`. It lands where `config.destinations.components` puts that component,
  carries `producedBy.agent: nightly-review/sync-stall` and is `high` confidence because it is a count,
  not an opinion. It goes through the same boundary as the model's proposals (item schema, `redact()`,
  subject, fingerprint). Its body leaves out anything that changes over time without the outage changing,
  so an outage still running the next night deduplicates, and a changed outage supersedes under the same
  subject.
- **It does not wait for the model.** The findings are validated right after the gather and are written
  even when the ask or the validation fails. In that case the run is still `Failed`, and its `record` step
  says "sync-stall findings only". The model sees them too, as the `sync-health` evidence, and is told they
  are already proposed.
- **Secrets are named, never read.** A credential is identified by its reference: a `{name, key}` under a
  `*Ref` key in the failing object's spec (git-provider's `secretRef`/`usernameRef`), or in the spec of the
  Configuration its `configurationRef` names (KOG's `authentication.bearer.tokenRef`). The Configuration is
  read with the same grant; the Secret is not. For the same reason there is **no token-expiry probe**:
  every way of checking a token before it is rejected starts by reading it.
- **On the ReviewRun:** `status.evidence.sync-health`: `stalled`, `freshFailures` (failing for less than
  the threshold, which are not reported), `findings` and `thresholdMinutes`.
- **One blind spot.** provider-runtime restamps `lastTransitionTime` whenever a condition's *message*
  changes, so a failure whose message changes on every reconcile looks permanently fresh. It is counted
  in `freshFailures` and listed in the corpus, so it does not go unseen.
- **RBAC:** the `-sync-read` ClusterRole grants `get`/`list` on `resources: ["*"]`, but only in the
  configured groups. The template refuses any group without a dot, so the core group, and with it Secrets,
  can never be named. Discovery needs no grant.
- **It is a backstop, not an alert.** It runs nightly, so it reports a stall up to a day after it starts.
  An in-cluster alert on these conditions would catch it in minutes.

## What the agents did

The `analyse` stage, between `gather` and `ask`. It exists because #32's question-only read was the
wrong shape twice over: on a production cluster (rr-20260929-2033) it saw 26 questions and was barred from the 323 events
that say whether they were answered, and it still overran its cap by 167,941 characters. Whole
conversations are far bigger, so they are read one agent at a time and **never** go to the main call,
where they would evict the ClickHouse and Kubernetes evidence that produced every proposal that night.

- **What one call sees.** The agent's conversations in the window, in order, per conversation (Python
  `author`/`function_call` and Go `Author`/`functionCall` spellings both), with delegated sessions
  labelled as another agent's; and the agent's **current prompt**, from its `Agent` (v1alpha2): the
  `systemMessage`, with kagent's `promptTemplate` `include("alias/key")` resolved from the ConfigMaps
  its `dataSources` name. On a production cluster every production agent's `systemMessage` is a single include, so the
  1–49k characters that matter are in a ConfigMap. A `systemMessageFrom` Secret is **never** read; it is
  recorded as such.
- **What comes back.** `failurePatterns[]` (category: misroute, refusal, wrong-or-invented,
  tool-failure, loop, ignored-instruction, other), `promptFindings[]` (what the prompt says or lacks, the
  evidence, the change), `recurringNeeds[]`, `servedWell`, `summary`.
- **Counted by the service, not the model.** A pattern's `count` is the number of distinct cited
  conversations that exist; the model is never asked for a number. Every excerpt is searched for in the
  transcript it cites (and a `promptExcerpt` in the prompt); one that cannot be found is dropped and
  counted in `unverifiedExamples`. Tool errors, unanswered conversations and repeated identical calls are
  **measured** from the events and given to the model as fact.
- **Redacted before anything leaves the process**, per message and before any cut — replies, tool
  arguments, tool results and the prompt included. The per-agent call is a new egress point (whole
  conversations leave the process there), and a test stands a fake reviewer at it. The redactor now
  matches any identifier CONTAINING a key word — `DB_PASSWORD=`, `PGPASSWORD=`, `MY_API_KEY=`,
  `"dbPassword": "…"`, `db_password: …` all passed before, because `\b` never matched after `_` or
  inside a word — plus JSON-quoted keys and prose (`my password is …`, when the value carries a digit).
  The key must be followed by `=` or `:`, so "how do I reset my password?" is left alone.
- **Budgets** (`config.agentAnalysis`, all declared in `values.schema.json`): agents per run (8), sessions
  per agent (20), events per conversation (40: first half and last half), characters per agent (80k),
  per message (2k), per tool result (800, the hard one), per tool call's arguments (400), prompt (60k), a
  per-event fetch limit (256 KiB), a per-call timeout (300s) and a stage total (1500s), and what the
  assessments may add to the main corpus (16k). This budget is **separate** from `evidenceMaxChars`.
  Every cut is recorded on the run.
- **Failure is per agent.** A call that times out or answers unusable JSON is recorded on that agent
  (`status.evidence.agent-analysis.agents[].error`) and the others go on. The source is `ok: false`, and
  the run `PartiallyCompleted`, only when no agent could be analysed.
- **Not paid for twice.** #32's question read stays — its census and `shapes` are what tell "nobody
  asked" from "the shape changed", and it still carries the questions of agents the analysis did not
  cover — but the questions of every agent the analysis **did** read are folded to one pointer line
  (`questionsFolded`).
- **Excluded:** the reviewer itself, always, and `excludeAgents` (default `*-bench`: a benchmark's
  traffic is a harness's, and product prompts must not be tuned from it). Agents with sessions but no
  longer deployed are skipped: their rows are history.
- **Where a Prompt proposal lands** is `config.destinations.components.<agent>.prompt` (see *Where
  proposals land*). A `krateo.io/prompt-repo` (or `krateo.io/source-repo`,
  `org.opencontainers.image.source`) annotation on the `Agent` or its prompt ConfigMap is recorded on the
  run as `promptRepo`, and no longer moves anything: destinations come from the values only.
- **Coverage, in words.** `status.coverage` counts what the review actually saw — conversations and
  characters read of the total, agents skipped and why, sources cut or silent — and, whenever anything
  was cut, its sentence opens `status.summary` (e.g. "Coverage: Based on 21 of 65 agent conversations;
  3 agent(s) skipped: …"). The same sentence goes to the main model, so its proposals do not overclaim.
  Computed by the service, never the model.
- **On the ReviewRun:** `status.evidence.agent-analysis` (scope, counts, cuts, and one entry per agent:
  sessions, messages, droppedChars, tokens, patterns, error), `status.agentAnalysis.assessments` (bounded,
  for the portal; the one place a run keeps quoted content: at most three redacted 300-character
  excerpts per pattern), `status.usage` (every model call with the tokens it reported, and a total that
  says how many calls it covers), and an `analyse` entry in `status.steps`.
- **RBAC:** `get` on ConfigMaps in the assistants' namespace (`agentNamespace`, or the release's; never `list`, never Secrets; narrowed to
  `config.agentAnalysis.promptConfigMaps` when set), and `get` on Agents beside the cluster-wide `list`
  granted since 0.1.19.

**The instructions now reach the model.** Both calls send their instructions as the first part of the
A2A message. They used to travel in `params.metadata.systemPrompt`, which kagent 0.10.1 never reads (its
request converter uses `message.parts` only), so until this release the main review never saw a line of
`prompt.SYSTEM` — only the reviewer Agent's own `systemMessage` and the schema rendered into the message.

## Configuration

See `helm/nightly-review/values.yaml`, and `values.schema.json`, whose defaults are what the installer
applies. The values that matter: `clickhouseQueries` (the reviewable surface; adapt them to your
schema), `secrets.clickhouse` (the review's own read-only login; by default krateo-observability's `nightly_reader` Secret, `clickhouse-nightly-reader-credentials`, SELECT on `otel_logs` only), `secrets.kagentDb` (the narrow Postgres role; while its Secret is missing or not filled, the run is PartiallyCompleted and says so), `config.kagentDbSslMode` and `secrets.kagentDbCa` (TLS to that database), `agentNamespace` (the assistants can run in a namespace of their own: the reviewer Agent, its ModelConfig and the prompts' ConfigMaps; set `config.kagentDbHost` with it), `reviewer.modelConfig`,
`reviewer.serviceAccount.annotations` (stamped by kagent on the reviewer Agent's own ServiceAccount, e.g.
GKE Workload Identity; not this chart's CronJob ServiceAccount; empty renders nothing),
`config.targetCheckApiUrl` (empty disables the existence check), `config.targetCheck.tokenSecret`
(the credential for it; empty name = anonymous), `config.targets` (destinations per kind, which win), `config.destinations.components` (destinations
per subject component; see *Where proposals land*), `config.agentAnalysis` (the per-agent
conversation budget; `maxAgents: 0` turns the stage off), `config.syncStall` (the out-of-sync check; an
empty `groups` turns it off), `portalAdminAccess`, and `decisionPolicy`.

## Tracing

Off by default (`otel.enabled: false`: nothing renders, no tracer is registered, and the pod is the one
that ran before). On, each CronJob run is one OpenTelemetry trace, exported over OTLP/HTTP to the
node-local collector agent (`http://$(HOST_IP):4318`), the same contract alert-provider, snowplow and
access-review use (`OTEL_ENABLED`, `OTEL_TRACING_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT`,
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` which wins when set, `OTEL_SERVICE_NAME`, `OTEL_TRACES_SAMPLER`).
The chart sets the first three, the sampler (`otel.tracesSampler`, default `parentbased_always_on`), the
service name (`otel.serviceName`, default `nightly-review`) and `SERVICE_VERSION` (the image tag).

One run:

```
nightly-review.run                     the root: one per run; exit code, phase, proposal counts
  nightly-review.gather                a step span per step: gather, analyse, ask, validate, publish, record
    nightly-review.source.<name>       one per evidence source: ok, rows returned
      nightly-review.clickhouse.query  one per configured query: its name and row count
        clickhouse POST                the HTTP call
      nightly-review.db.query          one per kagent Postgres read: the row count
      kube GET / PATCH                 one per apiserver request
  nightly-review.analyse
    nightly-review.model.call          one per agent: sizes in characters, never the text
      <gateway host> POST              the A2A call, through the agent gateway
  nightly-review.ask                   the main review's model call, the same shape
```

**What a span never carries:** a prompt, a model reply, a proposal's text, a credential, an Authorization
header, a SQL statement, a user, or an error's text, which can quote any of them. A failure is a span
status of Error with no description; the ReviewRun records why. `traceparent` is sent only to in-cluster
hosts (the gateway, ClickHouse, the apiserver); GitHub's API, called by the target check, gets a client
span and no trace header. URL query strings are stripped by the exporter. Log records written inside a
span carry its `trace_id` and `span_id`. The process flushes its spans before it exits, on the SIGTERM
path too.

Releases are cut by tag: `Chart.yaml` ships `CHART_VERSION`, and a `X.Y.Z` tag builds the image and
publishes both charts at that version.

## Related

- `alert-troubleshooter`: the same service→A2A→CR pattern this is modelled on
- `krateo-autopilot`: the orchestrator this used to ask; the dedicated reviewer replaced it
