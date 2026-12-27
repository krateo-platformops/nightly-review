#!/usr/bin/env python3
"""Render test for agentNamespace: what moves to the assistants' namespace, and that nothing else does.

usage: hack/test-agent-namespace.py <chart dir>

  - left out, empty, null or set to the release's namespace: the same render, all of it in the release's namespace;
  - set to another namespace: the reviewer Agent, its routing name and the right to read the prompts' ConfigMaps are
    there, the right is gone from the release's namespace, and the reviewer is excluded under both names;
  - no other object moves, and no right on Secrets appears;
  - with the analysis off there is no Role in the assistants' namespace;
  - counter-check: each of these taken out of the templates turns the checks red.
"""
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

REL, NS, SELF = "review-ns", "assistants-ns", "nightly-review-agent"


def render(chart, values):
    r = subprocess.run(["helm", "template", "nightly-review", chart, "-n", REL, "-f", "-"],
                       input=yaml.safe_dump(values), capture_output=True, text=True)
    return ([d for d in yaml.safe_load_all(r.stdout) if d] if r.returncode == 0 else None), r.stderr


def configmap_rules(docs):
    """{namespace of the Role: resourceNames} for every rule on ConfigMaps; None = every ConfigMap there."""
    out = {}
    for d in docs:
        for rule in (d.get("rules") or []) if d["kind"] in ("Role", "ClusterRole") else []:
            if "configmaps" in rule.get("resources", []):
                if rule["verbs"] != ["get"] or d["kind"] != "Role":
                    out["wider than get in one namespace"] = d["metadata"]["name"]
                out[d["metadata"].get("namespace")] = rule.get("resourceNames")
    return out


def problems(chart):
    bad = []

    def want(ok, text):
        if not ok:
            bad.append(text)

    def docs(values):
        got, err = render(chart, values)
        if got is None:
            sys.exit(f"helm template failed for {values}:\n{err}")
        return got

    def env(ds):
        job = next(d for d in ds if d["kind"] == "CronJob")
        return {e["name"]: e.get("value") for e in job["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["env"]}

    def agent(ds):
        return next(d for d in ds if d["kind"] == "Agent")["metadata"]["namespace"]

    base = docs({})
    want(agent(base) == REL, "default: the Agent is in the release's namespace")
    want(env(base)["AUTOPILOT_A2A_HOST"] == f"{SELF}.{REL}", "default: the routing name")
    want(env(base)["KAGENT_QUESTIONS_EXCLUDE_AGENTS"] == f"{REL}/{SELF}", "default: one excluded name")
    want(configmap_rules(base) == {REL: None}, "default: ConfigMaps are read in the release's namespace only")
    want({d["metadata"].get("namespace") for d in base} == {REL, None}, "default: nothing outside the release's namespace")
    for value in ("", None, REL):
        want(docs({"agentNamespace": value}) == base, f"agentNamespace {value!r} renders the default")

    moved = docs({"agentNamespace": NS})
    want(agent(moved) == NS, "moved: the Agent")
    want(env(moved)["AUTOPILOT_A2A_HOST"] == f"{SELF}.{NS}", "moved: the routing name")
    want(env(moved)["AUTOPILOT_A2A_URL"] == env(base)["AUTOPILOT_A2A_URL"], "moved: the gateway's address stays")
    want(env(moved)["KAGENT_QUESTIONS_EXCLUDE_AGENTS"] == f"{NS}/{SELF},{REL}/{SELF}", "moved: both names are excluded")
    want(env(moved)["NAMESPACE"] == REL, "moved: the review's own objects stay")
    want(configmap_rules(moved) == {NS: None}, "moved: ConfigMaps are read in the assistants' namespace only")
    there = sorted((d["kind"], d["metadata"]["name"]) for d in moved if d["metadata"].get("namespace") == NS)
    role = f"nightly-review-{REL}-prompts"
    want(there == [("Agent", SELF), ("Role", role), ("RoleBinding", role)], f"moved: only these objects are there: {there}")
    bind = next((d for d in moved if d["kind"] == "RoleBinding" and d["metadata"]["name"] == role), None)
    want(bind is not None and bind["roleRef"]["name"] == role and bind["subjects"] == [{"kind": "ServiceAccount", "name": "nightly-review", "namespace": REL}],
         "moved: the Role is bound to the review's own ServiceAccount")

    def ids(ds, ns):
        return {(d["kind"], d["metadata"]["name"]) for d in ds if d["metadata"].get("namespace") == ns}
    want(ids(base, REL) - ids(moved, REL) == {("Agent", SELF)} and ids(moved, REL) <= ids(base, REL), "moved: only the Agent leaves the release's namespace")
    want(ids(base, None) == ids(moved, None), "moved: the cluster-wide objects are the same")
    want(not any("secrets" in r.get("resources", []) for d in moved for r in d.get("rules") or []), "moved: no right on Secrets")

    named = {"config": {"agentAnalysis": {"promptConfigMaps": ["prompts-a"]}}}
    want(configmap_rules(docs(named)) == {REL: ["prompts-a"]}, "named ConfigMaps, default namespace")
    want(configmap_rules(docs({**named, "agentNamespace": NS})) == {NS: ["prompts-a"]}, "named ConfigMaps, moved")
    off = docs({"agentNamespace": NS, "config": {"agentAnalysis": {"maxAgents": 0}}})
    want(configmap_rules(off) == {} and ids(off, NS) == {("Agent", SELF)}, "analysis off: no right on ConfigMaps, no Role there")
    want(render(chart, {"agentNamespace": "Not_A_Namespace"})[0] is None, "the schema refuses what cannot be a namespace")
    return bad


def main(chart):
    helper = '{{ include "nightly-review.agentNamespace" . }}'
    # (what is taken out, file, text, replacement)
    mutations = [
        ("the Agent's namespace", "agent.yaml", "namespace: " + helper, "namespace: {{ .Release.Namespace }}"),
        ("the routing name", "cronjob.yaml", '.Values.reviewer.name (include "nightly-review.agentNamespace" .)', ".Values.reviewer.name .Release.Namespace"),
        ("the second excluded name", "cronjob.yaml", "{{- if ne $agentNs .Release.Namespace }}", "{{- if false }}"),
        ("the Role's condition in the release's namespace", "rbac.yaml", '{{- if eq (include "nightly-review.agentNamespace" .) .Release.Namespace }}', "{{- if true }}"),
        ("the Role in the assistants' namespace", "rbac.yaml", '(ne (include "nightly-review.agentNamespace" .) .Release.Namespace) }}', "false }}"),
    ]
    failed = 0
    tmp = tempfile.mkdtemp()
    try:
        c = os.path.join(tmp, "chart")
        shutil.copytree(chart, c)
        p = os.path.join(c, "Chart.yaml")
        s = open(p).read().replace("CHART_VERSION", "1.2.3")
        open(p, "w").write(s)
        bad = problems(c)
        for b in bad:
            print("FAIL", b)
        failed += len(bad)
        for what, name, old, new in mutations:
            f = os.path.join(c, "templates", name)
            before = open(f).read()
            if before.count(old) != 1:
                print(f"FAIL counter-check, {what}: the text is there {before.count(old)} times, not once")
                failed += 1
                continue
            open(f, "w").write(before.replace(old, new))
            red = problems(c)
            open(f, "w").write(before)
            print(("ok   " if red else "FAIL ") + f"counter-check, {what}: {red[0] if red else 'nothing noticed it'}")
            failed += not red
    finally:
        shutil.rmtree(tmp)
    print("PASS" if not failed else f"{failed} failure(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
