#!/usr/bin/env python3
"""Render test for the CronJob's OpenTelemetry environment (values.otel).

usage: hack/test-otel-env.py <chart dir>

Renders the chart and asserts on the CronJob's container env:
  - defaults (and otel.enabled=false): NO OTEL_* variable, no HOST_IP, no SERVICE_VERSION: the pod is
    the pre-OTel pod;
  - `otel: null` and an absent key render the same as off (no nil-pointer failure);
  - otel.enabled=true: every variable, with OTEL_EXPORTER_OTLP_ENDPOINT = http://$(HOST_IP):4318, HOST_IP
    declared BEFORE it (Kubernetes expands $(VAR) only from an earlier variable), the sampler and service
    name from values, SERVICE_VERSION the image tag (or the chart's appVersion);
  - otel.tracesSampler / otel.serviceName overrides reach the env;
  - the values.schema.json rejects an unknown otel key, a non-boolean enabled and an unknown sampler;
  - values.yaml declares otel.enabled as an explicit false, and the schema carries no `default` under
    otel that values.yaml does not also carry with the same value (core-provider turns a schema default
    into an instance value).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

NS = "krateo-system"
WANT_ON = {
    "OTEL_ENABLED": "true",
    "OTEL_TRACING_ENABLED": "true",
    "OTEL_EXPORTER_OTLP_ENDPOINT": "http://$(HOST_IP):4318",
    "OTEL_TRACES_SAMPLER": "parentbased_always_on",
    "OTEL_SERVICE_NAME": "nightly-review",
    "SERVICE_VERSION": "1.2.3",
}


def main(chart):
    tmp = tempfile.mkdtemp()
    try:
        c = os.path.join(tmp, "chart")
        shutil.copytree(chart, c)
        p = os.path.join(c, "Chart.yaml")
        s = open(p).read()
        for ph in ("CHART_VERSION", "APP_VERSION", "SOURCE_REF"):
            s = s.replace(ph, "0.0.0")
        open(p, "w").write(s)

        def render(values, check=True):
            f = os.path.join(tmp, "values.yaml")
            open(f, "w").write(values)
            r = subprocess.run(["helm", "template", "smoke", c, "-n", NS, "-f", f], capture_output=True, text=True)
            if check and r.returncode != 0:
                sys.exit(f"helm template failed:\n{r.stderr}")
            return r

        def env(values):
            """The CronJob container's env, in order, as [(name, entry)]."""
            for d in yaml.safe_load_all(render(values).stdout):
                if d and d.get("kind") == "CronJob":
                    c0 = d["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
                    return c0.get("env", [])
            sys.exit("no CronJob rendered")

        def otel_names(entries):
            return [e["name"] for e in entries
                    if e["name"].startswith("OTEL_") or e["name"] in ("HOST_IP", "SERVICE_VERSION")]

        fails = []

        for name, values in [("defaults", "{}\n"), ("enabled false", "otel:\n  enabled: false\n"),
                             ("otel null", "otel: null\n"), ("enabled null", "otel:\n  enabled: null\n")]:
            got = otel_names(env(values))
            if got:
                fails.append(f"{name}: OTEL env rendered while off: {got}")

        on = env("otel:\n  enabled: true\nimage:\n  tag: 1.2.3\n")
        by = {e["name"]: e for e in on}
        for k, v in WANT_ON.items():
            if by.get(k, {}).get("value") != v:
                fails.append(f"enabled: {k} = {by.get(k)!r}, want {v!r}")
        if by.get("HOST_IP", {}).get("valueFrom", {}).get("fieldRef", {}).get("fieldPath") != "status.hostIP":
            fails.append(f"enabled: HOST_IP = {by.get('HOST_IP')!r}, want the node's status.hostIP")
        names = [e["name"] for e in on]
        if "HOST_IP" in names and "OTEL_EXPORTER_OTLP_ENDPOINT" in names \
                and names.index("HOST_IP") > names.index("OTEL_EXPORTER_OTLP_ENDPOINT"):
            fails.append("enabled: HOST_IP is declared after the endpoint that expands it")
        if "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT" in names:
            fails.append("enabled: the chart sets the traces-specific endpoint, which would win over the base")
        if len(names) != len(set(names)):
            fails.append(f"enabled: duplicate env names: {names}")

        over = {e["name"]: e.get("value") for e in env(
            "otel:\n  enabled: true\n  tracesSampler: parentbased_traceidratio\n  serviceName: nr-test\n")}
        if over.get("OTEL_TRACES_SAMPLER") != "parentbased_traceidratio" or over.get("OTEL_SERVICE_NAME") != "nr-test":
            fails.append(f"overrides did not reach the env: {over}")
        # An install whose values lack tracesSampler / serviceName still gets the documented defaults.
        sparse = {e["name"]: e.get("value") for e in env("otel:\n  enabled: true\n  tracesSampler: null\n  serviceName: null\n")}
        if sparse.get("OTEL_TRACES_SAMPLER") != "parentbased_always_on" or sparse.get("OTEL_SERVICE_NAME") != "nightly-review":
            fails.append(f"nulls did not fall back to the defaults: {sparse}")
        # Nothing else in the container's env moved when tracing was switched on.
        before = [e for e in env("{}\n") if e["name"] not in set(otel_names(on))]
        after = [e for e in on if e["name"] not in set(otel_names(on))]
        if before != after:
            fails.append("enabling tracing changed an env entry that is not an OTEL one")

        for bad, why in [("otel:\n  enable: true\n", "unknown key"), ("otel:\n  enabled: yes-please\n", "non-boolean enabled"),
                         ("otel:\n  enabled: true\n  tracesSampler: sometimes\n", "unknown sampler")]:
            r = render(bad, check=False)
            if r.returncode == 0:
                fails.append(f"the schema accepted {why}")

        schema = json.load(open(os.path.join(chart, "values.schema.json")))
        values = yaml.safe_load(open(os.path.join(chart, "values.yaml")))
        if values.get("otel", {}).get("enabled") is not False:
            fails.append(f"values.yaml otel.enabled = {values.get('otel', {}).get('enabled')!r}, want an explicit false")
        for key, spec in schema["properties"]["otel"]["properties"].items():
            if "default" in spec and spec["default"] != values["otel"].get(key):
                fails.append(f"schema default for otel.{key} ({spec['default']!r}) differs from values.yaml "
                             f"({values['otel'].get(key)!r})")
            if "default" in spec:
                fails.append(f"otel.{key} carries a schema default; it would become an instance value")

        for f in fails:
            print("FAIL", f)
        print("PASS" if not fails else f"{len(fails)} failure(s)")
        return 1 if fails else 0
    finally:
        shutil.rmtree(tmp)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
