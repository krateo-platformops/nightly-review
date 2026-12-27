#!/usr/bin/env python3
"""Render test for the login of kagent's Postgres and its TLS values.

usage: hack/test-kagent-db.py <chart dir>

  - no Secret named: no login variable at all, TLS mode "disable";
  - a Secret named: both keys are optional references, and its name is passed on, so that a run can say the
    login is not filled yet;
  - the CA: mounted from the named key, optional, and only then a path in the environment;
  - a CA named while the TLS mode is "disable", set or left out, is refused with a message naming both values;
  - the schema refuses an unknown TLS mode, and carries no default for the new values.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

fails = []


def check(ok, text):
    print(("PASS  " if ok else "FAIL  ") + text)
    if not ok:
        fails.append(text)


def main(chart):
    tmp = tempfile.mkdtemp()
    try:
        c = os.path.join(tmp, "chart")
        shutil.copytree(chart, c)
        p = os.path.join(c, "Chart.yaml")
        s = open(p).read().replace("CHART_VERSION", "1.2.3")
        open(p, "w").write(s)

        def render(values):
            return subprocess.run(["helm", "template", "nightly-review", c, "-n", "krateo-system", "-f", "-"],
                                  input=yaml.safe_dump(values), capture_output=True, text=True)

        def pod(values):
            r = render(values)
            if r.returncode != 0:
                sys.exit(f"helm template failed: {r.stderr}")
            job = next(d for d in yaml.safe_load_all(r.stdout) if d and d["kind"] == "CronJob")
            spec = job["spec"]["jobTemplate"]["spec"]["template"]["spec"]
            return {e["name"]: e for e in spec["containers"][0]["env"]}, spec

        env, spec = pod({})
        check(not {"KAGENT_DB_USER", "KAGENT_DB_PASSWORD", "KAGENT_DB_LOGIN_SECRET", "KAGENT_DB_SSL_ROOT_CERT"} & set(env), "default: no login and no CA")
        check(env["KAGENT_DB_SSL_MODE"]["value"] == "disable", "default: TLS mode disable")
        check(all(v["name"] != "kagent-db-ca" for v in spec.get("volumes") or []), "default: no CA volume")

        env, _ = pod({"secrets": {"kagentDb": {"name": "db-login"}}})
        for var, key in (("KAGENT_DB_USER", "username"), ("KAGENT_DB_PASSWORD", "password")):
            check(env[var]["valueFrom"]["secretKeyRef"] == {"name": "db-login", "key": key, "optional": True}, f"{var}: an optional reference")
        check(env["KAGENT_DB_LOGIN_SECRET"]["value"] == "db-login", "the Secret's name is passed on")

        env, spec = pod({"config": {"kagentDbSslMode": "verify-full"}, "secrets": {"kagentDbCa": {"name": "db-ca", "key": "root.pem"}}})
        check(env["KAGENT_DB_SSL_MODE"]["value"] == "verify-full", "TLS mode verify-full")
        vol = [v for v in spec["volumes"] if v["name"] == "kagent-db-ca"]
        check(len(vol) == 1 and vol[0]["secret"] == {"secretName": "db-ca", "optional": True, "items": [{"key": "root.pem", "path": "ca.crt"}]}, "the CA is mounted from its key")
        _, cm = pod({"config": {"kagentDbSslMode": "verify-full"}, "secrets": {"kagentDbCa": {"kind": "ConfigMap", "name": "db-ca"}}})
        vol = [v for v in cm["volumes"] if v["name"] == "kagent-db-ca"]
        check(vol == [{"name": "kagent-db-ca", "configMap": {"name": "db-ca", "optional": True, "items": [{"key": "ca.crt", "path": "ca.crt"}]}}], "the CA from a ConfigMap")
        check(render({"config": {"kagentDbSslMode": "verify-full"}, "secrets": {"kagentDbCa": {"kind": "Pod", "name": "x"}}}).returncode != 0, "the schema refuses another kind")
        mount = [m for m in spec["containers"][0]["volumeMounts"] if m["name"] == "kagent-db-ca"]
        check(len(mount) == 1 and env["KAGENT_DB_SSL_ROOT_CERT"]["value"] == mount[0]["mountPath"] + "/ca.crt", "the path is the mounted file")

        for what, config in (("left out", {}), ("disable", {"kagentDbSslMode": "disable"})):
            r = render({"config": config, "secrets": {"kagentDbCa": {"name": "db-ca"}}})
            check(r.returncode != 0 and "secrets.kagentDbCa names a CA certificate but config.kagentDbSslMode" in r.stderr, f"a CA with the TLS mode {what} is refused, and the message says why")
        for mode in ("require", "verify-ca"):
            check(render({"config": {"kagentDbSslMode": mode}, "secrets": {"kagentDbCa": {"name": "db-ca"}}}).returncode == 0, f"a CA with the TLS mode {mode} renders")
        one, _ = pod({"config": {"kagentDbSslMode": "verify-full"}, "secrets": {"kagentDb": {"name": "db"}, "kagentDbCa": {"name": "db"}}})
        check(one["KAGENT_DB_USER"]["valueFrom"]["secretKeyRef"]["name"] == "db" and "KAGENT_DB_SSL_ROOT_CERT" in one, "login and CA from one Secret")

        check(render({"config": {"kagentDbSslMode": "prefer"}}).returncode != 0, "the schema refuses an unknown TLS mode")
        props = json.load(open(os.path.join(chart, "values.schema.json")))["properties"]
        new = [props["config"]["properties"]["kagentDbSslMode"], props["secrets"]["properties"]["kagentDbCa"]]
        check('"default"' not in json.dumps(new), "the schema sets no default for the new values")
    finally:
        shutil.rmtree(tmp)
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
