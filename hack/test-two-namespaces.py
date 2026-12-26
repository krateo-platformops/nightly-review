#!/usr/bin/env python3
"""Render test: two installations in two namespaces share no object, and the definitions stay when their release is deleted.

usage: hack/test-two-namespaces.py <chart dir> <crds chart dir>

  - no object of the one render has the kind, namespace and name of an object of the other;
  - every binding (RBAC and admission) names a role or policy of its own render, and a ServiceAccount of its own namespace;
  - each admission policy covers its release's namespace only and exempts the ServiceAccount the CronJob runs as;
  - both definitions carry helm.sh/resource-policy: keep.
"""
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

RBAC = "rbac.authorization.k8s.io"
MUTATING = "admissionregistration.k8s.io/v1/MutatingAdmissionPolicy"


def render(chart, ns, *args):
    tmp = tempfile.mkdtemp()
    try:
        c = os.path.join(tmp, "chart")
        shutil.copytree(chart, c)
        p = os.path.join(c, "Chart.yaml")
        s = open(p).read()
        for ph in ("CHART_VERSION", "APP_VERSION", "SOURCE_REF"):
            s = s.replace(ph, "0.0.0")
        open(p, "w").write(s)
        r = subprocess.run(["helm", "template", "smoke", c, "-n", ns, "--api-versions", MUTATING, *args], capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"helm template failed:\n{r.stderr}")
        return [d for d in yaml.safe_load_all(r.stdout) if d]
    finally:
        shutil.rmtree(tmp)


def ident(d):
    return d["kind"], d["metadata"].get("namespace"), d["metadata"]["name"]


def main(chart, crds):
    fails = []
    copies = {ns: render(chart, ns, "--set", "dryRun=false") for ns in ("one", "two")}
    shared = {ident(d) for d in copies["one"]} & {ident(d) for d in copies["two"]}
    if shared:
        fails.append(f"both installations render {sorted(map(str, shared))}")
    for ns, docs in copies.items():
        names = {ident(d) for d in docs}
        cluster = [d for d in docs if not d["metadata"].get("namespace")]
        kinds = {d["kind"] for d in cluster}
        want = {"ClusterRole", "ClusterRoleBinding", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"}
        if kinds != want:
            fails.append(f"{ns}: cluster-scoped kinds {sorted(kinds)}, want {sorted(want)}")
        account = next(d for d in docs if d["kind"] == "CronJob")["spec"]["jobTemplate"]["spec"]["template"]["spec"]["serviceAccountName"]
        for d in docs:
            if d["kind"] in ("ClusterRoleBinding", "RoleBinding"):
                ref = d["roleRef"]
                if (ref["kind"], None if ref["kind"] == "ClusterRole" else ns, ref["name"]) not in names:
                    fails.append(f"{ns}: {ident(d)} names {ref['name']}, which this render does not have")
                fails += [f"{ns}: {ident(d)} binds {s}" for s in d["subjects"] if s["kind"] == "ServiceAccount" and s["namespace"] != ns]
            elif d["kind"].endswith("AdmissionPolicyBinding"):
                if (d["kind"][:-len("Binding")], None, d["spec"]["policyName"]) not in names:
                    fails.append(f"{ns}: {ident(d)} names {d['spec']['policyName']}, which this render does not have")
            elif d["kind"].endswith("AdmissionPolicy"):
                sel = d["spec"]["matchConstraints"].get("namespaceSelector")
                if sel != {"matchLabels": {"kubernetes.io/metadata.name": ns}}:
                    fails.append(f"{ns}: {ident(d)} covers {sel}")
                if not any(f'"system:serviceaccount:{ns}:{account}"' in c["expression"] for c in d["spec"]["matchConditions"]):
                    fails.append(f"{ns}: {ident(d)} does not exempt {account}")
    defs = [d for d in render(crds, "one") if d["kind"] == "CustomResourceDefinition"]
    if len(defs) != 2:
        fails.append(f"{len(defs)} definitions, want 2")
    fails += [f"{d['metadata']['name']} has no resource-policy keep" for d in defs if (d["metadata"].get("annotations") or {}).get("helm.sh/resource-policy") != "keep"]
    for f in fails:
        print("FAIL", f)
    print("PASS" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
