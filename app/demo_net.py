# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Every external system of the demo, in memory: Prometheus, Loki, Kubernetes, DefectDojo, chat channels, tickets, S3.

``DemoNet`` answers the HTTP calls of the real clients, so the demo runs the same code as an installation and nothing
leaves the process. All names, addresses and numbers are invented; hosts end in ``.demo.invalid``, which never resolves.
"""
from __future__ import annotations

import json
import random
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from .backupcfg import S3Cfg
from .config import DefectDojoCfg
from .config.models import JiraCfg, ZammadCfg
from .demo_pulse import DEMO_ALERTS
from .notify import NotifyCfg
from .services import Clusters
from .sources import Kubernetes, Loki, Prometheus

PODS = [  # namespace, name, image, node, restarts, state
    ("shop", "web-5d7f9c8b4-q8w2e", "registry.example.com/shop/web:4.12.0", "k8s-w1", 6, "Running"),
    ("shop", "api-gateway-6f5b7d9c8-m4n7p", "registry.example.com/shop/api-gateway:2.8.1", "k8s-w2", 0, "Running"),
    ("erp", "report-export-7c9d8b6f5-x2k4p", "registry.example.com/erp/report-export:1.9.3", "k8s-w1", 41, "CrashLoopBackOff"),
    ("erp", "invoice-worker-79c5d4f6b-t9r3s", "registry.example.com/erp/invoice-worker:3.1.0", "k8s-w2", 1, "Running"),
    ("data", "kafka-broker-0", "registry.example.com/data/kafka:3.9.1", "k8s-w2", 0, "Running"),
    ("auth", "sso-7b6c5d4f8-j2h5k", "registry.example.com/auth/sso:26.4.2", "k8s-w1", 0, "Running"),
]
NODES = [("k8s-cp1", True), ("k8s-w1", True), ("k8s-w2", True)]
LOGS = [  # namespace, app, minutes ago, line
    ("erp", "report-export", 3, "level=error msg=\"upload failed\" bucket=exports err=\"403 AccessDenied\""),
    ("erp", "report-export", 3, "panic: runtime error: invalid memory address or nil pointer dereference"),
    ("erp", "report-export", 9, "level=info msg=\"export started\" job=monthly-2026-12 rows=184220"),
    ("erp", "invoice-worker", 6, "level=warn msg=\"retry\" queue=invoices attempt=3"),
    ("shop", "web", 2, "203.0.113.10 - - \"GET /.env HTTP/1.1\" 404 153 \"-\" \"curl/8.5.0\""),
    ("shop", "web", 4, "203.0.113.45 - - \"GET /wp-login.php HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\""),
    ("shop", "api-gateway", 5, "level=warn msg=\"token rejected\" client=198.51.100.77 path=/v1/orders status=401"),
    ("auth", "sso", 7, "type=LOGIN_ERROR ipAddress=198.51.100.77 error=user_not_found"),
    ("data", "kafka", 12, "WARN Log directory /var/lib/kafka is 91% full"),
]
SCANNED = [("shop-web", 14), ("shop-api-gateway", 9), ("erp-report-export", 21), ("erp-invoice-worker", 6)]
LIBS = [("openssl", "3.0.13"), ("libxml2", "2.9.14"), ("curl", "8.5.0"), ("zlib", "1.3.1"), ("log4j-core", "2.17.0"),
        ("spring-web", "6.1.3"), ("lodash", "4.17.20"), ("glibc", "2.39")]


def _z(minutes: float = 0) -> str:
    return (datetime.now(UTC) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _url(name: str) -> str:
    return f"https://{name}.demo.invalid"


def connect(settings: Any) -> None:
    """Add every integration the configuration does not have. In code, not in config/demo.yaml: a demo that runs with its
    own (older) copy of that file shows the same as the image."""
    if not settings.notify.channels:
        settings.notify = NotifyCfg.model_validate({
            **settings.notify.model_dump(), "on_run_summary": True, "slack": {"webhook_url": _url("slack")},
            "teams": {"webhook_url": _url("teams")}, "webhook": {"url": _url("webhook")}})
    if not settings.backup.s3.enabled:
        settings.backup = settings.backup.model_copy(update={"s3": S3Cfg(
            endpoint=_url("s3"), bucket="occultera-demo", access_key="demo", secret_key="demo")})
    for env in settings.environments:
        sc = env.sources
        if not (sc.prometheus or sc.loki or sc.kubernetes.enabled):
            env.sources = type(sc).model_validate({
                "prometheus": {"name": "demo", "url": _url("prometheus")}, "loki": {"url": _url("loki")},
                "kubernetes": {"enabled": True, "in_cluster": False, "api_url": _url("kubernetes"), "token": "demo"}})
        if not (env.incident.zammad or env.incident.jira):
            env.incident = env.incident.model_copy(update={
                "zammad": ZammadCfg(url=_url("zammad"), token="demo"),
                "jira": JiraCfg(url=_url("jira"), email="demo@example.com", token="demo", project="SEC")})
        if not env.defectdojo.url:
            env.defectdojo = DefectDojoCfg(enabled=True, url=_url("defectdojo"), token="demo", product_type=env.id,
                                           min_severity="High", time="06:30")


class DemoPrometheus(Prometheus):
    demo = True          # app/pulse.py: the pulse page shows its fixed sample panels


class DemoNet:
    def __init__(self, settings: Any) -> None:
        connect(settings)
        self.transport = httpx.MockTransport(self)
        self.tests: dict[str, list[dict]] = {}          # DefectDojo product -> its findings
        self.types = [e.defectdojo.product_type for e in settings.environments]     # one per environment
        self.owner: dict[str, str] = {}                 # product Occultera created -> its product type
        self.tickets = 1041
        rnd = random.Random(7)
        for product, n in SCANNED:
            self.tests[product] = [self._scan(rnd, product, i) for i in range(n)]

    # ------------------------------------------------------------ clients for one environment
    def sources(self, env: Any) -> dict:
        """The clients ``services.build_sources`` would create, talking to this object."""
        sc, out = env.sources, {}
        if sc.prometheus:
            p = DemoPrometheus(sc.prometheus, self.transport)
            clusters = Clusters()
            clusters[sc.prometheus.name or "demo"] = p
            out.update(prometheus=p, clusters=clusters)
        if sc.loki:
            out["loki"] = Loki(sc.loki, self.transport)
        if sc.kubernetes.enabled:
            out["kubernetes"] = Kubernetes(sc.kubernetes, self.transport)
        return out

    def __call__(self, req: httpx.Request) -> httpx.Response:
        name = req.url.host.split(".")[0]
        handler = {"prometheus": self._prometheus, "loki": self._loki, "kubernetes": self._kubernetes,
                   "defectdojo": self._dojo, "zammad": self._ticket, "jira": self._ticket}.get(name)
        q = dict(req.url.params)
        return handler(req, req.url.path, q) if handler else httpx.Response(200, text="ok")   # chat, webhook, S3

    # ------------------------------------------------------------ Prometheus
    def _prometheus(self, req: httpx.Request, path: str, q: dict) -> httpx.Response:
        if path.endswith("/alerts"):
            return httpx.Response(200, json={"status": "success", "data": {"alerts": [
                {"labels": a["labels"], "annotations": a["annotations"], "state": "firing", "activeAt": a["active_at"]}
                for a in DEMO_ALERTS]}})
        expr, now = q.get("query", ""), time.time()
        if "count(up" in expr:
            rows = [({}, 42.0)]
        elif "restarts_total" in expr:
            rows = [({"namespace": ns, "pod": pod}, float(r)) for ns, pod, _, _, r, _ in PODS if r]
        elif re.search(r"\bup\b", expr):
            rows = [({"job": "node-exporter", "instance": n}, 1.0) for n, _ in NODES]
        elif "node_cpu" in expr or "node_load" in expr:
            rows = [({"instance": n}, 0.2 + 0.15 * i) for i, (n, _) in enumerate(NODES)]
        else:
            rows = []
        if path.endswith("/query_range"):
            series = [{"metric": m, "values": [[now - 60 * i, str(v)] for i in range(60, 0, -1)]} for m, v in rows]
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "matrix", "result": series}})
        vector = [{"metric": m, "value": [now, str(v)]} for m, v in rows]
        return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector", "result": vector}})

    # ------------------------------------------------------------ Loki
    def _loki(self, req: httpx.Request, path: str, q: dict) -> httpx.Response:
        if path.endswith("/labels"):
            return httpx.Response(200, json={"status": "success", "data": ["app", "namespace"]})
        if path.endswith("/values"):
            i = 1 if "/app/" in path else 0
            return httpx.Response(200, json={"status": "success", "data": sorted({x[i] for x in LOGS})})
        expr = q.get("query", "")
        want = dict(re.findall(r'(namespace|app)\s*=\s*"([^"]*)"', expr))
        texts = re.findall(r'\|=\s*"([^"]*)"', expr)
        rows = [x for x in LOGS if want.get("namespace", x[0]) == x[0] and want.get("app", x[1]) == x[1]
                and all(t in x[3] for t in texts)]
        if re.match(r"\s*(sum|count_over_time|rate|topk)\b", expr):
            res = [{"metric": want, "values": [[int(time.time()), str(len(rows))]]}]
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "matrix", "result": res}})
        streams = [{"stream": {"namespace": ns, "app": app}, "values": [[str(int((time.time() - 60 * m) * 1e9)), line]]}
                   for ns, app, m, line in rows]
        return httpx.Response(200, json={"status": "success", "data": {"resultType": "streams", "result": streams}})

    # ------------------------------------------------------------ Kubernetes
    def _kubernetes(self, req: httpx.Request, path: str, q: dict) -> httpx.Response:
        parts = path.strip("/").split("/")
        ns = parts[parts.index("namespaces") + 1] if "namespaces" in parts[:-1] else None
        if parts[-1] == "log":
            app = next((x[1] for x in LOGS if parts[-2].startswith(x[1])), "")
            return httpx.Response(200, text="\n".join(f"{_z(m)} {line}" for _, a, m, line in reversed(LOGS) if a == app))
        if parts[-1] == "nodes":
            items: list[dict] = [{"metadata": {"name": n, "creationTimestamp": "2026-03-02T09:00:00Z"}, "status": {
                "conditions": [{"type": "Ready", "status": "True" if ok else "False"}],
                "nodeInfo": {"kubeletVersion": "v1.35.2", "kernelVersion": "6.8.0-139-generic", "osImage": "Ubuntu 24.04.3 LTS"}}}
                for n, ok in NODES]
        elif parts[-1] == "events":
            items = [{"metadata": {"namespace": "erp"}, "type": "Warning", "reason": "BackOff", "count": 41, "lastTimestamp": _z(3),
                      "involvedObject": {"kind": "Pod", "name": PODS[2][1]}, "message": "Back-off restarting failed container"},
                     {"metadata": {"namespace": "data"}, "type": "Warning", "reason": "FreeDiskSpaceFailed", "count": 2,
                      "lastTimestamp": _z(55), "involvedObject": {"kind": "Node", "name": "k8s-w2"}, "message": "disk usage at 91%"}]
        elif parts[-1] == "namespaces":
            items = [{"metadata": {"name": n}, "status": {"phase": "Active"}} for n in sorted({p[0] for p in PODS})]
        elif parts[-1] == "deployments":
            items = [{"metadata": {"name": p[1].rsplit("-", 2)[0], "namespace": p[0]}, "spec": {
                "replicas": 1, "template": {"spec": {"containers": [{"image": p[2]}]}}},
                "status": {"readyReplicas": int(p[5] == "Running")}} for p in PODS if p[0] != "data"]
        else:
            items = [self._pod(p) for p in PODS] if "pods" in parts else []
            if parts[-1] != "pods" and "pods" in parts:
                one = next((x for x in items if x["metadata"]["name"] == parts[-1]), None)
                return httpx.Response(200, json=one) if one else httpx.Response(404, text="not found")
        return httpx.Response(200, json={"items": [i for i in items if not ns or i["metadata"].get("namespace") == ns]})

    @staticmethod
    def _pod(p: tuple) -> dict:
        ok = p[5] == "Running"
        state = {"running": {}} if ok else {"waiting": {"reason": p[5]}}
        c: dict[str, Any] = {"name": "app", "ready": ok, "restartCount": p[4], "state": state}
        if p[4]:
            c["lastState"] = {"terminated": {"reason": "Error", "exitCode": 2, "finishedAt": _z(3)}}
        return {"metadata": {"name": p[1], "namespace": p[0]}, "spec": {"nodeName": p[3], "containers": [{"image": p[2]}]},
                "status": {"phase": "Running", "startTime": _z(6000), "containerStatuses": [c]}}

    # ------------------------------------------------------------ DefectDojo
    @staticmethod
    def _scan(rnd: random.Random, product: str, i: int) -> dict:
        lib, version = LIBS[(i + len(product)) % len(LIBS)]
        sev = rnd.choices(["Critical", "High", "Medium", "Low"], [2, 6, 8, 4])[0]
        cve = f"CVE-2026-{rnd.randint(90000, 98999)}"
        return {"title": f"{cve} {lib} {version}", "severity": sev, "component_name": lib, "component_version": version,
                "vulnerability_ids": [cve], "age": rnd.randint(2, 125), "scan": "Trivy Scan", "test": "trivy",
                "risk_accepted": i % 9 == 4}

    def _products(self, ptype: str) -> list[tuple[int, str]]:
        """The scanned images belong to both environments, a Wazuh product only to its own."""
        t = self.types[int(ptype) - 1] if ptype.isdigit() and 0 < int(ptype) <= len(self.types) else ""
        return [(i, n) for i, n in enumerate(self.tests, 1) if self.owner.get(n, t) == t]

    def _found(self, ptype: str) -> list[dict]:
        limit = {"Critical": 15, "High": 30, "Medium": 90, "Low": 120}
        out = []
        for pid, product in self._products(ptype):
            for n, f in enumerate(self.tests[product]):
                out.append({**f, "id": pid * 10_000 + n, "active": not f.get("risk_accepted"), "pid": pid,
                            "sla_days_remaining": limit.get(f["severity"], 120) - f["age"], "test_type_name": f["scan"],
                            "vulnerability_ids": [{"vulnerability_id": x} for x in f["vulnerability_ids"]],
                            "related_fields": {"test": {"title": f["test"], "engagement": {"product": {"id": pid, "name": product}}}}})
        rank = ["Critical", "High", "Medium", "Low"]
        return sorted(out, key=lambda f: (rank.index(f["severity"]) if f["severity"] in rank else 9, f["sla_days_remaining"]))

    def _dojo(self, req: httpx.Request, path: str, q: dict) -> httpx.Response:
        if path.endswith("/product_types/"):
            return httpx.Response(200, json={"results": [
                {"id": i, "name": n} for i, n in enumerate(self.types, 1) if q.get("name", n) == n]})
        if path.endswith("/products/"):
            return httpx.Response(200, json={"results": [
                {"id": i, "name": n} for i, n in self._products(q.get("prod_type", "1"))]})
        if path.endswith("/reimport-scan/"):
            return self._reimport(req)
        rows = self._found(q.get("test__engagement__product__prod_type", "1"))
        if "risk_accepted" in q:
            rows = [f for f in rows if f.get("risk_accepted")]
        elif q.get("active") == "true":
            rows = [f for f in rows if f["active"]]
        if q.get("severity"):
            rows = [f for f in rows if f["severity"] == q["severity"]]
        if q.get("test__engagement__product"):
            rows = [f for f in rows if str(f["pid"]) == q["test__engagement__product"]]
        off, limit = int(q.get("offset", 0)), int(q.get("limit", 25))
        return httpx.Response(200, json={"count": len(rows), "results": rows[off:off + limit]})

    def _reimport(self, req: httpx.Request) -> httpx.Response:
        """Keep the findings Occultera sends, as DefectDojo would: what is missing from the file is closed."""
        body = req.read().decode("utf-8", "replace")

        def field(name: str) -> str:
            m = re.search(rf'name="{name}"\r\n\r\n(.*?)\r\n--', body, re.S)
            return m.group(1) if m else ""
        m = re.search(r'filename="[^"]*"\r\n(?:[^\r\n]+\r\n)*\r\n(.*?)\r\n--', body, re.S)
        found = json.loads(m.group(1))["findings"] if m else []
        now = datetime.now(UTC).date()

        def age(d: Any) -> int:
            try:
                return max(0, (now - datetime.fromisoformat(str(d)).date()).days)
            except ValueError:
                return 0
        product = field("product_name") or "Wazuh"
        self.owner[product] = field("product_type_name")
        self.tests[product] = [
            {"title": f["title"], "severity": f["severity"], "component_name": f.get("component_name"), "component_version": "",
             "vulnerability_ids": f.get("vulnerability_ids") or [], "age": age(f.get("date")), "scan": "Generic Findings Import",
             "test": field("test_title")} for f in found]
        return httpx.Response(201, json={"test_id": 7, "test": 7, "statistics": {}})

    # ------------------------------------------------------------ tickets
    def _ticket(self, req: httpx.Request, path: str, q: dict) -> httpx.Response:
        self.tickets += 1
        n = self.tickets
        return httpx.Response(201, json={"id": n, "number": str(n), "key": f"SEC-{n}"})
