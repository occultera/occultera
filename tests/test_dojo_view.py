"""Vulnerabilities page: what DefectDojo holds (app/dojo_view.py). Field and filter names as in DefectDojo 3.5.300."""
import httpx
import pytest

from app import dojo_view
from app.config import DefectDojoCfg
from app.dojo import DojoError

CFG = DefectDojoCfg(url="http://dojo.sec.svc", token="t", product_type="infra")


def finding(i, sev="Critical", scanner="Trivy Operator Scan"):
    return {"id": i, "title": f"CVE-2026-{i}: openssl", "severity": sev, "component_name": "openssl", "component_version": "3.0",
            "age": 12, "sla_days_remaining": -3, "vulnerability_ids": [{"vulnerability_id": f"CVE-2026-{i}"}],
            "test_type_name": scanner, "related_fields": {"test": {"engagement": {"product": {"id": 9, "name": "api"}}}}}


def server(seen, status=200):
    counts = {"Critical": 60, "High": 200, "Medium": 0, "Low": 0}

    def handle(req):
        q = dict(req.url.params)
        assert req.method == "GET"
        if status != 200:
            return httpx.Response(status, text="no")
        if "product_types" in req.url.path:
            return httpx.Response(200, json={"results": [{"id": 3, "name": "infra-old"}, {"id": 4, "name": "infra"}]})
        if req.url.path.endswith("/products/"):
            assert q["prod_type"] == "4"
            return httpx.Response(200, json={"results": [{"id": 9, "name": "api"}]})
        seen.append(q)
        assert q["test__engagement__product__prod_type"] == "4"              # never the whole DefectDojo
        if "risk_accepted" in q:
            return httpx.Response(200, json={"count": 5, "results": []})
        assert q["active"] == "true" and q["duplicate"] == "false"
        n = counts[q["severity"]] if "severity" in q else 260
        off = int(q.get("offset", 0))
        return httpx.Response(200, json={"count": n, "results": [finding(i) for i in range(off, min(n, off + int(q["limit"])))]})
    return httpx.MockTransport(handle)


@pytest.fixture(autouse=True)
def _no_cache():
    dojo_view._cache.clear()


async def test_counts_rows_paging_and_cache():
    seen: list = []
    v = await dojo_view.load("e", CFG, "Critical", 9, 1, server(seen))
    assert v["counts"] == {"Critical": 60, "High": 200, "Medium": 0, "Low": 0} and v["accepted"] == 5
    assert (v["first"], v["last"], v["total"], v["more"]) == (51, 60, 60, False)
    r = v["rows"][0]
    assert (r["product"], r["source"], r["severity"], r["sla"], r["url"]) == ("api", "Trivy Operator Scan", "critical", -3, "")
    assert all(q["test__engagement__product"] == "9" for q in seen)
    n = len(seen)
    await dojo_view.load("e", CFG, "Critical", 9, 1, server(seen))
    assert len(seen) == n


async def test_errors_name_the_cause():
    with pytest.raises(DojoError, match="403"):
        await dojo_view.load("e", CFG, transport=server([], 403))
    with pytest.raises(DojoError, match="does not exist"):
        await dojo_view.load("e", CFG.model_copy(update={"product_type": "typo"}), transport=server([]))


def test_own_export_is_shown_as_wazuh():
    f = finding(1, scanner="Generic Findings Import")
    assert dojo_view._row(f, "")["source"] == "Generic Findings Import"
    f["related_fields"]["test"]["title"] = "occultera-prod"
    assert dojo_view._row(f, "https://d.example.com") | {"source": "Wazuh", "url": "https://d.example.com/finding/1"} == \
        dojo_view._row(f, "https://d.example.com")


def test_links_only_to_an_address_the_browser_can_open():
    assert dojo_view.link_base(CFG) == ""
    assert dojo_view.link_base(CFG.model_copy(update={"ui_url": "https://dojo.example.com/"})) == "https://dojo.example.com"
    assert dojo_view.link_base(CFG.model_copy(update={"url": "https://dojo.example.com"})) == "https://dojo.example.com"
