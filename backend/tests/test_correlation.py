"""Regression tests for the second audit pass fix to Module 5: the
correlation engine used to match malware-family tags on exact string
equality only, and had no notion of shared infrastructure — meaning
large multi-tenant providers (Cloudflare, Azure) almost never correlated
with anything, while casing mismatches between sources ("Emotet" vs
"emotet") silently broke otherwise-genuine matches.
"""
from app.database import get_db
from app.models.ioc import IOC


def _insert(db_session, **kwargs):
    record = IOC(ioc_type=kwargs.pop("ioc_type"), ioc_value=kwargs.pop("ioc_value"), **kwargs)
    db_session.add(record)
    db_session.commit()
    return record


def _get_test_db(client):
    override = client.app.dependency_overrides[get_db]
    return next(override())


def test_tags_correlate_regardless_of_casing(client):
    db = _get_test_db(client)
    _insert(db, ioc_type="sha256", ioc_value="aaa", tags=["Emotet"], origin="manual", status="enriched")
    _insert(db, ioc_type="sha256", ioc_value="bbb", tags=["emotet"], origin="manual", status="enriched")

    resp = client.post("/api/ioc/correlate", json=["aaa", "bbb"])
    assert resp.status_code == 200
    data = resp.json()
    assert any(e["kind"] == "malware_family" for e in data["edges"])
    assert {"aaa", "bbb"} == set(data["shared_malware_families"][0]["members"])


def test_shared_asn_correlates_even_with_no_malware_tag(client):
    """This is the Cloudflare/Microsoft case: two IPs on the same
    large-provider ASN, neither with a malware-family tag, should still
    show a relationship via shared infrastructure."""
    db = _get_test_db(client)
    _insert(
        db, ioc_type="ipv4", ioc_value="1.1.1.1", tags=[], origin="manual", status="enriched",
        source_summary={"ipinfo": {"org": "AS13335 Cloudflare, Inc."}},
    )
    _insert(
        db, ioc_type="ipv4", ioc_value="1.0.0.1", tags=[], origin="manual", status="enriched",
        source_summary={"ipinfo": {"org": "AS13335 Cloudflare, Inc."}},
    )

    resp = client.post("/api/ioc/correlate", json=["1.1.1.1", "1.0.0.1"])
    assert resp.status_code == 200
    data = resp.json()
    assert any(e["kind"] == "infrastructure" for e in data["edges"])
    assert len(data["shared_infrastructure"]) == 1


def test_unanalyzed_indicator_is_reported_not_silently_dropped(client):
    db = _get_test_db(client)
    _insert(db, ioc_type="ipv4", ioc_value="2.2.2.2", tags=[], origin="manual", status="enriched")

    resp = client.post("/api/ioc/correlate", json=["2.2.2.2", "never-analyzed.example"])
    assert resp.status_code == 200
    data = resp.json()
    assert data["unmatched"] == ["never-analyzed.example"]


def test_common_tag_is_flagged_not_hidden(client):
    """A tag shared by most of the compared set is still shown as an edge
    — just labeled `common` so the analyst can judge it, instead of being
    silently dropped or presented as equally meaningful as a tight link."""
    db = _get_test_db(client)
    for i in range(4):
        _insert(db, ioc_type="ipv4", ioc_value=f"3.3.3.{i}", tags=["genericpulsetag"], origin="manual", status="enriched")

    resp = client.post("/api/ioc/correlate", json=[f"3.3.3.{i}" for i in range(4)])
    assert resp.status_code == 200
    data = resp.json()
    assert data["shared_malware_families"][0]["common"] is True
