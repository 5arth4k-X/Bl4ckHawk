"""Regression test for the second audit pass fix: MITRE ATT&CK mapping was
computed by enrich_ioc() and then dropped before the schema/API exposed
it, and there was no standalone route for the technique library either.
"""


def test_mitre_techniques_endpoint_exists_and_has_data(client):
    resp = client.get("/api/mitre/techniques")
    assert resp.status_code == 200
    data = resp.json()
    assert data["technique_count"] > 0
    assert len(data["tactics"]) > 0
    assert "data_source" in data


def test_mitre_map_endpoint(client):
    resp = client.get("/api/mitre/map?families=Emotet")
    assert resp.status_code == 200


def test_analyze_response_includes_mitre_attack_field(client):
    resp = client.post("/api/ioc/analyze", json={"value": "9.9.9.9"})
    assert resp.status_code == 200
    assert "mitre_attack" in resp.json()
