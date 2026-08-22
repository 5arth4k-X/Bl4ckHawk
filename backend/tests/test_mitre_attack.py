from app.services import mitre_attack


def test_known_family_maps_to_techniques(monkeypatch):
    # Force the fallback table so this test is deterministic regardless of
    # whether a live-synced cache happens to exist on disk.
    monkeypatch.setattr(mitre_attack.mitre_sync, "load_cache", lambda: None)

    result = mitre_attack.map_families_to_techniques(["Emotet"])
    ids = {t["id"] for t in result["techniques"]}
    assert "T1566" in ids  # Phishing
    assert result["data_source"] == "built-in fallback table (run mitre_sync to update)"
    assert len(result["recommendations"]) == len(result["techniques"])


def test_unknown_family_maps_to_nothing(monkeypatch):
    monkeypatch.setattr(mitre_attack.mitre_sync, "load_cache", lambda: None)
    result = mitre_attack.map_families_to_techniques(["TotallyMadeUpFamilyXYZ"])
    assert result["techniques"] == []
    assert result["recommendations"] == []


def test_family_name_normalization(monkeypatch):
    """'Cobalt Strike' and 'cobaltstrike' should resolve to the same entry."""
    monkeypatch.setattr(mitre_attack.mitre_sync, "load_cache", lambda: None)
    a = mitre_attack.map_families_to_techniques(["Cobalt Strike"])
    b = mitre_attack.map_families_to_techniques(["cobaltstrike"])
    assert {t["id"] for t in a["techniques"]} == {t["id"] for t in b["techniques"]}
    assert len(a["techniques"]) > 0


def test_live_cache_takes_priority_when_present(monkeypatch):
    fake_cache = {
        "techniques": {"T9999": {"name": "Fake Technique", "tactic": "Testing"}},
        "family_technique_map": {"fakefamily": ["T9999"]},
    }
    monkeypatch.setattr(mitre_attack.mitre_sync, "load_cache", lambda: fake_cache)
    result = mitre_attack.map_families_to_techniques(["FakeFamily"])
    assert result["data_source"] == "live MITRE ATT&CK sync"
    assert result["techniques"] == [{"id": "T9999", "name": "Fake Technique", "tactic": "Testing"}]
