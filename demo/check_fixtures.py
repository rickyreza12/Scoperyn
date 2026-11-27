"""Validate the synthetic scenario catalog; does not exercise the gateway."""
import json
from pathlib import Path

CATALOG = Path(__file__).resolve().parents[1] / "fixtures" / "benchoryx" / "scenarios.json"


def main():
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    assert catalog["schema_version"] == 1
    cases = catalog["cases"]
    ids = set()
    labels = set()
    for case in cases:
        case_id = case["id"]
        assert case_id not in ids, case_id
        ids.add(case_id)
        labels.add(case["category"])
        assert case["expected_decision"] in {"allow", "deny", "require_approval"}, case_id
        assert case["request"]["tenant"].startswith("synthetic-"), case_id
        assert case["request"]["agent"].startswith("synthetic-"), case_id
        assert case["reason"], case_id
    assert labels == {"vulnerable", "fixed", "near-miss", "legitimate"}
    print(f"Validated {len(cases)} synthetic scenarios (catalog only).")


if __name__ == "__main__":
    main()
