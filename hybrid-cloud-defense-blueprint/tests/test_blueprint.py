"""Automated tests for the Hybrid Cloud Layered Defense Blueprint."""

from __future__ import annotations

import sys
from pathlib import Path

BLUEPRINT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BLUEPRINT_ROOT))

from validator.blueprint_validator import (
    check_drawio_diagram,
    check_firewall_boundaries,
    check_non_overlapping_cidrs,
    validate_blueprint,
)


def test_blueprint_passes_all_validations():
    report = validate_blueprint(BLUEPRINT_ROOT)
    assert report["valid"] is True, f"Blueprint validation errors: {report['errors']}"
    assert report["summary"]["zones"] >= 9
    assert report["summary"]["rules"] >= 15
    assert report["summary"]["threats"] >= 5


def test_cidr_overlap_detection():
    overlapping = {
        "dmz": {"cidr": "10.10.10.0/24"},
        "internal_corp": {"cidr": "10.10.10.128/25"},
    }
    errors = check_non_overlapping_cidrs(overlapping)
    assert len(errors) == 1
    assert "overlap" in errors[0].lower()


def test_boundary_violation_detection():
    bad_cfg = {
        "zones": {
            "internet": {"cidr": "0.0.0.0/0"},
            "internal_data": {"cidr": "10.20.30.0/24"},
        },
        "boundaries": ["internet_to_dmz"],
        "rules": [
            {
                "id": "BAD-01",
                "boundary": "internet_to_dmz",
                "src_zone": "internet",
                "dst_zone": "internal_data",
                "action": "ALLOW",
                "stateful": False,
                "l7_filter": "",
            }
        ],
    }
    errors = check_firewall_boundaries(bad_cfg)
    assert any("stateful" in e.lower() for e in errors)
    assert any("l7" in e.lower() for e in errors)
    assert any("perimeter isolation" in e.lower() for e in errors)
    assert any("explicit deny" in e.lower() for e in errors)


def test_drawio_diagram_valid():
    errors = check_drawio_diagram(BLUEPRINT_ROOT / "diagrams" / "hybrid_cloud_topology.drawio")
    assert errors == []
