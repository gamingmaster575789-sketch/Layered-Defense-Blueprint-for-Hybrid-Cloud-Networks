"""Automated policy and architecture validator for the Hybrid Cloud Defense Blueprint."""

from __future__ import annotations

import ipaddress
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


def check_non_overlapping_cidrs(zones: dict[str, dict[str, Any]]) -> list[str]:
    """Return errors if any non-Internet zone CIDRs overlap."""
    errors: list[str] = []
    networks: list[tuple[str, ipaddress.IPv4Network]] = []
    for name, meta in zones.items():
        cidr = meta.get("cidr", "")
        if name == "internet" or cidr == "0.0.0.0/0":
            continue
        net = ipaddress.ip_network(cidr, strict=True)
        for prev_name, prev_net in networks:
            if net.overlaps(prev_net):
                errors.append(f"CIDR overlap between '{prev_name}' ({prev_net}) and '{name}' ({net}).")
        networks.append((name, net))
    return errors


def check_firewall_boundaries(config: dict[str, Any]) -> list[str]:
    """Validate trust-boundary isolation, default-deny rules, stateful inspection, and L7 filtering."""
    errors: list[str] = []
    zones = config.get("zones", {})
    boundaries = set(config.get("boundaries", []))
    rules = config.get("rules", [])

    deny_boundaries: set[str] = set()
    forbidden_direct_dst_from_internet = {"internal_corp", "internal_app_id", "internal_data", "soc_mgmt", "cloud_vpc_app", "cloud_vpc_data"}
    data_zones = {"internal_data", "cloud_vpc_data"}
    edge_zones = {"internet", "dmz", "cloud_vpc_public"}

    for rule in rules:
        rid = rule.get("id", "<unknown>")
        boundary = rule.get("boundary", "")
        src = rule.get("src_zone", "")
        dst = rule.get("dst_zone", "")
        action = str(rule.get("action", "")).upper()

        if src not in zones or dst not in zones:
            errors.append(f"Rule {rid} references unknown zone(s): src={src}, dst={dst}.")
            continue
        if boundary not in boundaries:
            errors.append(f"Rule {rid} references undeclared boundary '{boundary}'.")

        if action == "DENY":
            deny_boundaries.add(boundary)
            continue

        if action != "ALLOW":
            errors.append(f"Rule {rid} has invalid action '{action}'.")
            continue

        if not rule.get("stateful", False):
            errors.append(f"Rule {rid} must enable stateful inspection.")
        if not str(rule.get("l7_filter", "")).strip():
            errors.append(f"Rule {rid} must specify application-layer (L7) filtering.")
        if src == "internet" and dst in forbidden_direct_dst_from_internet:
            errors.append(f"Rule {rid} violates perimeter isolation: Internet cannot directly reach '{dst}'.")
        if src in edge_zones and dst in data_zones:
            errors.append(f"Rule {rid} violates data-tier isolation: '{src}' cannot directly reach '{dst}'.")

    missing_deny = boundaries - deny_boundaries
    for b in sorted(missing_deny):
        errors.append(f"Boundary '{b}' is missing an explicit DENY rule.")

    return errors


def check_risk_matrix(risk_data: dict[str, Any], min_threats: int = 5) -> list[str]:
    """Validate that the risk assessment table has >= min_threats complete entries."""
    errors: list[str] = []
    threats = risk_data.get("risk_assessment", [])
    if len(threats) < min_threats:
        errors.append(f"Risk matrix must contain at least {min_threats} threats (found {len(threats)}).")
    for item in threats:
        tid = item.get("id", "<unknown>")
        for field in ("threat", "likelihood", "impact", "risk_rating", "mitigation_controls"):
            if not item.get(field):
                errors.append(f"Risk entry {tid} is missing '{field}'.")
    return errors


def check_drawio_diagram(drawio_path: Path) -> list[str]:
    """Verify the draw.io XML file parses cleanly and includes DMZ, Internal Subnets, and Cloud VPC."""
    errors: list[str] = []
    if not drawio_path.exists():
        return [f"Missing topology diagram at {drawio_path}"]
    try:
        tree = ET.parse(drawio_path)
        xml_text = ET.tostring(tree.getroot(), encoding="unicode").lower()
    except ET.ParseError as exc:
        return [f"Invalid draw.io XML: {exc}"]

    for required in ("dmz", "internal", "cloud vpc"):
        if required not in xml_text:
            errors.append(f"Topology diagram is missing required zone label: '{required}'.")
    return errors


def validate_blueprint(base_dir: str | Path) -> dict[str, Any]:
    """Run all architecture, firewall, risk-matrix, and diagram checks."""
    root = Path(base_dir)
    fw_cfg = json.loads((root / "config" / "firewall_rules.json").read_text(encoding="utf-8"))
    risk_cfg = json.loads((root / "config" / "risk_matrix.json").read_text(encoding="utf-8"))
    drawio_path = root / "diagrams" / "hybrid_cloud_topology.drawio"

    errors = []
    errors.extend(check_non_overlapping_cidrs(fw_cfg.get("zones", {})))
    errors.extend(check_firewall_boundaries(fw_cfg))
    errors.extend(check_risk_matrix(risk_cfg, min_threats=5))
    errors.extend(check_drawio_diagram(drawio_path))

    return {
        "valid": len(errors) == 0,
        "error_count": len(errors),
        "errors": errors,
        "summary": {
            "zones": len(fw_cfg.get("zones", {})),
            "rules": len(fw_cfg.get("rules", [])),
            "threats": len(risk_cfg.get("risk_assessment", [])),
        },
    }


if __name__ == "__main__":
    blueprint_root = Path(__file__).resolve().parent.parent
    report = validate_blueprint(blueprint_root)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["valid"] else 1)
