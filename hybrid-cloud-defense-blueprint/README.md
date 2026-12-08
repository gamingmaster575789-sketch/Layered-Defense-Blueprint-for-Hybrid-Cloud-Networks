# Hybrid Cloud Layered Defense Blueprint

A comprehensive, policy-validated layered defense blueprint for a hybrid cloud enterprise (On-Premises DMZ + Internal Subnets + Cloud VPC).

## Contents

- [`BLUEPRINT.md`](BLUEPRINT.md) — Full architecture blueprint covering network topology, boundary firewall rules (stateful + L7), NIDS/NIPS + HIDS/HIPS deployment, malware defense (EDR, email filtering, zero-day sandboxing), and the 7-threat risk assessment matrix.
- [`diagrams/hybrid_cloud_topology.drawio`](diagrams/hybrid_cloud_topology.drawio) — Editable draw.io XML network topology diagram.
- [`config/firewall_rules.json`](config/firewall_rules.json) — Machine-readable firewall rules across all four boundaries.
- [`config/risk_matrix.json`](config/risk_matrix.json) — Machine-readable risk assessment table.
- [`validator/blueprint_validator.py`](validator/blueprint_validator.py) — Automated Python validator verifying non-overlapping CIDRs, trust-boundary isolation, default-deny rules, stateful + L7 inspection, risk matrix completeness, and draw.io XML integrity.

## Validate & Test

```bash
python hybrid-cloud-defense-blueprint/validator/blueprint_validator.py
python -m pytest hybrid-cloud-defense-blueprint/tests/test_blueprint.py -v
```
