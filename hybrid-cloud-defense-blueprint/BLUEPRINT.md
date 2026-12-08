# Layered Defense Blueprint for Hybrid Cloud Networks

## 1. Executive Summary & Architecture Overview

This blueprint defines a **defense-in-depth** security architecture for a hybrid cloud enterprise spanning an **on-premises data center** (with a dedicated **DMZ** and segmented **internal subnets**) and a **public Cloud VPC** connected via redundant **Site-to-Site IPsec VPN / Direct Connect**. Every trust boundary enforces **default-deny**, **stateful packet inspection**, **application-layer (L7) filtering**, **intrusion detection/prevention**, and **automated malware containment**.

### Network Topology Diagram

An editable, native draw.io diagram is provided at [`diagrams/hybrid_cloud_topology.drawio`](diagrams/hybrid_cloud_topology.drawio).

```mermaid
flowchart LR
    Internet["Untrusted Internet (0.0.0.0/0)<br/>Cloud DDoS Scrubbing / CDN"]

    subgraph OnPremPerimeter["On-Premises Perimeter"]
        PerimFW["Perimeter NGFW<br/>Stateful + L7 WAF + Inline NIPS"]
    end

    subgraph DMZ["On-Premises DMZ (10.10.10.0/24) — Trust 20"]
        WAF["Reverse Proxy / WAF<br/>10.10.10.10:443"]
        SEG["Secure Email Gateway + Sandbox<br/>10.10.10.20:25"]
        VPN["IPsec VPN Gateway<br/>10.10.10.30:4500"]
        DMZ_NIDS["Passive NIDS (SPAN/TAP)"]
    end

    subgraph OnPremCore["Internal Core"]
        CoreFW["Core NGFW<br/>Stateful + App-ID + Inline NIPS"]
    end

    subgraph Internal["On-Premises Internal Subnets (10.20.0.0/16)"]
        CorpLAN["Corporate LAN (10.20.10.0/24)<br/>Trust 60 — EDR + HIDS"]
        AppID["App & Identity Tier (10.20.20.0/24)<br/>Trust 75 — AD/IdP + HIDS"]
        DataTier["Restricted Data Tier (10.20.30.0/24)<br/>Trust 90 — DB + HIDS FIM"]
        SOC["SOC / SIEM / SOAR (10.20.99.0/24)<br/>Trust 95 — Telemetry Hub"]
    end

    subgraph CloudVPC["Cloud VPC (10.30.0.0/16)"]
        PubSub["Public Ingress (10.30.1.0/24)<br/>Trust 25 — Cloud ALB + WAF"]
        AppSub["Private App (10.30.10.0/24)<br/>Trust 70 — Containers + Traffic Mirroring"]
        DataSub["Isolated Data (10.30.20.0/24)<br/>Trust 90 — Managed RDS + KMS"]
    end

    Internet -->|"HTTPS 443 / SMTP 25 / UDP 4500"| PerimFW
    PerimFW --> DMZ
    DMZ -->|"mTLS 8443 / Clean Mail 25"| CoreFW
    CoreFW --> AppID
    CorpLAN -->|"Zero-Trust Proxy 443"| AppID
    AppID -->|"TLS 5432"| DataTier

    Internet -->|"HTTPS 443"| PubSub
    PubSub -->|"HTTP/2 8080 (SG)"| AppSub
    AppSub -->|"TLS 5432 (SG + NACL)"| DataSub
    VPN <-->|"IPsec / Direct Connect (443, LDAPS 636)"| AppSub
```

### Trust Zones & IP Addressing Plan

| Zone | CIDR | Trust Level | Role & Key Controls |
| :--- | :--- | :---: | :--- |
| `internet` | `0.0.0.0/0` | 0 | Untrusted external network; DDoS scrubbing at edge |
| `dmz` | `10.10.10.0/24` | 20 | Public-facing Reverse Proxy/WAF, Email Gateway, VPN Concentrator |
| `cloud_vpc_public` | `10.30.1.0/24` | 25 | Cloud ALB + Cloud WAF; no direct access to data subnets |
| `internal_corp` | `10.20.10.0/24` | 60 | Corporate workstations protected by EDR, HIDS, and MFA |
| `cloud_vpc_app` | `10.30.10.0/24` | 70 | Private cloud workloads; VPC Traffic Mirroring + HIDS/EDR |
| `internal_app_id` | `10.20.20.0/24` | 75 | Active Directory / IdP and internal business APIs |
| `internal_data` | `10.20.30.0/24` | 90 | On-premises databases; TLS-only from App Tier |
| `cloud_vpc_data` | `10.30.20.0/24` | 90 | Managed RDS & private S3 endpoints; IAM DB auth + KMS |
| `soc_mgmt` | `10.20.99.0/24` | 95 | Out-of-band SIEM, SOAR, and sandbox management |

---

## 2. Firewall Rules & Boundary Enforcement

All boundaries operate on **stateful inspection** (tracking TCP/UDP session state and blocking unsolicited return packets) combined with **application-layer (L7) filtering** (TLS inspection, OWASP WAF rules, SMTP/LDAPS/PostgreSQL protocol validation). Machine-readable rules are maintained in [`config/firewall_rules.json`](config/firewall_rules.json).

### Boundary 1: Internet ↔ Perimeter NGFW ↔ DMZ (`10.10.10.0/24`)
| Rule ID | Source | Destination | Proto/Port | Action | Stateful + L7 Inspection |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FW-PERIM-01` | `internet` | `10.10.10.10` (WAF) | TCP/443 | `ALLOW` | Stateful + WAF (OWASP CRS 4.0) + TLS 1.3 inspection + rate limiting |
| `FW-PERIM-02` | `internet` | `10.10.10.20` (SEG) | TCP/25 | `ALLOW` | Stateful + SMTP inspection + SPF/DKIM/DMARC + sandbox detonation |
| `FW-PERIM-03` | `internet` | `10.10.10.30` (VPN) | UDP/4500 | `ALLOW` | Stateful + IKEv2/IPsec NAT-T + MFA certificate validation |
| `FW-PERIM-99` | `internet` | `10.10.10.0/24` | ANY | `DENY` | Explicit default deny; logged to SOC SIEM |

### Boundary 2: DMZ ↔ Core NGFW ↔ Internal Subnets (`10.20.0.0/16`)
| Rule ID | Source | Destination | Proto/Port | Action | Stateful + L7 Inspection |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FW-CORE-01` | `dmz` | `10.20.20.10` (App) | TCP/8443 | `ALLOW` | Stateful + mTLS + API schema validation + Inline NIPS |
| `FW-CORE-02` | `dmz` | `10.20.20.20` (Mail) | TCP/25 | `ALLOW` | Stateful + DMARC-verified mail relay + AV scan |
| `FW-CORE-03` | `dmz` | `10.20.30.0/24` (Data) | ANY | `DENY` | **Block direct DMZ-to-Database access** + high-severity SIEM alert |
| `FW-CORE-04` | `internal_corp` | `10.20.20.0/24` | TCP/443 | `ALLOW` | Stateful + Identity-Aware Proxy + Kerberos/OIDC inspection |
| `FW-CORE-05` | `internal_app_id` | `10.20.30.10` (DB) | TCP/5432 | `ALLOW` | Stateful + PostgreSQL protocol inspection + TLS + App-ID allowlist |
| `FW-CORE-99` | `dmz` | `10.20.0.0/16` | ANY | `DENY` | Default deny all other DMZ-to-Internal traffic |

### Boundary 3: On-Premises ↔ IPsec VPN / Direct Connect ↔ Cloud VPC (`10.30.0.0/16`)
| Rule ID | Source | Destination | Proto/Port | Action | Stateful + L7 Inspection |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FW-HYBRID-01` | `internal_app_id` | `10.30.10.0/24` | TCP/443 | `ALLOW` | Stateful + IPsec + mTLS + Inline NIPS east-west inspection |
| `FW-HYBRID-02` | `cloud_vpc_app` | `10.20.20.5` (IdP) | TCP/636 | `ALLOW` | Stateful + LDAPS protocol inspection + service-account allowlist |
| `FW-HYBRID-03` | `internal_corp` | `10.30.20.0/24` | ANY | `DENY` | Block direct workstation access to Cloud Data Subnet |
| `FW-CLOUD-01` | `internet` | `10.30.1.10` (ALB) | TCP/443 | `ALLOW` | Stateful + Cloud WAF (OWASP + Bot Control) + TLS 1.3 |
| `FW-CLOUD-02` | `cloud_vpc_public` | `10.30.10.0/24` | TCP/8080 | `ALLOW` | Security Group chaining + HTTP/2 header inspection |
| `FW-CLOUD-03` | `cloud_vpc_app` | `10.30.20.10` (RDS) | TCP/5432 | `ALLOW` | SG-to-SG stateful rule + IAM DB Auth + TLS enforced |
| `FW-CLOUD-99` | `cloud_vpc_public` | `10.30.20.0/24` | ANY | `DENY` | VPC NACL explicit deny + VPC Flow Log alert |

---

## 3. Intrusion Detection & Prevention (IDS/IPS) Strategy

A single sensor type is insufficient in a hybrid cloud: **NIDS/NIPS** cannot inspect end-to-end encrypted host processes, while **HIDS/HIPS** can be tampered with if a host is compromised and cannot detect network-wide volumetric scans. Therefore, this blueprint deploys a **hybrid NIDS/NIPS + HIDS/HIPS architecture**:

| Sensor Type | Technology | Placement | Justification |
| :--- | :--- | :--- | :--- |
| **Inline NIPS** | Suricata (IPS mode) | Integrated at **Perimeter NGFW** and **Core NGFW** | Actively drops known exploits (SQLi, RCE, C2 beacons) at chokepoints before traffic enters DMZ or Internal Subnets. |
| **Passive NIDS** | Suricata (IDS mode) | **DMZ switch SPAN/TAP** & **Cloud VPC Traffic Mirroring** (`10.30.10.0/24`) | Observes east-west lateral movement (SMB/RDP/SSH) and anomalous DNS/TLS metadata without introducing latency or single points of failure. |
| **HIDS / HIPS** | Wazuh / OSSEC | **All DMZ hosts, AD/IdP, DB servers, Corporate endpoints, and Cloud EC2/containers** | Provides visibility *inside* encrypted TLS sessions: File Integrity Monitoring (FIM), rootkit detection, sudo/IAM privilege escalation, and process anomalies. |
| **Centralized Correlation** | SIEM + SOAR (`10.20.99.0/24`) | Out-of-band SOC Management Subnet | Correlates NIDS alerts, HIDS events, CloudTrail, and VPC Flow Logs; triggers automated SOAR playbooks (e.g., isolate host, block IP). |

---

## 4. Malware Defense Strategy

1. **Endpoint Protection (EDR/EPP)**:
   - Deployed on all Corporate LAN workstations (`10.20.10.0/24`), on-premises servers, and cloud compute nodes.
   - Enforces behavioral ransomware detection (entropy/mass-rename heuristics with automated volume rollback), exploit mitigation, USB device control, and application allowlisting on `internal_app_id` and `internal_data` tiers.
   - Integrates with SOC SOAR for **one-click/automated network quarantine** when high-confidence malware is detected.

2. **Email Filtering (DMZ Secure Email Gateway)**:
   - Deployed at `10.10.10.20` enforcing **SPF (RFC 7208)**, **DKIM (RFC 6376)**, and **DMARC (`p=reject`)** to block domain spoofing and executive impersonation.
   - Performs macro stripping on Office attachments, time-of-click URL rewriting, and reputation filtering before relaying to `10.20.20.20`.

3. **Zero-Day Sandboxing**:
   - Unknown executables, scripts, and suspicious attachments from Email (`FW-PERIM-02`) or Web Proxy (`FW-PERIM-01`) are held and detonated in an **isolated behavioral sandbox** (Windows/Linux VMs with API hooking and network sinkholing).
   - Malicious verdicts automatically generate STIX/TAXII IOCs (file hashes, C2 domains/IPs) pushed to Perimeter/Core NGFWs, EDR, and Cloud WAF within minutes.

---

## 5. Risk Assessment Table

| ID | Threat | Likelihood | Impact | Risk Rating | Blueprint Mitigation Controls |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `RISK-01` | **Email Spoofing & Credential Phishing** targeting corporate users | High | High | **Critical** | DMZ Secure Email Gateway (SPF/DKIM/DMARC `p=reject`), URL rewriting, attachment sandboxing, FIDO2 MFA on IdP, EDR/HIDS on Corporate LAN |
| `RISK-02` | **DMZ Web App Exploit & Pivot to Internal DB** (SSRF / SQLi) | High | Critical | **Critical** | L7 WAF (OWASP CRS 4.0) at Perimeter & Cloud ALB, explicit `DENY` DMZ→Data (`FW-CORE-03`) and Cloud Public→Data (`FW-CLOUD-99`), Inline NIPS, HIDS FIM |
| `RISK-03` | **Lateral Movement Across VPN / Direct Connect** | Medium | Critical | **High** | Micro-segmented hybrid rules (`FW-HYBRID-01/02` allowing only 443/636), VPC Traffic Mirroring + Passive NIDS, Security Groups blocking SMB/RDP, SIEM correlation |
| `RISK-04` | **Zero-Day Ransomware** via unknown attachment or drive-by | Medium | Critical | **High** | Pre-delivery zero-day sandboxing in DMZ, Next-Gen EDR behavioral rollback + auto-quarantine, server application allowlisting, immutable cloud backups |
| `RISK-05` | **Cloud Misconfiguration & Public Data Exposure** | Medium | High | **High** | VPC NACLs + SG chaining isolating `10.30.20.0/24`, continuous CSPM + IaC policy checks, VPC Flow Logs & CloudTrail SIEM alerting |
| `RISK-06` | **Volumetric & L7 DDoS** against DMZ & Cloud Ingress | High | Medium | **High** | Upstream Cloud DDoS scrubbing/CDN, Perimeter NGFW SYN-proxy & rate-limiting (`FW-PERIM-01`), Cloud WAF bot control, out-of-band SOC subnet |
| `RISK-07` | **Privilege Escalation & Security Agent Tampering** | Low | Critical | **Medium** | Tamper-protected HIDS/EDR with FIM, network-based NIDS on SPAN/Traffic Mirroring (immune to host compromise), SIEM agent-heartbeat alerting |
