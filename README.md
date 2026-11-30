# Unified SOC Detection Lab — NIDS + HIDS + SIEM & Cross-Layer Correlation

![Suricata](https://img.shields.io/badge/Suricata-7.0.3-EF4444?style=flat-square&logo=suricata&logoColor=white)
![Zeek](https://img.shields.io/badge/Zeek-9.0.1-0F766E?style=flat-square)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14.11-2563EB?style=flat-square)
![Splunk](https://img.shields.io/badge/Splunk_Enterprise-9.4.0-111827?style=flat-square&logo=splunk&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana_OSS-13.3.1-F97316?style=flat-square&logo=grafana&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-7C3AED?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-16A34A?style=flat-square)

An end-to-end, defense-in-depth **Security Operations Center (SOC) lab** combining **Network Intrusion Detection (Suricata + Zeek)**, **Host Intrusion Detection (Wazuh Manager & Agent)**, **SIEM Log Centralization & Cross-Layer Correlation (Splunk Enterprise)**, and **Open-Source Real-Time Dashboards (Grafana OSS via Splunk REST API)** across two strictly segmented networks.

> **Why this architecture?** A network sensor (NIDS) alone cannot inspect encrypted payloads (SSH/TLS) or observe local post-exploitation activity (webshell drops, rogue user creation, `/etc/sudoers` tampering). Conversely, a host agent (HIDS) alone misses wire-level reconnaissance and protocol metadata. This project unifies both visibility layers into a single Splunk SIEM and correlates multi-stage adversary behavior mapped to **MITRE ATT&CK**.

---

## Architecture Overview

![Unified SOC Detection Architecture](assets/architecture-soc-unified.png)

### Key Architectural Decisions

- **Strict Out-of-Band Network Segmentation:** Attack traffic stays completely air-gapped on an isolated internal segment (`192.168.10.0/24`, NAT disabled during adversary emulation), while all telemetry (`9997/TCP`, `1514/1515/TCP`, `8089/TCP`) and analyst consoles (`8000/TCP`, `3000/TCP`) operate on a dedicated SOC Management Plane (`192.168.20.0/24`).
- **Stealth Passive NIDS Capture:** The sensor's capture NIC (`enp0s3`) carries **no IP address**, runs in promiscuous mirror mode, and persistently disables NIC offloading (`gro`, `lro`, `tso`, `gso` off via a custom `systemd` unit) so Suricata and Zeek inspect unmodified wire frames.
- **Lean Standalone Wazuh Manager (No Duplicated Stack):** Deployed `wazuh-manager` standalone (omitting OpenSearch Indexer/Dashboard) and co-hosted it cleanly alongside Grafana OSS with dual Netplan IPs (`.20.10` & `.20.40`) and zero port conflicts — fitting all **5 headless VMs inside 10.75 GB RAM** on a 16 GB host.
- **100% Open-Source Grafana ↔ Splunk Bridge:** Replaced Grafana's commercial Enterprise Splunk connector with the open-source [`yesoreyeram-infinity-datasource`](https://grafana.com/grafana/plugins/yesoreyeram-infinity-datasource/) plugin querying Splunk's REST API (`GET /services/search/jobs/export?output_mode=csv`) with dynamic template variables and empty-frame `appendpipe` guards.

---

## Infrastructure & Network Matrix

| Node | Monitored NIC (`192.168.10.0/24`) | SOC Mgmt NIC (`192.168.20.0/24`) | Resources | Deployed Stack |
|---|---|---|---|---|
| **Adversary Host** (`kali`) | `192.168.10.10` | — | 1.5 GB / 2 vCPU | Kali Linux (`nmap`, `nikto`, `sqlmap`, `hydra`, `hping3`) |
| **Target Server** (`serveur-cible`) | `192.168.10.20` | `192.168.20.20` | 1.5 GB / 2 vCPU | Ubuntu 24.04 CLI, Apache2, DVWA, MariaDB, OpenSSH, **Wazuh Agent 4.14.11** (Realtime FIM + CIS SCA) |
| **NIDS Sensor** (`sonde-nids`) | `enp0s3` *(No IP, Promiscuous)* | `192.168.20.11` | 2.5 GB / 2 vCPU | **Suricata 7.0.3** (`53,534` rules), **Zeek 9.0.1** (JSON + SumStats), **Splunk UF 9.4.0** |
| **SIEM Core** (`splunk-siem`) | — | `192.168.20.30` | 3.5 GB / 2 vCPU | **Splunk Enterprise 9.4.0** (`nids_suricata`, `nids_zeek`, `hids_wazuh`, 10 SPL + 5 alerts) |
| **HIDS Manager & Dashboards** (`grafana-dash`) | — | `192.168.20.10` & `192.168.20.40` | 2.0 GB / 2 vCPU | **Wazuh Manager 4.14.11** (standalone), **Splunk UF 9.4.0**, **Grafana OSS 13.3.1** (3 dashboards / 16 panels) |

---

## Detection Engineering & MITRE ATT&CK Coverage

| Stage | Technique | Detection Layer | Custom Rule / Logic |
|---|---|---|---|
| **Network Reconnaissance** | `T1046` Network Service Discovery | NIDS (Suricata + Zeek) | Suricata `SID 1000001` (>20 SYN/5s) + Zeek `LocalScan::Port_Scan_Detected` (>15 `S0`/`REJ` in 30s via `SumStats`) |
| **Web Vulnerability Scanning** | `T1595.002` Active Scanning | NIDS (Suricata + Zeek) + HIDS | Suricata `SID 1000002` + ET Open + Zeek `http.log` behavioral inspection + Apache logs |
| **Web Exploitation (SQLi)** | `T1190` Exploit Public-Facing App | NIDS + HIDS | Suricata `SID 1000003` (`UNION SELECT`) & `SID 1000004` (`sqlmap`) + Zeek `http.log` + Wazuh Apache rules |
| **Credential Access (SSH)** | `T1110` Brute Force | HIDS (Wazuh) + **SIEM Correlation** | Wazuh `auth.log` rules `5710` / `5763` (level 10) + optional `firewall-drop` active response |
| **Webshell Persistence** | `T1505.003` Server Software Component | HIDS (Wazuh Realtime FIM) | Custom rule **`100101`** (level 12, PCRE2 `^/var/www/html/.*\.php$`) with SHA-256 & diff |
| **Local Account Creation** | `T1136.001` Create Local Account | HIDS (Wazuh) | Custom rule **`100102`** (level 10, chained on `if_sid 5902`) |
| **Privilege Escalation** | `T1548.003` Sudo & Sudo Caching | HIDS (Wazuh Realtime FIM) | Custom rule **`100103`** (level 12, PCRE2 `^/etc/sudoers$`) with exact diff (`report_changes="yes"`) |

### Hybrid Cross-Layer Correlation Rule (Splunk SPL)

Unifies network-layer source IPs (`src_ip` from Suricata) with host-layer source IPs (`data.srcip` from Wazuh) to detect multi-stage intrusions (SYN scan followed by SSH brute force within a 10-minute window):

```spl
(index=nids_suricata (alert.signature="*Balayage SYN*" OR alert.signature_id=1000001))
OR (index=hids_wazuh ("rule.groups{}"="authentication_failed" OR rule.id=5763 OR rule.id=5710))
| eval attacker_ip=coalesce(src_ip, 'data.srcip')
| where isnotnull(attacker_ip)
| stats earliest(_time) as start_ts, latest(_time) as end_ts, values(index) as sources, count as total_events by attacker_ip
| eval duration_min=round((end_ts-start_ts)/60, 2)
| where mvcount(sources) > 1 AND duration_min <= 10
```

---

## Live Dashboards & Telemetry Showcase

### 1. NIDS Supervision — Suricata & Zeek (6 Panels)
Tracks alert volume, severity timelines, top Suricata signatures, malicious source IPs, Zeek connection protocol distribution (`tcp`, `http`, `dns`, `icmp`), and suspicious HTTP/Notice logs.

![Grafana Dashboard 1 - NIDS](assets/dashboard-01-nids-suricata-zeek.png)

### 2. HIDS Supervision — Wazuh Agent, Auth & Realtime FIM (5 Panels)
Monitors host-level alerts by rule severity, per-agent rule breakdown, SSH/Sudo/Apache events, and a realtime **File Integrity Monitoring** table highlighting live Level-12 custom rule `100101` detections.

![Grafana Dashboard 2 - HIDS](assets/dashboard-02-hids-wazuh.png)

### 3. Unified SOC Overview — NIDS + HIDS Correlation (5 Panels)
Combines critical NIDS and HIDS KPIs, cross-source top attacker ranking, superimposed Network vs. Host timelines, and a live **Correlated Hybrid Incidents** table.

![Grafana Dashboard 3 - Unified SOC](assets/dashboard-03-unified-soc.png)

### 4. Splunk Enterprise SIEM & Sensor Verification

![Splunk Scheduled Alerts](assets/splunk-05-scheduled-alerts.png)

<details>
<summary><strong>Click to expand additional Splunk SPL & Linux sensor verification proofs (6 screenshots)</strong></summary>

#### Multi-Index Telemetry Ingestion (`nids_suricata`, `nids_zeek`, `hids_wazuh`)
![Splunk Indexes](assets/splunk-04-indexes.png)

#### Suricata Custom & ET Open Signatures in Splunk
![Splunk Suricata Top Signatures](assets/splunk-08-suricata-top-signatures.png)

#### Zeek Structured HTTP Telemetry (`http.log`)
![Splunk Zeek HTTP](assets/splunk-09-zeek-http-logs.png)

#### Wazuh Realtime FIM (`100101`) & Account Creation (`100102`) Alerts in Splunk
![Splunk Wazuh FIM](assets/splunk-10-wazuh-fim-local-rules.png)

#### NIDS Sensor Verification (`enp0s3` Promiscuous, Offloading OFF, Suricata 53,534 Rules, Zeek & Splunk UF)
![Terminal NIDS Verification](assets/terminal-06-nids-sensor-verification.png)

#### Wazuh HIDS Verification (Agent Active, Realtime FIM, CIS SCA 49%, `wazuh-logtest` & Splunk UF)
![Terminal HIDS Verification](assets/terminal-07-wazuh-hids-verification.png)

</details>

---

## CIS Hardening Baseline (Wazuh SCA Audit)

Wazuh Security Configuration Assessment evaluated `serveur-cible` against **`CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0`** — initial baseline score: **49%** (`122 pass`, `123 fail`, `34 N/A`). Key prioritized remediations documented from the audit:

- **Host Firewall (`35622` / `35624`):** Enable `ufw` with default-deny incoming policy, restricting inbound exposure to required application ports (`22/tcp`, `80/tcp`) on `enp0s3` and outbound agent traffic (`1514/tcp`) on `enp0s8`.
- **SSH Config Hardening (`35640`):** Enforce `0600 root:root` permissions on `/etc/ssh/sshd_config` and disable `PermitRootLogin`.
- **Mount Isolation (`35510`–`35517`):** Mount `/tmp` and `/dev/shm` with `nodev,nosuid,noexec` to prevent staged payload execution from world-writable directories.
- **Bootloader Protection (`35540`):** Protect GRUB with a PBKDF2 password hash.

---

## Real-World Engineering Challenges Solved

Beyond standard tool deployment, several subtle production-like integration bugs were diagnosed and fixed — full root causes and patches are detailed in [docs/ENGINEERING_NOTES.md](docs/ENGINEERING_NOTES.md):

1. **Splunk `_json` Multi-Value Array Naming (`rule.groups{}`):** Splunk appends `{}` to JSON array fields (`rule.groups{}`, `rule.mitre.id{}`). Filtering on `rule.groups="syscheck"` silently returns zero rows; updating all SPL searches and Grafana queries to `"rule.groups{}"` restored full HIDS & correlation matching.
2. **Wazuh 4.x FIM Regex Engine (`osregex` vs `pcre2`):** `<field name="file">` defaults to `osregex`, where `.*` fails to match paths. Explicitly adding `type="pcre2"` enabled instant Level-12 realtime triggering for Rules `100101` and `100103`.
3. **Wazuh Agent `<directories>` Override Trap:** A default lower `<directories>/etc,/usr/bin,/usr/sbin</directories>` directive silently overrides `realtime="yes"` declared earlier for `/etc`; deduplicating `/etc` restored `inotify` realtime monitoring on both `/etc` and `/var/www/html`.
4. **Standalone Wazuh Manager Disk Bloat (`36.7 GB → 5.9 GB`):** Wazuh 4.14 enables `<vulnerability-detection>` by default, continuously downloading and compacting a multi-GB RocksDB CVE feed into `/var/ossec/queue/vd/` even without Wazuh Indexer. Disabling the unused module and running SATA TRIM (`fstrim`) + VDI compaction reclaimed **30.8 GB** of host storage.
5. **Bypass-Resistant Detection for Nikto 2.5 UA Spoofing:** Modern Nikto spoofs a Chrome User-Agent by default, demonstrating the brittleness of User-Agent-only signatures and the necessity of combining Suricata ET Open URI signatures with Zeek `http.log` behavioral inspection.

---

## Repository Structure

```text
unified-soc-nids-hids-lab/
├── README.md
├── LICENSE
├── assets/                                  # Architecture diagram, 3 Grafana dashboards, Splunk & CLI proofs
├── configs/
│   ├── nids-sensor/
│   │   ├── suricata/                        # suricata.yaml & custom local.rules (SID 1000001–1000004)
│   │   ├── zeek/                            # node.cfg, networks.cfg, local.zeek, local-scan-detect.zeek
│   │   ├── systemd/                         # Persistent promiscuous + offloading-off service unit
│   │   └── splunk-forwarder/                # inputs.conf (eve.json + Zeek JSON) & outputs.conf
│   ├── hids-wazuh/
│   │   ├── manager/                         # Standalone Manager ossec.conf & custom local_rules.xml (100101–100103)
│   │   ├── agent-target-server/             # Agent ossec.conf (realtime FIM, auth.log, Apache logs, CIS SCA)
│   │   └── splunk-forwarder/                # inputs.conf (alerts.json -> hids_wazuh) & outputs.conf
│   └── splunk-siem/
│       └── savedsearches.conf               # 10 analytical SPL queries + 5 scheduled & hybrid correlation alerts
├── dashboards/
│   └── grafana/
│       ├── 01-nids-suricata-zeek.json       # Import-ready NIDS dashboard (6 panels)
│       ├── 02-hids-wazuh.json               # Import-ready HIDS dashboard (5 panels)
│       ├── 03-unified-soc-overview.json     # Import-ready Unified SOC & correlation dashboard (5 panels)
│       └── datasource-infinity-example.json # Sanitized Infinity REST datasource template
└── docs/
    ├── DETECTION_VALIDATION.md              # End-to-end MITRE ATT&CK validation playbook & expected telemetry
    └── ENGINEERING_NOTES.md                 # Deep-dive troubleshooting & performance tuning write-up
```

---

## Quick Reproduction Summary

1. **Provision Network Segmentation:** Create an isolated internal network (`192.168.10.0/24`, promiscuous mode `Allow All`) and a Host-Only SOC network (`192.168.20.0/24`), synchronize clocks with `chrony`, and deploy `configs/nids-sensor/systemd/nids-capture-nic.service` on the NIDS sensor.
2. **Deploy NIDS (`sonde-nids`):** Install Suricata 7 and Zeek 9, apply `configs/nids-sensor/suricata/*` and `configs/nids-sensor/zeek/*`, validate with `suricata -T` and `zeekctl deploy`, then deploy Splunk Universal Forwarder (`inputs.conf` / `outputs.conf`).
3. **Deploy HIDS (`grafana-dash` + `serveur-cible`):** Install `wazuh-manager` standalone on `.20.10` with `configs/hids-wazuh/manager/*`, enroll `wazuh-agent` on `.20.20` with `configs/hids-wazuh/agent-target-server/ossec.conf`, and forward `alerts.json` to Splunk via Universal Forwarder.
4. **Configure SIEM & Dashboards:** Create Splunk indexes `nids_suricata`, `nids_zeek`, and `hids_wazuh`, enable receiving on `9997/TCP`, load `configs/splunk-siem/savedsearches.conf`, install Grafana's `yesoreyeram-infinity-datasource` plugin using `dashboards/grafana/datasource-infinity-example.json`, and import all 3 dashboard JSONs.
5. **Validate Detections:** Cut external NAT access and walk through the controlled scenarios in [docs/DETECTION_VALIDATION.md](docs/DETECTION_VALIDATION.md).

---

## Author

**Mohamed Taher Borgi** — Cybersecurity & Network Engineering
- Email: `medtaherborgi@gmail.com`
- Focus Areas: SOC Engineering, Detection Engineering (Suricata / Zeek / Wazuh / SPL), Threat Hunting & Blue Team Operations
