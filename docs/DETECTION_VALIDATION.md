# Detection Validation Playbook (MITRE ATT&CK)

> **Safety & Isolation Notice:** All adversary emulation commands in this playbook are strictly intended for an **isolated, air-gapped virtual lab** (`192.168.10.0/24`) with external NAT interfaces disconnected before execution. Never run offensive testing tools against unauthorized networks or hosts.

---

## Pre-Validation Checklist

1. **Disconnect External NAT Interfaces:** Isolate all lab VMs from external networks while keeping the internal monitored segment (`192.168.10.0/24`) and Host-Only SOC plane (`192.168.20.0/24`) connected.
2. **Verify Sensor & Agent Health:**
   - NIDS Sensor (`sonde-nids`): `enp0s3` UP, `PROMISC`, no IP, `gro/lro/tso/gso` OFF; `suricata`, `zeekctl`, and `SplunkForwarder` active.
   - HIDS Manager (`grafana-dash`): `wazuh-manager` active, `/var/ossec/bin/agent_control -l` reports `serveur-cible` as `Active`, `SplunkForwarder` active.
   - Time Sync: `chronyc tracking` synchronized across all nodes (critical for 10-minute correlation windows).

---

## Scenario Matrix

### Scenario 1 — Network Port Discovery (`T1046`)
- **Source:** Kali (`192.168.10.10`) → **Target:** `serveur-cible` (`192.168.10.20`)
- **Command:**
  ```bash
  sudo nmap -sS -sV -p 1-1000 192.168.10.20
  ```
- **Expected Detections:**
  - **Suricata (`index=nids_suricata`):** Custom `SID 1000001` (`LOCAL NIDS - Balayage SYN Nmap detecte`, threshold >20 SYN in 5s) + ET Open scan signatures.
  - **Zeek (`index=nids_zeek`):** Burst of `S0`/`REJ` sessions in `conn.log` + behavioral notice `LocalScan::Port_Scan_Detected` in `notice.log` (>15 failed connections in 30s).
  - **Splunk & Grafana:** Scheduled alert `NIDS - Port Scan Detected` + spike on Dashboard 1.

---

### Scenario 2 — Web Vulnerability Scanning (`T1595.002`)
- **Source:** Kali (`192.168.10.10`) → **Target:** DVWA (`http://192.168.10.20/dvwa/`)
- **Command:**
  ```bash
  nikto -h http://192.168.10.20/dvwa/ -useragent "Nikto/2.5" -maxtime 30s
  ```
- **Expected Detections:**
  - **Suricata:** Custom `SID 1000002` (User-Agent) + ET Open web scanner URI rules.
  - **Zeek:** Full HTTP probe history (`method`, `uri`, `user_agent`, `status_code`) in `http.log`.
  - **Wazuh (`index=hids_wazuh`):** Apache access/error log alerts.

---

### Scenario 3 — SQL Injection Exploitation (`T1190`)
- **Source:** Kali (`192.168.10.10`) → **Target:** DVWA SQLi endpoint
- **Command (targeted verification or `sqlmap` with authenticated DVWA session cookie):**
  ```bash
  curl -s -A "sqlmap/1.8" \
    "http://192.168.10.20/dvwa/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user,password+FROM+users--+-&Submit=Submit" > /dev/null
  ```
- **Expected Detections:**
  - **Suricata:** `SID 1000003` (`UNION SELECT` URI match) + `SID 1000004` (`sqlmap` User-Agent).
  - **Zeek:** Complete SQLi payload URI recorded in `http.log`.
  - **Wazuh:** Server-side Apache SQLi web attack rules (`31103` / `31106`) — proving dual NIDS + HIDS visibility.

---

### Scenario 4 — Multi-Stage Chain: Recon + SSH Brute Force → Hybrid Correlation (`T1046` → `T1110`)
- **Source:** Kali (`192.168.10.10`) → **Target:** `serveur-cible` (`192.168.10.20`) within a 10-minute window
- **Commands:**
  ```bash
  sudo nmap -sS -p 1-1000 192.168.10.20
  hydra -l <target_user> -P /tmp/test_wordlist.txt -t 4 ssh://192.168.10.20
  ```
- **Expected Detections:**
  - **NIDS Layer:** Suricata flags the SYN scan (`SID 1000001`), while encrypted SSH payloads remain opaque to the network sensor (demonstrating the classic NIDS blind spot).
  - **HIDS Layer:** Wazuh parses `/var/log/auth.log` and fires SSH authentication failures (`5710`/`5760`) and aggregated brute-force alert **`5763` (Level 10)**.
  - **SIEM Hybrid Correlation:** Splunk alert `SOC Correlation - NIDS Recon Followed by HIDS Attack` correlates `src_ip=192.168.10.10` (`nids_suricata`) with `data.srcip=192.168.10.10` (`hids_wazuh`) and populates the **Correlated Hybrid Incidents** table on Grafana Dashboard 3.
  - **Optional Active Response:** Enabling `<active-response>` (`firewall-drop` on `rules_id=5763`, `timeout=300`) in `configs/hids-wazuh/manager/ossec.conf` automatically blocks the source IP via `iptables` on `serveur-cible`.

---

### Scenario 5 — Webshell Drop / Realtime FIM (`T1505.003`)
- **Target:** `serveur-cible` (`/var/www/html/`)
- **Command:**
  ```bash
  echo '<?php echo "FIM_VALIDATION_TEST"; ?>' | sudo tee /var/www/html/shell_test.php
  ```
- **Expected Detections (< 5 seconds via `inotify` realtime FIM):**
  - **Wazuh & Splunk (`index=hids_wazuh rule.id=100101`):** Custom rule **`100101` (Level 12, `T1505.003`)** with file hash (`MD5`/`SHA-1`/`SHA-256`), owner, and path.
  - **Grafana Dashboard 2:** Appears at the top of the **FIM / Syscheck** panel sorted by severity.
- **Cleanup:** `sudo rm -f /var/www/html/shell_test.php` (also triggers Wazuh `553` deletion audit).

---

### Scenario 6 — Post-Compromise Persistence & Privilege Escalation (`T1136.001` & `T1548.003`)
- **Target:** `serveur-cible`
- **Commands:**
  ```bash
  sudo useradd -m persistence_test
  sudo cp /etc/sudoers /tmp/sudoers.bak
  echo '# fim_validation_marker' | sudo tee -a /etc/sudoers
  ```
- **Expected Detections (0 network packets on `192.168.10.0/24` — 100% HIDS-exclusive visibility):**
  - **Wazuh & Splunk:** Custom rule **`100102` (Level 10, `T1136.001`)** on account creation + custom rule **`100103` (Level 12, `T1548.003`)** on `/etc/sudoers` modification including the exact diff via `report_changes="yes"`.
- **Cleanup:**
  ```bash
  sudo userdel -r persistence_test
  sudo mv /tmp/sudoers.bak /etc/sudoers && sudo chmod 440 /etc/sudoers
  ```
