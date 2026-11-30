# Engineering Notes & Production Troubleshooting Deep-Dive

This document captures five concrete integration, detection-accuracy, and resource-optimization issues diagnosed and resolved while building the unified NIDS + HIDS SOC lab.

---

## 1. Splunk `_json` Multi-Value Array Field Extraction (`rule.groups{}`)

**Symptom:**
After indexing Wazuh `alerts.json` into `index=hids_wazuh` with `sourcetype=_json`, queries filtering on `rule.groups="syscheck"` or `rule.groups="authentication_failed"` returned **0 events**, even though Syscheck alerts (`rule.id=550/553/554`) were visibly present in raw events.

**Root Cause:**
In Wazuh JSON alerts, `rule.groups`, `rule.mitre.id`, and `rule.mitre.tactic` are JSON arrays (`"groups": ["ossec", "syscheck", ...]`). Splunk's `_json` sourcetype extracts JSON array elements under field names suffixed with `{}` (`rule.groups{}`, `rule.mitre.id{}`, `rule.mitre.tactic{}`).

**Fix:**
Updated all HIDS SPL queries, scheduled alerts, the hybrid correlation rule, and Grafana Infinity panels to query `"rule.groups{}"` and `"rule.mitre.id{}"`:
```spl
index=hids_wazuh ("rule.groups{}"="syscheck" OR rule.id=100101 OR rule.id=100103)
```
**Verification:** Returned `485+` FIM events immediately and unblocked Grafana Dashboard 2 (HIDS) and Dashboard 3 (Hybrid Correlation).

---

## 2. Wazuh 4.x FIM Rule Matching (`osregex` vs `pcre2`) & `<directories>` Precedence

**Symptom 1 (Rule `100101` not firing):**
Creating and modifying a `.php` file inside `/var/www/html/` triggered default Wazuh rules `554`/`550` (`File added`/`Integrity checksum changed`), but did **not** trigger custom rule `100101` (`level="12"`).

**Root Cause 1:**
In Wazuh 4.x XML rules, `<field name="file">` defaults to the legacy `osregex` engine, where PCRE patterns such as `^/var/www/html/.*\.php$` fail to match.

**Fix 1:**
Added explicit `type="pcre2"` attributes to both custom FIM rules (`100101` and `100103`) in `configs/hids-wazuh/manager/local_rules.xml`:
```xml
<field name="file" type="pcre2">^/var/www/html/.*\.php$</field>
```
**Verification:** Live creation and modification of a test `.php` file in `/var/www/html/` triggered `rule.id=100101` (Level 12, `T1505.003`) in real time (< 5 seconds).

**Symptom 2 (`/etc` missing realtime `inotify` monitoring):**
Wazuh Agent logs showed realtime monitoring starting for `/var/www/html`, but not `/etc`.

**Root Cause 2:**
The default Ubuntu Wazuh agent `ossec.conf` contains a second `<directories>/etc,/usr/bin,/usr/sbin</directories>` block further down in `<syscheck>` that silently overrode the earlier `realtime="yes" report_changes="yes"` declaration for `/etc`.

**Fix 2:**
Removed `/etc` from the lower `<directories>` block. Verified via `/var/ossec/logs/ossec.log`:
```text
wazuh-syscheckd: INFO: (6016): Directory set for real time monitoring: '/etc'.
wazuh-syscheckd: INFO: (6016): Directory set for real time monitoring: '/var/www/html'.
```

---

## 3. Bridging Grafana OSS 13 to Splunk Enterprise REST API via Infinity

**Challenge:**
Grafana Labs' official Splunk plugin requires a commercial Grafana Enterprise license.

**Solution:**
Configured `yesoreyeram-infinity-datasource` against Splunk's REST export endpoint (`https://192.168.20.30:8089/services/search/jobs/export`) with three critical implementation details:
1. **HTTP `GET` with `url_options.params`:** Infinity `POST` with `body_form` sent `Content-Type: application/json`, causing Splunk `HTTP 400`. Switching to `GET` query parameters (`search`, `output_mode=csv`, `earliest_time`, `latest_time`) resolved it cleanly.
2. **Explicit Typed Columns & Donut Reduction:** Configured explicit `timestamp` / `number` / `string` column schemas for `timeseries` panels and enabled `reduceOptions.values = true` on `piechart` panels so every Zeek protocol row renders as an individual slice.
3. **Empty-Frame Resilience:** Splunk's CSV export returns an empty HTTP body when a query matches zero rows on short time windows, which causes Infinity to display a panel error. Appending `| appendpipe [stats count | where count=0 | eval ...]` guarantees clean zero-state rendering across all dashboards.

---

## 4. Standalone Wazuh Manager Storage Bloat (`36.7 GB → 5.9 GB`)

**Symptom:**
Host disk free space dropped rapidly (~1.2 GB/min) while running the standalone `wazuh-manager` VM on a VirtualBox differencing disk (`Snapshots/*.vdi` grew to `36.7 GB`).

**Root Cause:**
Wazuh 4.14 enables `<vulnerability-detection><enabled>yes</enabled>` by default. Even with Wazuh Indexer omitted, `wazuh-modulesd` downloads the entire global CVE/CTI feed and continuously compacts 67 MB RocksDB `.sst` files inside `/var/ossec/queue/vd/feed/`. On a copy-on-write VirtualBox differencing `.vdi`, every compaction cycle permanently allocates new host blocks.

**Fix:**
1. Disabled `<vulnerability-detection>` in `configs/hids-wazuh/manager/ossec.conf` and purged `/var/ossec/queue/vd/feed/*` (reducing `/var/ossec` from `14 GB` to `1.6 GB`).
2. Enabled SATA TRIM/discard (`--nonrotational on --discard on`), executed `sudo fstrim -v /` (`44.8 GiB` trimmed), and compacted the `.vdi` in-place via `VBoxManage modifymedium --compact`.
3. **Result:** Reclaimed **30.8 GB** of host storage (`36.7 GB → 5.9 GB`) with zero data or configuration loss.

---

## 5. Nikto 2.5 User-Agent Spoofing & Layered NIDS Coverage

**Observation:**
Modern Nikto (`2.5`) on Kali Linux spoofs a standard Chrome `User-Agent` header by default instead of sending `Nikto`, bypassing naive User-Agent signatures (`SID 1000002`).

**Takeaway:**
This highlights why production detection engineering never relies solely on User-Agent strings. While passing `-useragent "Nikto/2.5"` validates custom rule `SID 1000002`, **Suricata Emerging Threats Open URI signatures** and **Zeek `http.log`** behavioral inspection (high-velocity 404/302 directory probing from a single `id.orig_h`) detect the scan regardless of header spoofing.
