# SOC Engineer Interview Prep — Complete Notes
**Amrit Srivastava | Compiled from full prep sessions (Midevops → Innominds/Deloitte)**

---

## PART 1 — Wazuh Architecture

### Core Components
- **Wazuh Manager** — central brain; receives agent data, applies rules, generates alerts
- **Wazuh Agent** — lightweight process on endpoints; collects logs, FIM data, sends to manager
- **Wazuh Indexer** — stores/indexes alert data (built on OpenSearch/Elasticsearch)
- **Wazuh Dashboard** — visualization layer (OpenSearch Dashboards, same lineage as Kibana)
- **Filebeat** — ships processed data from manager to indexer

### Key Ports
- 1514 (TCP/UDP) — agent-to-manager event data
- 1515 (TCP) — agent enrollment/registration
- 55000 (TCP) — Wazuh API
- 9200 — Indexer (OpenSearch)
- 443 — Dashboard

### Deployment Flow (hands-on process)
1. Install Wazuh manager on central server
2. On agent server, get public IP, generate enrollment script/key from manager dashboard
3. Run enrollment script on agent server, start agent service (`systemctl start wazuh-agent`)
4. Verify agent shows "active" status on manager dashboard
5. Configure log sources in agent's `ossec.conf` (`<localfile>` blocks for `/var/log/auth.log` etc.)
6. Restart agent service to apply config changes
7. Manager forwards processed data via Filebeat to indexer (port 9200)
8. Dashboard queries indexer, alerts appear in Management section

**Note:** Agents initiate outbound connections to the manager on 1514/1515 — you don't "enable" the port on the agent, the agent connects out; the manager needs the inbound port open.

### Multi-Location / Scaled Deployment (50 servers: DC + AWS + remote offices)
- Use a clustered manager setup — primary in data center, secondary in AWS, clustered for HA
- Agents connect outbound to whichever manager they can reach (port 1514) — outbound easier to permit through firewalls than inbound
- Remote offices with strict egress filtering: deploy a local agent forwarder/relay to aggregate and relay data back
- All managers feed into one shared indexer and dashboard

### Rule Tuning
- Rules live in `/var/ossec/etc/rules/` — never edit default ruleset directly, extend via `local_rules.xml`
- XML-based rules with rule IDs, severity levels (0-16), `if_sid` for correlation
- False positive tuning = narrowing match conditions, excluding known-noisy sources, adjusting level

### Alert Spike Troubleshooting (10x normal volume) — Full Sequence
1. Identify alert type — rule ID, severity, affected servers
2. Check scope — isolated to one server vs widespread
3. Check source pattern — one IP (targeted) vs many random IPs (noise) vs brute-force pattern
4. Cross-correlate with CrowdStrike/Darktrace
5. Check recent changes — deployments, patches, config changes, new users, cron jobs, rule modifications
6. Check threat intel — AbuseIPDB, VirusTotal
7. Decide: real attack → escalate/isolate/ticket | legit activity → update baseline | misconfig → fix rule

**Note:** If only Wazuh alerts and no other tool sees anything → lean false positive/rule tuning. If multiple tools flag it → lean real threat.

---

## PART 2 — Linux & Scripting

### Q: Production Linux server suddenly slow/high load — troubleshooting steps?
**A:** Check CPU with `top`/`htop`, disk with `df -h`, RAM with `free -h`. Identify the specific process consuming resources.

### Q: One process consuming 95% CPU — how do you investigate and respond?
**A:**
- Use `ps -ef` to get process details/PID
- Check binary path: `ls -la /proc/<PID>/exe` — legitimate location vs suspicious (/tmp, hidden dirs)
- Check network connections: `netstat -tulnp | grep <PID>` or `ss -tulnp` — outbound to unknown IP is a red flag
- Check persistence: `crontab -l`, `systemctl list-units`, `/etc/rc.local` — otherwise it respawns after kill
- Check parent process (PPID) for root cause
- Cross-confirm with Linux admin team before acting on production
- Capture evidence (PID, hash, connections) before killing if it looks like active compromise
- Kill: `kill -9 <PID>` only after investigation and confirmation

### Q: Find all files modified in /var/www/ in the last 24 hours (web compromise check)
```bash
find /var/www/ -type f -mtime -1 -exec ls -al {} \;
```
`find` = search for files by attributes (name, type, mtime). Used to spot uploaded webshells/backdoors.

### Q: Find failed SSH login attempts, show IPs sorted by frequency (brute-force detection)
```bash
grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr
```
`grep` = search text inside files (different from `find`, which searches file attributes).
Pattern: filter → extract field → count → rank. Reusable template for log analysis.
**Note:** Field position (`$(NF-3)`) can shift by distro/log format — worth mentioning this caveat live.

### Key commands to know cold
- `grep` — filter matching lines (-i case-insensitive, -v invert, -c count)
- `awk` — extract specific fields/columns from structured text
- `cut` — simpler field extraction (e.g. `cut -d ',' -f2`)
- `sed` — find and replace / stream editing
- `sort` + `uniq -c` — combine to count occurrences
- `tail -f` — live-monitor a log file as it's written

### Honest note on scripting
Primary hands-on scripting is **Bash** (grep/awk log filtering to pull timestamp/username/description from raw logs). **Python** — only basic/limited exposure; be upfront rather than overclaiming.

---

## PART 3 — Networking Fundamentals

### Q: TCP vs UDP, with security tool examples
- **TCP** — connection-oriented, reliable (handshake, retransmission, ordered delivery). Used by SSH, HTTPS.
- **UDP** — connectionless, no delivery guarantee, faster/lower overhead. Used by DNS queries, traditional syslog (port 514).
- **Note:** Modern SIEM setups often push syslog over TCP or TLS specifically to avoid losing security event data.

### Q: Firewall vs IDS vs IPS
- **Firewall** — rule-based traffic filtering (allow/deny by IP/port/protocol); no behavioral detection
- **IDS** — detection-only, monitors passively (mirrored port/tap), alerts but does NOT block; needs a human to act
- **IPS** — inline, detects AND actively blocks in real-time without waiting for a human
- **Trade-off:** IPS must be highly accurate — false positive causes a real outage. IDS false positive just wastes investigation time.
- Real tools: CrowdStrike with prevention policies acts like IPS at endpoint level. Darktrace runs IDS-style unless Antigena/autonomous response enabled.

### Q: Common ports and SOC relevance — 22, 443, 3389, 445
- **22 — SSH**: brute-force target, lateral movement vector
- **443 — HTTPS**: normal web traffic, also common encrypted C2 channel — behavioral detection matters since payload is encrypted
- **3389 — RDP**: major ransomware initial-access vector; exposed RDP to internet = red flag
- **445 — SMB**: Windows file sharing; used by EternalBlue/WannaCry; unexpected SMB traffic = lateral movement signal
- **Note:** 3389 + 445 pair together in most ransomware attack chains: RDP for initial access, SMB for lateral spread

### Top 20 Ports Reference Table

| Port | Protocol | Service | Why a SOC cares |
|---|---|---|---|
| 20/21 | TCP | FTP | Unencrypted file transfer — credential sniffing risk |
| 22 | TCP | SSH | Brute-force target, lateral movement, admin access |
| 23 | TCP | Telnet | Unencrypted remote login — should basically never be open |
| 25 | TCP | SMTP | Mail relay — spam/phishing abuse, open relay risk |
| 53 | TCP/UDP | DNS | C2 resolution, DNS tunneling, DGA malware |
| 67/68 | UDP | DHCP | IP assignment — rogue DHCP server attacks |
| 80 | TCP | HTTP | Unencrypted web traffic — credential/data exposure |
| 110 | TCP | POP3 | Unencrypted mail retrieval |
| 123 | UDP | NTP | Time sync — abused for DDoS amplification |
| 135 | TCP | MS RPC | Windows RPC — exploited by many worms |
| 139 | TCP | NetBIOS | Legacy Windows file/printer sharing — lateral movement |
| 143 | TCP | IMAP | Unencrypted mail retrieval |
| 161/162 | UDP | SNMP | Network device mgmt — weak community strings = major risk |
| 389 | TCP | LDAP | Directory services — credential harvesting target |
| 443 | TCP | HTTPS | Encrypted web traffic — also common encrypted C2 channel |
| 445 | TCP | SMB | File sharing — EternalBlue/WannaCry, lateral movement |
| 3306 | TCP | MySQL | Database — should never be internet-facing |
| 3389 | TCP | RDP | #1 ransomware initial-access vector |
| 5432 | TCP | PostgreSQL | Database — same exposure risk as MySQL |
| 8080 | TCP | HTTP-alt | Common proxy/app port — also used to evade port-80 monitoring |

**Groupings to remember:**
- Ransomware chain: 3389 (initial access) → 445 (lateral spread)
- Should almost never be internet-facing: 23, 135, 139, 445, 3306, 3389, 5432
- DDoS/amplification-prone: 53, 123, 161

---

## PART 4 — Top 20 Linux Commands & Top 20 Networking Commands

### Top 20 Linux / System Commands

| # | Command | Use |
|---|---|---|
| 1 | `top` / `htop` | Live CPU/memory/process monitoring |
| 2 | `ps -ef` | List all running processes with PID/PPID |
| 3 | `free -h` | Check RAM usage |
| 4 | `df -h` | Check disk space usage |
| 5 | `du -sh <dir>` | Check size of a specific directory |
| 6 | `kill -9 <PID>` | Force-terminate a process |
| 7 | `find` | Search files by name/type/modified time |
| 8 | `grep` | Search text inside files/logs for patterns |
| 9 | `awk` | Extract/process specific fields from structured text |
| 10 | `sed` | Find-and-replace / stream editing |
| 11 | `sort` / `uniq -c` | Sort and count occurrences (frequency analysis) |
| 12 | `tail -f` | Live-monitor a file as it's written |
| 13 | `cat` / `less` | View file contents |
| 14 | `chmod` / `chown` | Change file permissions/ownership |
| 15 | `systemctl status/start/stop` | Manage and check service status |
| 16 | `crontab -l` | List scheduled cron jobs — check for malicious persistence |
| 17 | `who` / `last` | See logged-in users / login history |
| 18 | `history` | Review recently run commands (post-compromise check) |
| 19 | `ls -la /proc/<PID>/exe` | Find the actual binary path of a running process |
| 20 | `tar -czvf` | Archive/compress files (e.g. evidence collection) |

### Top 20 Networking Commands

| # | Command | Use |
|---|---|---|
| 1 | `netstat -tulnp` | List active listening ports and owning processes |
| 2 | `ss -tulnp` | Modern replacement for netstat |
| 3 | `ping` | Test basic connectivity/reachability |
| 4 | `traceroute` / `tracepath` | Trace network path/hops to a destination |
| 5 | `nslookup` | DNS lookup — resolve domain to IP |
| 6 | `dig` | Detailed DNS query tool |
| 7 | `curl` | Test HTTP/HTTPS requests, check headers/response |
| 8 | `wget` | Download files over HTTP/FTP |
| 9 | `telnet <ip> <port>` | Test if a specific port is open/reachable |
| 10 | `nc` (netcat) | Test port connectivity, banner grabbing |
| 11 | `nmap` | Port scanning, service/version detection |
| 12 | `tcpdump` | Capture and inspect raw network packets |
| 13 | `iptables` / `ufw` | Configure firewall rules on Linux |
| 14 | `ip addr` / `ifconfig` | View network interface configuration |
| 15 | `ip route` | View/manage routing table |
| 16 | `arp -a` | View ARP table — detect ARP spoofing |
| 17 | `whois` | Domain/IP registration lookup |
| 18 | `scp` | Securely copy files between hosts over SSH |
| 19 | `ssh` | Secure remote login/administration |
| 20 | `hostname -I` | Quickly show the machine's IP address(es) |

**Interview tip:** "How would you check if a port is open on a remote host?" — three valid answers: `telnet <ip> <port>`, `nc -zv <ip> <port>`, `nmap -p <port> <ip>`. Knowing when to prefer each shows depth.

### Q: Server on internal network unreachable, but "everything is fine" on the server — possible reasons?
When told the server itself is healthy, shift focus to the **network path**, not the server:
1. Firewall rule blocking the specific port (most likely answer they want)
2. Routing issue — missing/incorrect route table entry
3. ACL on a switch/router silently dropping traffic
4. VLAN misconfiguration — no routing/trunk between segments
5. DNS resolution issue — resolving to stale/wrong IP
6. Service not listening on that port (check `netstat -tulnp` on the server)
7. IP conflict or NAT misconfiguration
8. Security group misconfiguration (if cloud/AWS) — inbound rule doesn't allow your source IP/port

**Model answer:** "If the server itself is confirmed healthy, I'd stop looking at the server and check the path between me and it — starting with whether the specific port is blocked by a firewall or security group, then routing/ACLs between segments, and confirming the service is listening with netstat. I'd use telnet or nc to test the port, and traceroute to see where the connection actually fails along the path."

---

## PART 5 — Log-Based Detection & Core Concepts

### Q: Why does DNS matter for security monitoring? What do you look for in DNS logs?
Nearly all malware must resolve a C2 domain before communicating out, and DNS (port 53) is almost universally allowed through firewalls — a favorite covert channel.
- Newly registered / low-reputation domains (WHOIS, VirusTotal domain reputation — not AbuseIPDB, which is IP-only)
- DNS tunneling — long, random-looking subdomains encoding exfiltrated data
- Spike in NXDOMAIN responses — indicates DGA (Domain Generation Algorithm) malware
- Queries to known-malicious domains via threat intel feeds
- Unexpected traffic patterns (e.g. backend DB server resolving random external domains)

### Q: False positive vs false negative — which is more dangerous?
- **False positive:** alert fires on something benign — wastes analyst time, no real harm
- **False negative:** real malicious activity occurs but the tool fails to alert at all — zero visibility while the attacker operates
- **False negatives are more dangerous** — damage happens undetected, often discovered later during audit or breach disclosure
- Alert fatigue from too many false positives can effectively cause false negatives — analysts start ignoring real alerts buried in noise

### Q: How do you find a false negative, since it never alerted?
- Threat hunting — proactively query raw logs for IOCs/patterns not covered by existing rules
- Retrospective analysis — when new threat intel emerges, search historical logs for past matches
- Red team / purple team exercises — silence during simulated attack = confirmed gap
- Post-incident review — reconstruct timeline after a real breach, identify where detection should have fired
- Map rules against MITRE ATT&CK — find techniques with zero detection coverage

### Q: What is MITRE ATT&CK and why should a SOC care?
A knowledge base of real-world attacker tactics and techniques. SOCs map detection rules against it to find coverage gaps — e.g. "do I have a rule for Credential Dumping?"

### Q: Name three common Indicators of Compromise (IOCs)
- File hashes (VirusTotal)
- IP addresses / C2 infrastructure (AbuseIPDB)
- Domain names / C2/phishing (VirusTotal, URLhaus)
- Also: suspicious process names/behavior, registry key changes, phishing email senders

### Q: Worm vs Trojan?
- **Worm:** self-replicating malware that spreads on its own, multiplying across files/directories
- **Trojan:** opens a backdoor for remote attacker access/data exfiltration — relies on disguise, not self-replication

### Q: What is a zero-day vulnerability?
A vulnerability unknown to the vendor at time of discovery ("day zero") — no patch exists yet, attackers can exploit before defenders can fix it.

### Q: Detection vs Prevention?
- **Detection:** identifying threats per configured rules/tooling (alerting)
- **Prevention:** actively stopping/quarantining a confirmed threat after investigation

### Q: A process spawns child processes with random names every second — what does that indicate?
Classic malware indicator — legitimate processes behave predictably. Suggests worm/propagation malware, cryptominer forking processes, or rootkit evading detection by renaming. Response: isolate host, investigate parent process immediately.

### Q: Critical alert fires but you're skeptical it's real — first check?
Cross-check with other tools (CrowdStrike, Darktrace) to confirm independently before escalating or dismissing.

### HTTP Response Codes

| Code | Name | SOC Relevance |
|---|---|---|
| 200 | OK | Normal successful response |
| 201 | Created | Resource created (watch in API attack context) |
| 204 | No Content | Success, no body |
| 301/302 | Redirects | Abused in phishing to mask final destination |
| 304 | Not Modified | Cached response reused |
| 400 | Bad Request | Malformed request — sometimes malformed exploit attempts |
| 401 | Unauthorized | Auth failed — repeated 401s = brute-force indicator |
| 403 | Forbidden | Repeated 403s = privilege escalation/enumeration attempt |
| 404 | Not Found | Spike from one IP = directory/endpoint scanning (recon) |
| 405 | Method Not Allowed | Probing for misconfigured methods (PUT/DELETE enabled) |
| 408 | Request Timeout | Can indicate slowloris-style DoS |
| 429 | Too Many Requests | Rate limiting triggered — brute-force/scraping/DDoS indicator |
| 500 | Internal Server Error | Spike can indicate successful exploit (SQLi) crashing the app |
| 502 | Bad Gateway | Upstream failure — infra issue or proxy misconfig |
| 503 | Service Unavailable | Classic DDoS symptom |
| 504 | Gateway Timeout | Upstream too slow — resource exhaustion attack indicator |

**Key talking points:**
- Spike in 404s from one IP = endpoint scanning (dirbuster/gobuster pattern)
- Spike in 401s = credential brute-forcing
- Spike in 403s = enumeration/privilege escalation attempts
- 429 appearing often = rate limiting actively defending — a positive control example
- Sudden wave of 500s = investigate immediately, may indicate a successful exploit

**Model line:** "If I saw a burst of 404s followed by a 200 from the same IP in web server logs, that pattern usually means someone was scanning for hidden endpoints and found one — worth investigating immediately."

---

## PART 6 — ELK / Elastic Stack Architecture

### Components
- **Elasticsearch** — search/storage engine, indexes all log/event data
- **Logstash** — data processing pipeline; parses/transforms/enriches before indexing
- **Kibana** — visualization/dashboard layer; queries Elasticsearch
- **Beats** — lightweight shippers on endpoints (Filebeat, Metricbeat, Packetbeat, Winlogbeat, Auditbeat)

### Data Flow
```
Endpoint/Server log generated
        ↓
Beats (e.g. Filebeat) — lightweight shipper, picks up and ships the log
        ↓
Logstash — parses raw text into structured fields using "grok" patterns
   (e.g. raw Apache log line → timestamp, client_ip, status_code, url)
        ↓
Elasticsearch — indexes the structured data, makes it searchable
        ↓
Kibana — queries Elasticsearch, renders dashboards/alerts
```

**Why Beats, not Logstash directly on the endpoint?** Beats are lightweight/low resource footprint. Logstash is heavier — don't want it running on every server.

**Why Logstash at all?** Raw logs are unstructured text — without parsing you can't query "show me all failed logins." Grok filters break it into structured, searchable fields.

**When Logstash is skipped:** For already-structured data (e.g. JSON logs), Beats can ship straight to Elasticsearch, or use lightweight **Ingest Pipelines** in Elasticsearch as an alternative to full Logstash.

### Ports to know
- Elasticsearch REST API: **9200**
- Elasticsearch node-to-node: **9300**
- Kibana: **5601**
- Logstash Beats input: **5044**

### Key terms
- **Index** = like a database table; data organized into indices (e.g. `logs-2026.07.03`)
- **Shard** = Elasticsearch splits each index into shards for scalability/distribution

### Connecting ELK knowledge to Wazuh (strong talking point)
Wazuh's Indexer **is** Elasticsearch/OpenSearch under the hood; its Dashboard **is** based on Kibana/OpenSearch Dashboards.

**Model line:** "The Wazuh indexer is built on the same Elasticsearch/OpenSearch foundation I've already worked with, and the dashboard follows the same query/visualization model as Kibana — so a lot of my Elastic Stack experience carries over directly."

### Q: How do file changes on an endpoint show up in Elastic? (File Integrity Monitoring)
1. **Detection at OS level** — a FIM tool (Auditd, Wazuh's FIM/syscheck module, or Filebeat with audit module) watches specific directories/files (e.g. `/etc/passwd`, `/bin`, `/etc/ssh`, web root) for create/modify/delete/permission changes
2. **Event generation** — captures file path, type of change, timestamp, user/process, old vs new file hash
3. **Shipping to Elastic** — Filebeat tails the audit log and ships it; or **Auditbeat** (purpose-built for this) ships directly to Elasticsearch; or Wazuh agent detects locally and forwards via manager to indexer
4. **Parsing** (if via Logstash) — structures into `file.path`, `event.action`, `file.hash.sha256`, `user.name`, `@timestamp`
5. **Indexing/visibility** — searchable in Kibana; can build alert rules like "alert if any file in /etc/passwd or /etc/shadow changes"

**Why it matters:** catches malware modifying system binaries, unauthorized privilege escalation (editing `/etc/sudoers`), webshell uploads, persistence mechanisms (cron/startup script changes).

**Model answer:** "File changes get picked up by a FIM tool like Auditbeat or Wazuh's syscheck module watching critical paths. When a change happens, it captures file path, change type, timestamp, user, and often a before/after hash. That gets shipped via Filebeat or the agent directly to Elasticsearch, indexed, and shows up in Kibana as a searchable event — typically configured on sensitive paths so any unauthorized change triggers an alert."

---

## PART 7 — Vulnerability Management (Priority Study Area)

### CVSS Scoring — Severity Bands

| Score Range | Severity | Typical Response Time |
|---|---|---|
| 0.0 – 3.9 | Low | Regular maintenance window |
| 4.0 – 6.9 | Medium | Weeks, sooner if internet-facing |
| 7.0 – 8.9 | High | Days |
| 9.0 – 10.0 | Critical | Immediate / within hours |

### Prioritization factors beyond CVSS score alone
- Exploitability — is there a known/working exploit in the wild (Nessus often flags this)
- Exposure — internet-facing vs internal-only (internet-facing = higher priority)
- Asset criticality — production customer-facing server vs low-priority internal box

### Honest framing for actual experience level
Real process: review weekly Nessus scan output, identify findings on monitored servers, route to sysadmin team who owns patching/change management/maintenance windows. No personal direct patching. This is a legitimate, common split of responsibilities — be upfront rather than claiming direct remediation ownership.

**Model answer:** "I review the weekly Nessus scan output and identify findings on the servers I monitor. My role has been on the detection and triage side — I prioritize by CVSS severity plus whether the server is internet-facing, then route findings to the sysadmin team who owns patching and change management. I follow up to make sure findings get addressed rather than just handing off."

**Note:** Do not claim direct patch application if asked point-blank — a resume/interview mismatch is worse than a modest, consistent story.

---

## PART 8 — IAM & Cloud (AWS)

### Q: Difference between an IAM role and an IAM user — when do you use each?
- **IAM User** — permanent identity (person/service) with long-term credentials (username/password or static access keys)
- **IAM Role** — not tied to a specific identity; a set of permissions *temporarily assumed* via STS (temporary credentials, not long-term keys)
- Roles = best practice: e.g. EC2 instance should assume a role to access S3 rather than hardcoding user keys
- Roles used for cross-account access, federated login/SSO, Lambda execution permissions
- IAM users used sparingly now — mainly individual human access when SSO isn't set up

**Key distinction:** roles = temporary/assumed, users = permanent identity.

---

## PART 9 — SLA & Incident Severity Framework

| Level | Definition | Response Time | Escalation |
|---|---|---|---|
| P1 – Critical | Production down, active breach, data exfil in progress | Immediate (minutes) | Senior/on-call, possible mgmt notification |
| P2 – High | Significant impact, not full outage; single host compromised but contained | 30 min – 1 hr | L2/L3 promptly |
| P3 – Medium | Moderate impact, limited scope; unconfirmed suspicious alert | Hours | Normal SLA queue |
| P4/P5 – Low | Minor/informational, no immediate business impact | Business hours | Normal queue, lowest priority |

Each severity level typically has a contractually defined SLA response/resolution time between SOC provider and client. Escalation path changes accordingly — P1s bypass the normal queue.

**Model answer:** "In my environment, P1s meant an active or confirmed threat with production impact — I'd escalate immediately to L3 and follow our incident response runbook. P2/P3 were things I could triage and investigate myself within SLA windows before deciding whether escalation was needed."

---

## PART 10 — Scenario-Based Questions

### Q: Spike in outbound traffic from one Linux server at 2 AM to an unrecognized external IP — walk through your response
1. Establish baseline — is this server normally active at 2 AM? Check historical traffic patterns
2. Identify what's generating traffic on the server — `netstat -tulnp` / `ss -tulnp` to find owning process/PID
3. Check `who`/`last` for active login sessions and which user
4. Check destination IP reputation — VirusTotal, AbuseIPDB, or integrated threat intel
5. Correlate across tools — CrowdStrike for endpoint alerts, Darktrace anomaly score
6. Decide severity: confirmed malicious → isolate host (preserve for forensics), raise P1/P2 | ambiguous → monitor, loop in L3 | legitimate → close out, baseline as exception
7. Document full timeline in Jira/ServiceDesk for RCA

**Note:** Don't jump straight to "block it" based on one signal — investigate first.

### Q: User's account accesses a resource at 3 AM from an unusual country — block immediately or investigate first?
Investigate first: confirm legitimate/active employee, raise ticket, check resource accessed, check if location is continuously changing (VPN masking indicator). Escalate to IAM team for verification before blocking.

### Q: Unrecognized device connects with valid credentials — what do you check, what's the next step?
Check device ID, username, geolocation (continuously changing = VPN masking indicator). Raise ticket to IAM team to verify legitimacy. If confirmed unauthorized, block IP and device ID. Document incident/timeline (RCA) in Jira/ServiceDesk.

### Q: Linux server's logs stop appearing in SIEM dashboard for hours — troubleshoot
- Check SIEM agent config file and confirm agent service running (`systemctl status`)
- If agent running, check firewall rules/blocked ports (telnet/nc to test connectivity on 1514/1515)
- Check if logs stopped suddenly (agent crash/network block) vs gradually (log rotation, disk space — `df -h`)
- Check scope — one server or multiple (multiple = likely SIEM-side/manager/indexer issue)
- Check if a recent SIEM upgrade/patch caused an ingestion issue

### Q: 1000 alerts per day — how do you separate false positives from true positives?
1. **Severity/priority filtering** — automatically filter below Medium; focus High/Critical (cuts 1000 to ~50-100)
2. **Alert type grouping** — group similar alerts (e.g. all "failed SSH login"); a spike from one source is often one root cause, not many incidents
3. **Cross-correlation** — check CrowdStrike/other tools; if only your SIEM alerts and nothing else confirms it, lean false positive
4. **Baseline/known activity checks** — correlate with scheduled deployments/maintenance; tune rule or add exclusion if recurring
5. **Scope/impact assessment** — how many servers/users affected, production vs internal, aligns with user's normal role
6. **Close with notes** — document *why* something was false positive so the rule can be tuned going forward

**Model answer:** "I'd never manually investigate all 1000. First, filter by severity — ignore below Medium, focus High/Critical. That cuts it to maybe 50-100. Then group by alert type and check the source — multiple failed logins from one IP is one incident, not 100. Cross-check with CrowdStrike — if only Wazuh alerts and nothing else confirms it, likely false positive. For anything that passes those filters, check for recent maintenance/deployment and whether it aligns with the user's normal role. Ones I close out, I document why, so we can tune the rule and reduce false positives going forward."

### Q: It's 6 PM, you're leaving, a critical incident hits, no senior/L3 available — what do you do?
1. **Assess severity first** — P1/Critical vs lower
2. **If P1/Critical and you're the only one available: stay.** 24/7 coverage for critical incidents is part of the role.
   - Start immediate triage and RCA, document in Jira/ServiceDesk as you go
   - Notify manager/on-call escalation contact immediately
   - Keep investigating until resolved or senior joins by call
3. **If P2 or lower, or contained:**
   - Document clearly in ticket (status, findings, what still needs investigation)
   - Escalate via proper channels (call on-call, page senior, alert management)
   - Do a proper handoff, leave clear next-steps
4. **Communication is key** — notify team lead/manager immediately; for client-facing roles, escalate to client contact per their procedures

**Model answer:** "First, I'd assess the severity. If it's a P1 or critical incident, I'd stay and start the investigation immediately — that's part of the SOC responsibility. I'd document everything in Jira as I go, and immediately notify my manager and the on-call contact that I'm handling it. If I can contain it or determine root cause quickly, I'd do that. If it looks like it'll take longer, I'd get a senior analyst on a call to take over while I handoff everything I've found. For P2 or lower, I'd do a proper handoff — document clearly what I found, what still needs investigation, and escalate before I leave. The key is never to just leave without proper escalation and documentation."

### Q: What's your day-to-day task? (SOC L2 standard opener)
**Morning/start of shift:** Review overnight alerts/incidents, check for escalated P1/P2s, scan for critical patterns
**Throughout the day:** Triage incoming alerts (real vs false positive), RCA on real alerts, document and escalate, close false positives with notes, review Nessus/vulnerability scans
**End of shift:** Handoff to next shift — open incidents, rules needing tuning, update ticket documentation for SLA tracking

**Model answer:** "My day starts by reviewing overnight alerts and checking if any P1/P2s escalated. I triage new alerts using Kibana — checking if they're real threats or false positives by correlating with CrowdStrike and network logs. For real incidents, I do a full RCA, document it in Jira, and escalate if needed. I also review vulnerability scans and close out old tickets. At end of shift I handoff to the next analyst with any open items."

---

## PART 11 — Self-Introduction Template

> "Hi, I'm Amrit Srivastava. I have four-plus years of hands-on experience in Security Operations and SOC monitoring across AWS and Azure environments. My core expertise is in SIEM monitoring, incident triage, and log analysis using Elastic Stack, CrowdStrike, and Darktrace. I've done extensive work on threat detection, incident response, root cause analysis, and vulnerability management. Most recently, I've been working on cloud security operations and threat detection for a large production environment with 380-plus servers. I'm looking for a role where I can apply my ELK expertise and incident response experience to a client-facing SOC environment."

---

## PART 12 — Final Prep Checklist

- [ ] Re-read the Nessus/vulnerability management honest framing — highest-risk topic
- [ ] Say the `grep | awk | sort | uniq -c | sort -nr` pipeline out loud until fluent
- [ ] Recall one real incident in full detail: alert → investigation → root cause → fix → documentation
- [ ] Memorize the P1/P2/P3 severity table
- [ ] Memorize CVSS severity bands and prioritization logic (exploit availability + exposure + asset criticality)
- [ ] Memorize ELK data flow: Beats → Logstash (grok parsing) → Elasticsearch (indexing) → Kibana (visualization)
- [ ] Be ready for the "1000 alerts/day" triage framework — severity filter → group → correlate → baseline check → document
- [ ] Be ready for the "6 PM, no senior available" judgment question — stay for P1, escalate/handoff properly otherwise
- [ ] Be honest and calm on Python (limited exposure) and Darktrace (monitoring only, not rule tuning)
- [ ] Practice the self-introduction until it flows naturally in ~30-45 seconds
- [ ] Lead with real strengths: Wazuh hands-on deployment, CrowdStrike/Elastic/Darktrace SOC monitoring, Linux troubleshooting, investigation-before-action discipline
