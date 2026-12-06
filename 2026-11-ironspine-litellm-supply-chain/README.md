# Threat Hunt Report: Operation IRONSPINE

**LiteLLM PyPI supply-chain compromise at NovaBridge Analytics**

| | |
|---|---|
| **Hunt performed** | 24–27 November 2026 |
| **Incident window** | 24 October 2026, 14:00–16:00 UTC |
| **Environment** | Simulated three-host Linux estate (Cyber Range lab). The organization, hosts, accounts and addresses are fictional. |
| **Tooling** | Microsoft Defender advanced hunting, Log Analytics workspace `LAW-HuntPractice`, KQL |
| **Frameworks** | NIST SP 800-61 incident response lifecycle, MITRE ATT&CK Enterprise |
| **Verdict** | **Confirmed compromise.** A backdoored dependency stole credentials on two hosts, persisted on production, dumped customer data from PostgreSQL and sent data to an attacker-controlled server. |

> Sources are marked in the text: unmarked facts come from my own queries against the lab telemetry; **†** marks facts confirmed in the lab's answer debriefs; **‡** marks facts from public reporting on the real-world litellm compromise.

---

## 1. Executive summary

At about 15:00 UTC on 24 October 2026, a process monitor on the production server **nb-app01** reported a CPU and memory spike and an outbound connection to an address missing from the LiteLLM proxy configuration. The operations team blamed a container restart storm during a routine deployment.

The hunt disproved that explanation and found a supply-chain compromise:

1. An automated weekly dependency update on the CI/CD runner **nb-cicd01** upgraded `litellm` from 1.82.6 to the backdoored **1.82.8** (14:15:25).
2. The package's `.pth` startup hook ran the backdoor as soon as Python next started on the runner (14:22:49). It stole the runner's secrets.
3. The pipeline baked the poisoned package into the production image and deployed it. The backdoor ran on nb-app01 at 14:26:43, **11 minutes 18 seconds after the install**, with no human involved.
4. On production it stole the application's secrets, installed a systemd user service disguised as `sysmon`, used the stolen `app_svc` database login to map and dump PostgreSQL on **nb-db01**, and sent data to **198.51.100.44** (`models.litellm.cloud`) over port 443.

The resource alert fired about **33 minutes after** the backdoor first ran on production. By then credential theft, persistence, database reconnaissance and exfiltration had all happened.

---

## 2. Scope and environment

| Host | IP | Role |
|---|---|---|
| nb-cicd01 | 10.7.0.10 | CI/CD runner (GitHub Actions, self-hosted) |
| nb-app01 | 10.7.0.20 | Production analytics API and LiteLLM proxy (Docker) |
| nb-db01 | 10.7.0.30 | PostgreSQL 15 database |

| Data source | What it showed |
|---|---|
| `DeviceProcessEvents_CL` | Process creation with parent chain and command line |
| `DeviceNetworkEvents_CL` | Outbound connections with initiating process and PID |
| `DeviceFileEvents_CL` | File creation |
| `DeviceLogonEvents_CL` | Interactive and remote logons |
| `CICDPipeline_CL` | Pipeline jobs, steps and step output |
| `PackageAudit_CL` | Python package installs and upgrades |
| `Syslog` (nb-db01) | PostgreSQL connection and statement audit lines |

Every query was scoped to the lab run with `RunId == "is-214-20261024"` (`RunId_CF` for Syslog).

---

## 3. Incident timeline (UTC, 24 October 2026)

| Time | Host | Event |
|---|---|---|
| 14:15:25 | nb-cicd01 | `weekly-dependency-update` job: `pip/24.0` upgrades litellm **1.82.6 → 1.82.8** |
| 14:15:26 | nb-cicd01 | pip creates `/opt/venv/lib/python3.11/site-packages/litellm_init.pth` |
| 14:22:49 | nb-cicd01 | `pytest` starts Python, and the `.pth` file runs `python3 -c "exec(__import__('base64').b64decode(...))"` as `runner`. **First execution.** |
| 14:22:50–14:23:07 | nb-cicd01 | Payload runs `env` and reads `.env`, `.aws/credentials`, `.docker/config.json` and `.git/config`, then runs `pip list --format=json` |
| 14:25:32 | nb-cicd01 | Pipeline builds `registry.novabridge.io/analytics-api:latest` (commit `a3f7c1e`), running `pip install -r requirements.txt` |
| 14:25:38 | nb-cicd01 | Image pushed to the internal registry |
| 14:25:43 | nb-cicd01 | Deploy step: "Deploying analytics-api:latest to nb-app01... `docker pull && docker-compose up -d`" |
| 14:25:44 | nb-app01 | `sshd → docker` |
| 14:26:38 | nb-app01 | `dockerd → python3`: `gunicorn analytics.wsgi:app` starts |
| 14:26:43 | nb-app01 | gunicorn's Python runs the same base64 payload as `app_svc`. **First execution on production.** |
| 14:26:44–49 | nb-app01 | `env`, then reads of `/srv/analytics/.env`, `/home/app_svc/.aws/credentials`, `/home/app_svc/.docker/config.json`, `/srv/analytics/.git/config` |
| 14:26:50 | nb-app01 | First connection to **198.51.100.44:443** |
| 14:26:53 | nb-app01 | `mkdir -p /home/app_svc/.config/sysmon` |
| 14:27:06 | nb-app01 | `systemctl --user enable --now sysmon.service` |
| 14:28:44 | nb-app01 | systemd starts `python3 /home/app_svc/.config/sysmon/sysmon.py` as **PID 3070** † |
| 14:28:47 | nb-app01 | PID 3070 connects to 10.7.0.30:5432 from local port **51200** |
| 14:28:50–51 | nb-db01 | PostgreSQL logs a connection from 10.7.0.20 port **51200**, authorized as `app_svc` |
| 14:28:55 | nb-db01 | First system-catalog query |
| 14:32:17–20 | nb-app01 | `sysmon.py` runs `gzip -c /tmp/.nb/dump.csv`, then `base64 /tmp/.nb/dump.csv.gz` |
| 14:35:30 | nb-db01 | Last attacker query |
| 15:00:00 | nb-app01 | Last connection to 198.51.100.44 (7 connections in total) |
| ~15:00 | nb-app01 | Resource alert fires |

---

## 4. NIST SP 800-61 incident response lifecycle

> This report follows the four-phase lifecycle from SP 800-61 Rev. 2: Preparation; Detection and Analysis; Containment, Eradication and Recovery; Post-Incident Activity. Rev. 3 (April 2025) supersedes Rev. 2 and frames incident response around the NIST CSF 2.0 Functions. Preparation maps to Govern, Identify and Protect. The incident itself maps to Detect, Respond and Recover.

### 4.1 Preparation

**What was in place:** endpoint process, network, file and logon telemetry on all three hosts; CI/CD and package audit logs; PostgreSQL connection and statement auditing through syslog; resource-usage alerting.

**Preparation gaps the incident exposed:**

- **Unpinned dependencies with no review.** The weekly job installed a brand-new release straight into the build with no hash pinning, approval or waiting period.
- **The pipeline's security scan trusted the package.** The release was published with the project's real PyPI token, so it looked legitimate. † ‡
- **Secrets in plaintext.** API keys, cloud keys, registry and Git tokens, the database URL and a customer encryption key were all readable from `.env` files and environment variables.
- **No egress control.** Production could open connections to an address it had never contacted before.
- **No behavioral detections** for new `.pth` files, interpreters spawning credential reads, or first-seen outbound destinations. The only alert that fired was a resource alert, 33 minutes in.

### 4.2 Detection and Analysis

#### Trigger and hypotheses

| | Hypothesis | Prediction |
|---|---|---|
| **H1** | Container restart storm during the deployment (operations team) | The container runtime starting the same service repeatedly, with a burst near 15:00 |
| **H2** | Malicious package delivered by the dependency update | A package change on the runner, then unusual child processes of Python |

Without a given scope, I started by mapping visibility: I searched every table for each host's name and IP within an hour of the alert and counted rows per table. `PackageAudit_CL` had no rows for nb-app01 but 25 for nb-cicd01. That pointed the hunt at the runner.

![Visibility sweep for nb-cicd01: rows per table, including 25 in PackageAudit_CL.](screenshots/01-runner-visibility-sweep.png)
*Visibility sweep for nb-cicd01: rows per table, including 25 in PackageAudit_CL.*

#### Finding A: Supply-chain entry (T1195.002)

`PackageAudit_CL` on nb-cicd01 records `litellm` upgraded from **1.82.6 to 1.82.8** at 14:15:25 by `pip/24.0`, an automated install by the pipeline, not a person. One second later, `DeviceFileEvents_CL` shows pip creating `litellm_init.pth` in site-packages.

![litellm_init.pth created by pip on nb-cicd01, one second after the upgrade.](screenshots/02-pth-file-created.png)
*litellm_init.pth created by pip on nb-cicd01, one second after the upgrade.*

Python processes every `.pth` file at interpreter startup, so the backdoor runs whenever any Python process starts, even one that never imports litellm. **The hash verified.** A valid hash only proves the registry served this file; it doesn't prove the file is safe.

Public reporting identifies 1.82.7 and 1.82.8 as malicious releases published by the actor group TeamPCP. ‡

#### Finding B: Execution on the runner (T1546.018, T1059.006, T1140)

The backdoor stayed dormant until 14:22:49, when the pipeline's `pytest` step started Python. That process ran `python3 -c "exec(__import__('base64').b64decode(...))"`, which decodes and runs a hidden payload.

Public reporting described the real payload accidentally fork-bombing hosts. ‡ This telemetry showed no such growth: processes started by Python stayed small and flat. I went with the data.

![Children of Python per 5-minute bucket: small counts, no growth.](screenshots/03-python-children-flat.png)
*Children of Python per 5-minute bucket: small counts, no growth.*

#### Finding C: Propagation to production (T1195.002)

`CICDPipeline_CL` shows the dependency job building `analytics-api:latest` at 14:25:32, pushing it at 14:25:38, and deploying it to nb-app01 at 14:25:43. On nb-app01, `sshd → docker` follows **one second later**. The gunicorn app starts at 14:26:38, and the same base64 payload runs at 14:26:43.

**The backdoor travelled inside the container image.** No attacker moved between the hosts: the deployment pipeline delivered it.

Ruled out:
- **Direct movement from the runner:** no logon on nb-app01 came from 10.7.0.10.
- **The engineer's logon:** user `p.ndiaye` logged on over SSH from 10.7.0.50 at 14:25:27, 17 seconds before docker started. A deploy-log entry that names nb-app01, one second before docker starts, is stronger evidence than a nearby logon on a busy server. I didn't check the account on the `docker` process itself.

![Logons on nb-app01 before the deployment: routine engineer SSH sessions, none from the runner.](screenshots/05-app01-logons.png)
*Logons on nb-app01 before the deployment: routine engineer SSH sessions, none from the runner.*

#### Finding D: Credential access (T1552.001, T1518)

On both hosts, the payload's children read the same four credential files within seconds, after dumping environment variables with `env`:

| nb-cicd01 (`runner`) | nb-app01 (`app_svc`) |
|---|---|
| `/opt/runner/_work/analytics-platform/.env` | `/srv/analytics/.env` |
| `/home/runner/.aws/credentials` | `/home/app_svc/.aws/credentials` |
| `/home/runner/.docker/config.json` | `/home/app_svc/.docker/config.json` |
| `/opt/runner/_work/analytics-platform/.git/config` | `/srv/analytics/.git/config` |

The production `.env` also held a `CUSTOMER_ENCRYPTION_KEY` that the runner did not have. † The blast radius on production is larger.

![Every command the backdoor launched on both hosts: env, credential reads, persistence and packaging.](screenshots/04-backdoor-commands.png)
*Every command the backdoor launched on both hosts: env, credential reads, persistence and packaging.*

#### Finding E: Persistence (T1543.002, T1036.005)

At 14:26:53 the payload created `~/.config/sysmon/` and at 14:27:06 enabled a **systemd user service** named `sysmon.service`. systemd started `sysmon.py` at 14:28:44. The unit file lives at `~/.config/systemd/user/sysmon.service`. †

A user-level service needs no root and survives logouts. The name imitates Sysmon for Linux, but real Sysmon is a compiled binary in a system path, not a Python script in a user's `.config` folder.

#### Finding F: Exfiltration (T1041, T1071.001, T1573.001)

**Destination.** Every outbound connection on nb-app01 comes from `/usr/bin/python3`, and checking IP reputation was useless (lab addresses, and real attackers use fresh infrastructure too). So I compared each public destination's connection counts and timing:

- The legitimate provider destinations (14 of them) had hundreds of connections each, across the whole window.
- **198.51.100.44** had **7**. It first appeared at 14:26:50, seven seconds after the backdoor ran, and its last connection was at 15:00:00.

![External destinations from nb-app01 after 14:26: 198.51.100.44 has 7 connections; providers have hundreds.](screenshots/06-app01-destinations.png)
*External destinations from nb-app01 after 14:26: 198.51.100.44 has 7 connections; providers have hundreds.*

**Disproving the "legitimate endpoint" claim.** The proxy alert named the destination `models.litellm.cloud`, and a colleague argued that the "litellm" in the name made it legitimate. Splitting every destination's connections at the backdoor's start time (14:26:43) showed that 198.51.100.44 had **zero** connections before the compromise. A real LiteLLM endpoint would be in the baseline.

**Discriminator.** Port (443), protocol and process name were the same for both kinds of traffic. **Process ID** separated them: all 7 exfiltration connections came from PIDs **3061** and **3070**. Those two PIDs never contacted a legitimate provider. Their only other connection was PID 3070's single connection to the database. The legitimate traffic came from a different set of PIDs.

![PIDs 3061 and 3070 reach only 198.51.100.44 and, once, the database.](screenshots/07-pid-discriminator.png)
*PIDs 3061 and 3070 reach only 198.51.100.44 and, once, the database.*

**Contents.** Public reporting describes the payload encrypting stolen data with **AES-256-CBC** and wrapping the AES key with an embedded **4096-bit RSA public key (OAEP)**. ‡ The network telemetry records connections, not contents. The exfiltrated data **cannot be recovered** from it.

#### Finding G: Database reconnaissance and collection (T1078, T1087, T1213, T1074.001, T1560.001, T1132.001)

Stacking the PostgreSQL audit lines on nb-db01 by message separated the attacker's queries from the application's routine `SELECT 1` health checks and connection churn. Two characteristics marked the attacker's queries:

1. **They read system catalogs:** `information_schema.tables`, `information_schema.columns` for `customers` and `analytics_results`, `pg_catalog.pg_roles WHERE rolcanlogin`, `pg_stat_user_tables ORDER BY n_live_tup DESC`.
2. **They pulled whole tables:** `SELECT * FROM user_accounts`, `SELECT * FROM api_keys WHERE revoked = false`, `SELECT * FROM customers LIMIT 5000`, and `COPY (SELECT * FROM customers) TO STDOUT WITH CSV`. The application names specific columns.

![PostgreSQL audit lines stacked by message: catalog queries and whole-table reads appear once each.](screenshots/08-db-query-stacking.png)
*PostgreSQL audit lines stacked by message: catalog queries and whole-table reads appear once each.*

**Who ran them.** Every connection came from 10.7.0.20 as `app_svc`, the same as the real application, so neither the source host nor the account told them apart. The session that ran the attack opened at 14:28:50 from source port **51200**. On nb-app01, the connection from local port **51200** at 14:28:47 belongs to **PID 3070**: the `sysmon.py` persistence script. The matching port ties the two logs together. The three-second gap is normal clock drift between hosts.

![Connections to nb-db01 before the first catalog query: the 14:28:50 session from port 51200 logs in as app_svc.](screenshots/09-db-connection-lines.png)
*Connections to nb-db01 before the first catalog query: the 14:28:50 session from port 51200 logs in as app_svc.*

![On nb-app01, local port 51200 at 14:28:47 belongs to PID 3070.](screenshots/10-socket-to-pid.png)
*On nb-app01, local port 51200 at 14:28:47 belongs to PID 3070.*

The backdoor read both the environment and the `.env` file before this connection. The lab debrief confirms the credentials came from the exfiltrated `DATABASE_URL` environment variable. † No anomalous SSH logon to nb-db01 occurred. †

**Exposure.** The catalog queries gave the attacker a full map of the database: every table, the exact columns in the customer data, row counts showing which tables are largest, and every role that can log in. The `COPY` of `customers` to CSV is the likely source of `/tmp/.nb/dump.csv`, which `sysmon.py` compressed and base64-encoded at 14:32:17–20.

#### Finding H: The restart storm did not happen

- **Visibility check first.** Before treating the missing restarts as evidence, I confirmed the sensor records container-runtime processes: `dockerd` does appear on nb-app01.

![Container runtime activity on nb-app01: one SSH-launched docker command and a single container start.](screenshots/11-runtime-visibility-check.png)
*Container runtime activity on nb-app01: one SSH-launched docker command and a single container start.*
- **One container start.** In the whole window there was a single `dockerd → python3` start (14:26:38), not repeated restarts.
- **No burst at 15:00.** Between 14:45 and 15:15, process activity on nb-app01 was steady routine work (all children of `bash`), with no container runtime activity and no spike at alert time.

![Everything started on nb-app01 between 14:45 and 15:15: steady routine work, no runtime restarts.](screenshots/12-steady-activity-at-alert.png)
*Everything started on nb-app01 between 14:45 and 15:15: steady routine work, no runtime restarts.*
- **Malicious activity came first.** Credential theft, persistence and packaging all began at 14:26, well before the alert.

H1 is rejected and H2 is confirmed.

#### Root cause chain

1. An autonomous bot, hackerbot-claw, exploited a misconfigured GitHub Actions workflow in the Trivy repository, and Trivy's action release tags were poisoned. ‡
2. LiteLLM's own CI ran the poisoned Trivy action, which stole LiteLLM's PyPI publishing token. ‡
3. TeamPCP used the token to publish litellm 1.82.7 and 1.82.8. ‡
4. NovaBridge's unpinned weekly update pulled 1.82.8 without review.
5. The pipeline built it into the production image and deployed it.
6. On production, the backdoor stole credentials, persisted, dumped the database and exfiltrated data.

Public reporting is not settled on whether hackerbot-claw was operated by TeamPCP or was a separate actor whose access TeamPCP used. ‡ Of the four links, only steps 4 and 5 were under NovaBridge's control.

#### Visibility limitations

| Question | Why it couldn't be answered from the hosts |
|---|---|
| What data left the network? | Encrypted payload, and flow-level network telemetry carries no contents |
| Which domain did nb-app01 resolve? | Endpoint network events hold IPs only; the domain came from the proxy alert |
| How did the deploy log on to nb-app01? | `sshd` started `docker`, but no matching logon record exists |
| Was `litellm_init.pth` written on nb-app01? | It arrived inside an image layer, so no file-creation event was logged |

**Open items not covered by this hunt:** outbound connections from nb-cicd01 were not analyzed, so treat the runner's secrets as exposed; and python3 on nb-app01 connected to the cloud metadata address 169.254.169.254, which was not attributed to a process.

### 4.3 Containment, Eradication and Recovery (recommended, in priority order)

1. **Revoke and rotate every exposed credential on both hosts:** LLM provider API keys, AWS keys, the `app_svc` database password, Docker registry and Git tokens, and `CUSTOMER_ENCRYPTION_KEY`. This comes first because the attacker holds working credentials that work from anywhere, and cleaning the hosts does not take them away.
2. **Remove persistence and the backdoor:** stop and disable the `sysmon.service` user unit, delete `~/.config/sysmon/sysmon.py`, `~/.config/systemd/user/sysmon.service` and `litellm_init.pth`. Otherwise the attacker keeps a live foothold.
3. **Pin litellm to a verified clean version (1.82.6) and block 1.82.7 and 1.82.8.** Purge the `analytics-api:latest` image built from commit `a3f7c1e` and rebuild the runner and the application from known-good images. Otherwise any rebuild or restart reinfects production.
4. **Block 198.51.100.44 and `models.litellm.cloud` at the perimeter,** because the persistence script keeps contacting this server.
5. **Gate the pipeline:** install only hash-pinned versions from a known-good manifest, require review or a waiting period for new releases, and scan dependencies before deployment. Otherwise the next poisoned upstream release reaches production in about 11 minutes.

Also: hunt for `litellm_init.pth` and the `sysmon` artifacts on every other Python host, and involve legal and privacy teams, because the `customers` table was dumped and the customer encryption key was exposed.

### 4.4 Post-Incident Activity

#### Key metrics

| Measure | Value |
|---|---|
| Install on runner → first execution on production | 11 min 18 s |
| First execution on runner → first execution on production | 3 min 54 s |
| Backdoor execution → first exfiltration connection | 7 s |
| First execution on production → resource alert | ~33 min |
| Exfiltration channel active | 14:26:50–15:00:00 (7 connections) |
| Attacker database session | 14:28:50–14:35:30 |

#### Detection opportunities

| Detection | Logic | ATT&CK |
|---|---|---|
| New Python startup hook | `.pth` file created in `site-packages` | T1546.018 |
| Encoded Python execution | `python3 -c` with `b64decode` and `exec` in the command line | T1059.006, T1140 |
| Interpreter reading secrets | Child of python or node runs `cat`, `cp` or `base64` on `.env`, `.aws/credentials`, `.docker/config.json`, `.git/config` | T1552.001 |
| User-level persistence | `systemctl --user enable`, or new files in `~/.config/systemd/user/` | T1543.002 |
| First-seen destination | Public IP from a production host with no connections in the baseline window | T1041 |
| App account doing reconnaissance | Application DB account querying `information_schema` or `pg_catalog`, or running `COPY ... TO STDOUT` | T1078, T1213 |

#### Lessons learned (analyst)

1. **Telemetry beats threat intel.** Public reporting described a fork bomb, and I predicted growing process counts. The data showed small, flat counts. I followed the data.
2. **Check visibility before using an absence as proof.** "No restarts" only meant something once I'd confirmed the sensor records container-runtime processes.
3. **A near-time match isn't proof.** The 17-second logon was a coincidence. A log entry that names the target was the real evidence.
4. **Group before reading.** Stacking turned hundreds of rows into a short list in which the rare rows stood out.
5. **Baseline, not reputation.** The exfiltration address was clean on reputation checks. What gave it away was being absent from the baseline.
6. **Check every table.** I found the persistence script in process events but missed its unit file, which was in file events.
7. **Rule out the other path.** Before attributing the database access to the backdoor, confirm that no one logged on to the database server directly.

---

## 5. MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1195.002 Supply Chain Compromise: Compromise Software Supply Chain | litellm 1.82.8 pulled by the automated update and deployed in the image |
| Execution | T1059.006 Command and Scripting Interpreter: Python | `python3 -c "exec(...b64decode(...))"` on both hosts |
| Persistence, Privilege Escalation | T1546.018 Event Triggered Execution: Python Startup Hooks | `litellm_init.pth` runs at every interpreter start |
| Persistence | T1543.002 Create or Modify System Process: Systemd Service | `sysmon.service` user unit starting `sysmon.py` |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information | Base64 payload decoded at runtime |
| Defense Evasion | T1036.005 Masquerading: Match Legitimate Name or Location | `sysmon` name imitating Sysmon for Linux |
| Defense Evasion, Persistence | T1078 Valid Accounts | Stolen `app_svc` database credentials |
| Credential Access | T1552.001 Unsecured Credentials: Credentials In Files | `.env`, `.aws/credentials`, `.docker/config.json`, `.git/config` |
| Discovery | T1518 Software Discovery | `pip list --format=json` |
| Discovery | T1087 Account Discovery | `pg_catalog.pg_roles WHERE rolcanlogin` |
| Collection | T1213 Data from Information Repositories | `SELECT *` and `COPY ... TO STDOUT` against customer tables |
| Collection | T1074.001 Data Staged: Local Data Staging | `/tmp/.nb/dump.csv` |
| Collection | T1560.001 Archive Collected Data: Archive via Utility | `gzip -c /tmp/.nb/dump.csv` |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols | Port 443 to 198.51.100.44 |
| Command and Control | T1132.001 Data Encoding: Standard Encoding | `base64 /tmp/.nb/dump.csv.gz` |
| Command and Control | T1573.001 Encrypted Channel: Symmetric Cryptography | AES-256-CBC payload ‡ |
| Exfiltration | T1041 Exfiltration Over C2 Channel | 7 connections to 198.51.100.44 from PIDs 3061 and 3070 |

---

## 6. Indicators of compromise

| Type | Indicator |
|---|---|
| Package | `litellm` 1.82.7 and 1.82.8 (PyPI) ‡ |
| File | `site-packages/litellm_init.pth` |
| File | `/home/app_svc/.config/sysmon/sysmon.py` |
| File | `~/.config/systemd/user/sysmon.service` † |
| File | `/tmp/.nb/dump.csv`, `/tmp/.nb/dump.csv.gz` |
| Domain | `models.litellm.cloud` |
| IP | `198.51.100.44` (TCP 443) |
| Container image | `registry.novabridge.io/analytics-api:latest`, built from commit `a3f7c1e` |
| Command line | `python3 -c "exec(__import__('base64').b64decode(...))"` |

---

## Appendix A: Key queries

All queries are KQL. Each opens with its purpose. The same queries are in the [`queries/`](queries/) folder as `.kql` files.

**A1. Package changes on the CI/CD runner**

```kql
// =====================================================================
// PURPOSE: Find what the pipeline installed or upgraded, and when.
// QUESTION: Which package versions changed on nb-cicd01, and who installed them?
// WHAT TO LOOK FOR: litellm moving to 1.82.7/1.82.8; InstalledBy showing automation.
// =====================================================================
// Package install records for this hunt
PackageAudit_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// Only the CI/CD runner
| where Computer == "nb-cicd01"
// Sort chronologically before projecting
| order by TimeGenerated asc
// Columns that tell the install story
| project TimeGenerated, PackageName, PreviousVersion, Version, Source,
          Action, HashVerified, InstalledBy
```

**A2. The startup hook on disk**

```kql
// =====================================================================
// PURPOSE: Find the .pth file the backdoored package dropped.
// QUESTION: On which hosts was litellm_init.pth created, and by what?
// WHAT TO LOOK FOR: A .pth file created by pip in site-packages.
// =====================================================================
// File events for this hunt
DeviceFileEvents_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// The backdoor's .pth file, or anything litellm-related
| where FileName has "litellm_init" or FileName endswith ".pth" or FolderPath has "litellm"
// Oldest first
| order by Timestamp asc
// Which host, which file, where, and which process wrote it
| project Timestamp, DeviceName, FileName, FolderPath, ActionType, InitiatingProcessFileName
```

**A3. What the backdoor ran**

```kql
// =====================================================================
// PURPOSE: See every command the backdoor launched on each host.
// QUESTION: Which files were read, what persistence was set up, and
//   what started the Python process in the first place?
// WHAT TO LOOK FOR: env, cat of credential files, mkdir/systemctl, gzip/base64.
// =====================================================================
// Process events for this hunt
DeviceProcessEvents_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// Only processes started by Python (the backdoor lives inside Python)
| where InitiatingProcessFileName startswith "python"
// Group by host, then in the order they happened
| order by DeviceName asc, Timestamp asc
// Who ran it, what ran, and the parent's command line
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessCommandLine
```

**A4. How the package reached production**

```kql
// =====================================================================
// PURPOSE: Prove how the backdoored package reached nb-app01.
// QUESTION: Did the runner build, push and deploy an image after the install?
// WHAT TO LOOK FOR: Build/push/deploy steps after 14:15 that name the image and nb-app01.
// =====================================================================
// CI/CD pipeline step records for this hunt
CICDPipeline_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// Only the runner
| where Computer == "nb-cicd01"
// Steps that build, push or deploy containers
| where StepName has_any ("build", "push", "docker", "deploy", "image")
     or StepOutput has_any ("docker", "push", "registry", "image")
// In the order they happened
| order by TimeGenerated asc
// Job, step, status and the output that names the image
| project TimeGenerated, JobName, StepName, JobStatus, CommitSha, StepOutput
```

**A5. Testing the restart-storm claim (visibility check)**

```kql
// =====================================================================
// PURPOSE: Check visibility before using "no restarts" as evidence.
// QUESTION: Does the sensor ever record container runtime processes on nb-app01?
// WHAT TO LOOK FOR: Any rows = the sensor can see the runtime, so the
//   absence of repeated restarts is real evidence.
// =====================================================================
// Process events for this hunt
DeviceProcessEvents_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// Only the production app server
| where DeviceName == "nb-app01"
// Container runtime or service manager as the child or the parent
| where FileName has_any ("containerd", "dockerd", "runc", "docker", "systemd")
     or InitiatingProcessFileName has_any ("containerd", "dockerd", "runc", "docker", "systemd")
// One row per parent -> child pair, with how often and when
| summarize Count = count(), First = min(Timestamp), Last = max(Timestamp)
    by InitiatingProcessFileName, FileName
```

**A6. Baseline: which destinations are new?**

```kql
// =====================================================================
// PURPOSE: Test whether the flagged destination is legitimate LiteLLM traffic.
// QUESTION: Did nb-app01 contact each public address before the backdoor ran?
// WHAT TO LOOK FOR: Before = 0 and a few After = new behaviour.
// =====================================================================
// When the backdoor first ran on the production server
let BackdoorStart = datetime(2026-10-24 14:26:43);
// Network events for this hunt
DeviceNetworkEvents_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// Only the production app server
| where DeviceName == "nb-app01"
// Public destinations only
| where not(ipv4_is_private(RemoteIP))
// Connections before vs after the backdoor, per destination
| summarize Before = countif(Timestamp < BackdoorStart),
            After = countif(Timestamp >= BackdoorStart),
            First = min(Timestamp)
    by RemoteIP
// Destinations with no baseline history first
| order by Before asc, First asc
```

**A7. Process ID as the discriminator**

```kql
// =====================================================================
// PURPOSE: Confirm the process ID separates exfiltration from proxy traffic.
// QUESTION: Do PIDs 3061 and 3070 ever connect to a legitimate provider?
// WHAT TO LOOK FOR: Only 198.51.100.44 (plus the DB) = clean discriminator.
// =====================================================================
// Network events for this hunt
DeviceNetworkEvents_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// Only the production app server
| where DeviceName == "nb-app01"
// Only the two PIDs seen in the exfiltration traffic
| where InitiatingProcessId in (3061, 3070)
// Every destination those PIDs reached, with counts
| summarize Connections = count() by InitiatingProcessId, RemoteIP, RemotePort
```

**A8. Attacker queries on the database**

```kql
// =====================================================================
// PURPOSE: Separate the attacker's database queries from the app's.
// QUESTION: Which PostgreSQL audit lines on nb-db01 are rare?
// WHAT TO LOOK FOR: system catalogs, SELECT *, COPY ... TO STDOUT; low counts.
// =====================================================================
// Syslog for this hunt (uses RunId_CF, not RunId)
Syslog
| where RunId_CF == "is-214-20261024"
// Only the database server
| where Computer == "nb-db01"
// Stack identical messages: routine app queries repeat, attacker ones don't
| summarize Count = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
    by ProcessName, SyslogMessage
// Rarest first
| order by Count asc
```

**A9. Tying the database session to a process**

```kql
// =====================================================================
// PURPOSE: Tie the attacker's database session to a process on nb-app01.
// QUESTION: Which process opened the connection that PostgreSQL logged
//   from port 51200 at 14:28:50?
// WHAT TO LOOK FOR: LocalPort 51200 and the PID that owns it.
// =====================================================================
// Network events for this hunt
DeviceNetworkEvents_CL
// Scope to this hunt's data only
| where RunId == "is-214-20261024"
// Only the production app server
| where DeviceName == "nb-app01"
// Connections to the database port
| where RemoteIP == "10.7.0.30" and RemotePort == 5432
// A minute either side of the attacker's session
| where Timestamp between (datetime(2026-10-24 14:28:00) .. datetime(2026-10-24 14:29:30))
// Which process, which PID, which local port
| project Timestamp, InitiatingProcessId, InitiatingProcessFileName,
          InitiatingProcessFolderPath, LocalPort
| order by Timestamp asc
```

---

## Appendix B: References

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* (2012)
- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile* (April 2025): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE ATT&CK Enterprise: https://attack.mitre.org/
- Snyk, *How a Poisoned Security Scanner Became the Key to Backdooring LiteLLM*: https://snyk.io/articles/poisoned-security-scanner-backdooring-litellm
- BleepingComputer, *Popular LiteLLM PyPI package compromised in TeamPCP supply chain attack*: https://bleepingcomputer.com/news/security/popular-litellm-pypi-package-compromised-in-teampcp-supply-chain-attack

*Hunt performed in a simulated environment for training purposes.*
