# Threat Hunting Portfolio

These are threat hunts I've worked from start to finish in simulated enterprise environments ( LogN Pacific/Cyber Range): from a vague alert or tip to the root cause, the blast radius and what to fix. Each write-up follows the **NIST SP 800-61** incident response lifecycle, maps every finding to **MITRE ATT&CK**, and includes the KQL queries and result screenshots behind each conclusion.

## Hunts

| Hunt | Scenario | Key ATT&CK techniques | What it shows |
|---|---|---|---|
| [Operation IRONSPINE](./2026-11-ironspine-litellm-supply-chain/) | Backdoored LiteLLM package reaches production through a CI/CD pipeline, steals credentials and dumps a PostgreSQL database | T1195.002, T1546.018, T1552.001, T1543.002, T1041 | Disproving a colleague's explanation, baselining outbound traffic, tying a database session to a process across hosts |

## How each write-up is organized

1. **Executive summary:** what happened, in a few lines
2. **Timeline:** every key event in UTC
3. **NIST SP 800-61 phases:** Preparation; Detection and Analysis; Containment, Eradication and Recovery; Post-Incident Activity
4. **MITRE ATT&CK mapping** and **indicators of compromise**
5. **Queries** (also in each hunt's `queries/` folder) and **screenshots** of the results

Every fact is marked by its source: my own queries, the lab's debrief, or public reporting. Inferences are never presented as observations.

---

*All organizations, hosts, accounts and addresses in these reports are fictional lab data.*
