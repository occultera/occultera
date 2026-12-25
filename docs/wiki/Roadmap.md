# Roadmap

What Occultera does today, what is being built and what comes next. Wazuh 4.x and 5.x are supported side by side; 5.x since 1.0, checked against Wazuh 5.0.0 GA.

Current release: **1.4.3** · Updated 2026-12-25

## ✅ Shipped

| Item | What it gives you |
|---|---|
| **MCP server for Wazuh** | Claude Desktop, Cursor, VS Code or any MCP client investigates with read-only tools and live data. |
| **AI alert triage with your own model** | Claude, OpenAI, Gemini, DeepSeek or a local model (Ollama, vLLM): one report with evidence, questions and rule drafts. |
| **GDPR / KVKK masking** | Detected personal data is pseudonymised before the AI and every MCP client; secrets are removed. |
| **Urgent-alert watch without an AI call** | Critical alerts, login after failures, spikes, silent agents, unusual outbound transfer — within minutes. |
| **Rule drafts you can trust** | Replayed on two weeks of real alerts, logtest in both directions, deployment with rollback, live verification. |
| **Cluster status** | Prometheus and Thanos, several Kubernetes and OpenShift clusters per Wazuh, firing alerts explained by AI. |
| **Monthly audit report and PDF** | Volume, decisions, rule changes, outages, agent coverage, vulnerability SLA — ISMS evidence. |
| **Helm, Kustomize, Docker Compose; signed images** | One container, no extra database, read-only file system; release images signed with cosign, SBOM per build. |
| **Internal groundwork for Wazuh 5 (0.17)** | A schema layer between Occultera and Wazuh; 4.x queries unchanged, checked against a golden report. |
| **AI round without an API key** | Run the daily review in an MCP client (daily_review prompt) or paste a masked brief into Gemini, ChatGPT or Claude and upload the answer. |
| **Indexer health with advice** | Heap, circuit breaker (“Data too large”), shards per GB of heap, unassigned shards — with what to do. |
| **Wazuh version detection** | The connection test shows the Wazuh version; a 5.x server is recognised and explained. |
| **Error reports and anonymous usage data** | On by default, switch off in Settings; structured data only, never alert or log content; open-source collector. |
| **Public demo with a 4.x and a 5.x source** | demo.occultera.dev: the same synthetic story as Wazuh 4.x and as Wazuh 5.0 (preview), side by side — no install, nothing stored. |
| **Wazuh 5.x in test mode (preview, 0.19)** | 4.x and 5.x environments side by side; findings, events and states read through the 5.x adapter; Sigma drafts deployed through the Content Manager with rollback. Tested on 5.0.0-rc2. |
| **Personal MCP tokens** | Each user creates a token in the UI and copies a ready config for Claude Code, Cursor, VS Code or Claude Desktop; read-only for viewers, revocable, audited. |
| **Rule migration tool (preview): custom 4.x XML → Sigma** | Converts simple rules, lists what needs a person, maps fields, checks matches on sample events. Usable on its own. |
| **Wazuh 5.x support — Occultera 1.0** | Checked against Wazuh 5.0.0 GA; Sigma checks for the GA indexer, content packages with Log test, MCP guide as a file. |
| **Exceptions on Wazuh 5.x custom rules — 1.1** | From a finding to a live, verified filter on the rule: fields from the findings, what it would drop, logtest, detector check, clean-up after a failed rollback; drift between spaces and package files. |
| **Open vulnerabilities to DefectDojo — 1.2** | One finding per agent, CVE and package from Wazuh 4.x or 5.x; fixed ones are closed; the export stops when the list is incomplete. Off by default, with a dry run. |
| **Update notice with release notes — 1.3** | Administrators see when a newer version is available and what is in it, in the UI and on the notification channels. One daily download of a public file, no data sent, can be switched off. |
| **Connections page — 1.4** | One page per environment: what comes in, what goes out, and whether each connection works, with the error when it does not. |
| **Detection test — 1.4** | Would Wazuh tell you about this attack? Harmless commands with a marker show what is detected, what is too quiet and what is missed, and why. |
| **ISO 27001 Annex A mapping in the audit report** | Each section of the monthly report linked to the controls it evidences. |

## ⬜ Later

| Item | What it gives you |
|---|---|
| **Decoder drafts; PagerDuty and Opsgenie** | New log sources next to rule drafts; on-call escalation of real incidents. |

Missing something? Open an issue or write to hello@occultera.dev · https://github.com/occultera/occultera/issues · https://occultera.dev/roadmap/
