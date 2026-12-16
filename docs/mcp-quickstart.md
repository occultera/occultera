<!-- Ready-made MCP guide for Occultera 1.0. Replace occultera.example.com with your Occultera address.
     Your own installation serves the same file with its real address and tool list at
     MCP access → "Download the MCP guide (.md)" (/mcp-access/occultera-mcp.md). -->

# Occultera MCP: connection and usage guide

Server: `https://occultera.example.com/mcp` (Streamable HTTP). Create a personal token on the **MCP access** page and replace `PASTE_YOUR_TOKEN_HERE` below with it. Keep this file private once the token is in it.

## Connect

### Claude Code
```sh
claude mcp add --transport http occultera https://occultera.example.com/mcp --header "Authorization: Bearer PASTE_YOUR_TOKEN_HERE"
```

### Clients with an `mcpServers` JSON (Cursor, Windsurf, Claude Desktop with remote servers …)
```json
{
  "mcpServers": {
    "occultera": {
      "type": "http",
      "url": "https://occultera.example.com/mcp",
      "headers": {
        "Authorization": "Bearer PASTE_YOUR_TOKEN_HERE"
      }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)
```json
{
  "servers": {
    "occultera": {
      "type": "http",
      "url": "https://occultera.example.com/mcp",
      "headers": {
        "Authorization": "Bearer PASTE_YOUR_TOKEN_HERE"
      }
    }
  }
}
```

### Clients that only start local servers (stdio bridge, standard-library Python)
```sh
curl -fsSL -o occultera-mcp.py https://occultera.example.com/mcp-access/occultera-mcp.py   # or download it from this page
```
```json
{
  "mcpServers": {
    "occultera": {
      "command": "python3",
      "args": [
        "/path/to/occultera-mcp.py",
        "https://occultera.example.com/mcp"
      ],
      "env": {
        "WDT_MCP_TOKEN": "PASTE_YOUR_TOKEN_HERE"
      }
    }
  }
}
```

### Test from a terminal
```sh
curl -s https://occultera.example.com/mcp -H 'Authorization: Bearer PASTE_YOUR_TOKEN_HERE' -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | head -c 300
```

## For the AI assistant using this server

- Start with `help` and `list_environments`; every other tool takes an environment id.
- Answer from tool results only. Name the rule id, agent and time of every alert you rely on.
- Wazuh 4.x and 5.x use different field names; the tools translate common 4.x names, but rules you write for a 5.x environment are Sigma with Wazuh Common Schema fields (`source.ip`, `user.name`, `event.outcome`), never `data.*` or `rule.*`.
- On 5.x, `|re` is a Lucene regexp: it matches the whole value, has no `^`/`$`, and never matches a numeric field. Prefer `|contains`, `|startswith`, `|endswith` and lists of numbers.
- Personal data in results is masked. Do not try to reconstruct it.
- Nothing you propose goes live by itself: knowledge entries and rule drafts wait for a person to approve them in Occultera. Say what you proposed and where it can be reviewed.
- A read-only token cannot submit reviews or propose drafts; say so instead of retrying.

---

# What you can ask

Occultera exposes your Wazuh 4.x and 5.x environments to an MCP client. Tools depend on the environment (the `help` tool lists exactly what yours offers); these are the groups:

## Start here
- `help` — what this server offers, per environment
- `list_environments` — environment ids, Wazuh version, status

## Investigate alerts
- `search_alerts` — alerts / findings with filters
- `aggregate_alerts` — top values of a field
- `rule_timeline` — hits of rules over time
- `ip_profile` — everything an IP did
- `correlate_around` — events around one alert
- `vulnerabilities` — open vulnerabilities
- `agent_info` — agent details, last keep-alive

## Daily review, reports, audit
- `start_review` — start the daily review (brief + checklist)
- `submit_review` — submit the review report
- `list_reports` — earlier reports
- `get_report` — one report
- `inbox` — open items to decide on
- `audit_report` — monthly audit report

## Knowledge and rule drafts
- `propose_knowledge` — propose a knowledge entry (waits for approval)
- `knowledge` — approved knowledge
- `validate_rule_xml` — check a 4.x rule (XML)
- `simulate_rule` — run a 4.x rule on stored events
- `rule_info` — a rule's definition and stats
- `logtest` — test an event against the rules

## Other sources (when configured)
- `prom_query` — Prometheus instant query
- `prom_range` — Prometheus range query
- `prom_alerts` — Prometheus alerts
- `loki_query` — Loki logs
- `loki_labels` — Loki labels
- `k8s_get` — read Kubernetes objects
- `k8s_logs` — pod logs

## Example prompts
- “Is the SIEM healthy? Any silent agents or gaps in the last 24 hours?”
- “Profile 203.0.113.7: what did it do this week, which rules and agents?”
- “Why did rule 5710 spike yesterday? Show the timeline and the top sources.”
- “Run today's daily review for prod and submit the report.”
- “This is noise / a detection gap — propose a rule change with test events.”
- “Summarise last month's audit report: outages, rule changes, overdue vulnerabilities.”

## Safety
- Read-only: tools query the indexer and the Wazuh API; nothing is deployed or deleted from here.
- Proposals (knowledge, rule drafts) have no effect until a person approves them in Occultera; rules are deployed from there.
- Personal data is masked as pseudonyms (<kind:hash>); pass them back as they are, Occultera resolves them.

## Tokens

- Create one per person and client on **MCP access**; it is shown once. Read tokens cannot submit reviews or propose drafts.
- Pick an expiry; revoke a token there when a laptop is lost or a person leaves.
- The operator token (`MCP_TOKEN`) is for automation, not for people.
