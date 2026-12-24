# Open vulnerabilities to DefectDojo (optional)

Occultera reads the open vulnerabilities of an environment from the Wazuh indexer and sends them to DefectDojo as
*Generic Findings Import*, on Wazuh 4.x and 5.x alike. It is off by default.

With `url`, `token` and `product_type` set, **Analysis → Vulnerabilities** also shows the open findings of that product type
from every scanner (read only, also while `enabled` is false). Decisions made in DefectDojo do not change Occultera's own
SLA figures.

```yaml
environments:
  - id: prod
    defectdojo:
      enabled: true
      url: "https://defectdojo.example.com"
      token: "${DEFECTDOJO_TOKEN:-}"
      ui_url: ""                       # address for links, when url is a cluster-internal name
      product_type: "Infrastructure"   # must already exist
      product: ""                      # default: "Wazuh - <environment name>", created when missing
      min_severity: High
      time: "06:30"                    # once a day in app.timezone; empty = only by command
      max_drop_percent: 30
```

```sh
python -m app.dojo --env prod                      # dry run
python -m app.dojo --env prod --out findings.json  # dry run, and write the file
python -m app.dojo --env prod --send               # send
```

The dry run also works before `enabled: true`; with `url` and `token` set it checks that the product type exists.

## What becomes a finding

One finding per agent, CVE and package. Several installed versions of a package are one finding. The agent is
identified by its name, so re-enrolling it (new agent id) changes nothing.

DefectDojo recognises a generic finding by a hash of its content. Title, description and host therefore contain
only the CVE, package, agent and environment; version, CVE text and score are in other fields. A risk acceptance or
false-positive mark so survives a package update that does not fix the CVE.

Records of a Windows build the server no longer runs are left out (1.4.1; needs the Wazuh API).

## When it stops

A reimport **closes** findings that are missing from the file. The export sends nothing when:

- a shard failed, or fewer documents came back than were counted;
- no vulnerability was found;
- the number dropped by more than `max_drop_percent` since the last export. If the drop is real (a large patch
  round, removed agents, a higher `min_severity`), run once with `--send --allow-drop`.

A failed scheduled export is written to the log and sent to the notification channels.

## Account and data

Use a separate DefectDojo account that is not a superuser. DefectDojo receives real host names, package names and
CVEs: `privacy.mode` masks what goes to the AI, not this export.

With the Kubernetes NetworkPolicy enabled, allow egress from the Occultera pod to DefectDojo.

Checked against a live DefectDojo 3.5.300 (open source) with Wazuh 4.14: a second send left the number of findings
unchanged. Start with the dry run and `min_severity: Critical`. Step by step: [wiki](https://github.com/occultera/occultera/wiki/DefectDojo).
