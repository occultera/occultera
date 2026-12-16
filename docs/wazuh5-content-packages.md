# Wazuh 5.x content packages

A content package is a folder of your own **decoders** and **Sigma rules** for Wazuh 5.x, kept in Git and pushed
to the indexer's Content Manager with one command. Occultera checks it first (the mistakes 5.0.0 GA accepts
silently are refused or warned about), keeps the ids the Content Manager hands back, and promotes only the
package's own changes. Example: [`examples/wazuh5-packages/kubernetes-audit`](../examples/wazuh5-packages/kubernetes-audit)
(Kubernetes / Rancher audit, 2 decoders, 9 rules ported from 4.x).

Use it for a new log source or for porting a set of 4.x rules. For one rule the AI proposed, use **Approve and
deploy** in Occultera instead ([rule-deployment.md](rule-deployment.md#wazuh-5x)).

## Layout

```
my-package/
  package.yaml
  decoders/01-decoder-core-wazuh-message.yml   # root decoder of the custom space (once per space)
  decoders/02-decoder-my-source.yml
  rules/11-my-rule.yml
  tests/my-source.jsonl                          # raw events, one per line
```

```yaml
# package.yaml
root_decoder: decoders/01-decoder-core-wazuh-message.yml   # optional; sets the draft policy's root decoder
integrations:
  - key: k8s                       # local name, used by logtest and the state file
    title: custom-kubernetes       # integration title = Security Analytics log type = rules' logsource.product
    category: cloud-services       # one of the eight 5.x categories (decides the findings/events index)
    description: Kubernetes audit events
    decoders: [decoders/02-decoder-k8s-audit.yml]
    rules: [rules/11-rule-110016.yml, rules/16-rule-110013.yml]
logtest:
  integration: k8s
  location: /var/log/kubernetes/audit.json   # what the agent reports as the event's location
  queue: 1
```

Decoders are written as the Content Manager stores them (`name: decoder/<name>/0`, `metadata`, `parents`,
`parse|…`, `normalize`). Rules are plain Sigma (`title`, `id`, `logsource`, `detection`, `level`, `tags`);
`id` becomes `sigma_id`.

## Commands

```sh
export OCC_INDEXER_PASSWORD='…'                 # never on the command line
P=examples/wazuh5-packages/kubernetes-audit
python -m app.wazuh.v5.package check   $P      # offline: YAML, fields, |re, tags, levels
python -m app.wazuh.v5.package push    $P --indexer https://indexer:9200 --user admin --ca root-ca.pem
python -m app.wazuh.v5.package preview $P draft
python -m app.wazuh.v5.package promote $P draft                 # draft → test
python -m app.wazuh.v5.package logtest $P tests/k8s-audit.jsonl # full pipeline in the test space
python -m app.wazuh.v5.package promote $P test --live           # test → custom: live, then the detector
python -m app.wazuh.v5.package detectors $P                     # the detector alone (safe to re-run)
```

`push` creates everything in the **draft** space the first time and updates it afterwards (ids in
`.occultera-state.json` next to `package.yaml`; keep that file with the package). `logtest` prints, per line, the
decoders the event went through and the rules that matched, and writes each raw answer to
`<file>.result-<n>.json`. `promote` sends only this package's integrations, decoders and rules; anything else
pending in the space (a Dashboard user's draft) is listed and left where it is.

The user needs the Content Manager role from [rule-deployment.md](rule-deployment.md#wazuh-5x).

## What `check` catches

Each of these was a rule that 5.0.0 GA accepted and then never matched:

| Problem | Why | Write instead |
|---|---|---|
| `http.response.status_code|re: ^2[0-9]{2}$` | a regexp never matches a numeric field | `event.outcome: success`, or a list `[200, 201, 204]` |
| `url.path|re: /exec(\?|$)` | `|re` is a Lucene regexp: whole value, no `^`/`$` | `url.path|contains: [/exec, /attach]` |
| `name|re: ^rancher-charts-` | same | `name|startswith: rancher-charts-` or `rancher-charts-.*` |
| `data.srcip`, `rule.level` … | 4.x names do not exist on 5.x | `source.ip`, Wazuh Common Schema names |
| `tags: [high]` | an undotted tag breaks Security Analytics indexing | `attack.t1098` |

Two more that only Log test shows:

- **Decoder order.** A `map` that reads a temporary field (`$_tmp_json.verb`) after the step that deletes it
  (`_tmp_json: delete()`) writes nothing. Put your additions before the delete.
- **Outcome of non-2xx successes.** A Kubernetes `exec` answers 101 (protocol upgrade); the stock decoder does
  not call that `success`. Match the status code list for such rules.

## Detectors

Wazuh 5.0.0 GA creates Security Analytics detectors only for the standard integrations. Rules promoted to the
custom space are live but **nothing runs them** until a detector lists them (checked on GA: 31 standard detectors,
none for a custom integration, and no finding from its rules). `promote … test --live` therefore ends with one
detector per integration that has rules: named after the integration, every 2 minutes over the
`wazuh-events-v5-*` indices, running exactly the package's live rules. `detectors` does only that step; it updates
the detector when the rule list changed and deletes it when an integration has no rule left.

Findings then go to `wazuh-findings-v5-<category>` with `wazuh.integration.name` = the integration title. Note that
the stock rules of the same log type keep running on the events your decoder produces: when your package replaces
a stock integration, turn that one off in the Dashboard once your rules are confirmed.
