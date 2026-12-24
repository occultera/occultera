# Open vulnerabilities to DefectDojo

**For:** teams that track fixes and accepted risks in [DefectDojo](https://www.defectdojo.com) and want the open
vulnerabilities Wazuh finds there too. *(1.2)* · [Türkçe](DefectDojo-TR)

Occultera reads the vulnerability index of an environment and sends it to DefectDojo, the same way on Wazuh 4.x and 5.x.
It is off by default. The **Vulnerabilities** page shows what DefectDojo holds
([below](#the-vulnerabilities-page)).

## Set it up

1. **Account.** In DefectDojo create a separate user, not a superuser. It needs access to the product type you will use
   and the right to import. Open source 3.x has no roles: switch on *Staff* and authorise the user on the product type; the
   first send shows whether that is enough. Copy its API v2 key.
2. **Product type.** It must exist. Occultera never creates one, so a typo is an error.
3. **Configuration** (`environments.yaml`), with the key in your secret file as `DEFECTDOJO_TOKEN`:

   ```yaml
   environments:
     - id: prod
       defectdojo:
         enabled: false
         url: "https://defectdojo.example.com"
         token: "${DEFECTDOJO_TOKEN:-}"
         product_type: "Infrastructure"
         product: ""                 # default: "Wazuh - <environment name>", created when missing
         min_severity: Critical
         time: ""                    # HH:MM, once a day; empty = only by command
         max_drop_percent: 30
   ```

4. **Kubernetes with a NetworkPolicy.** Allow egress from the Occultera pod to DefectDojo. In the same cluster the rule names
   the **pod** port (usually 8080), not the service port:

   ```yaml
   - to:
       - namespaceSelector:
           matchLabels:
             kubernetes.io/metadata.name: defectdojo
     ports:
       - {port: 8080}
   ```

5. **Dry run.** Sends nothing; shows the count, five examples and whether the product type is visible:

   ```sh
   kubectl -n occultera exec deploy/occultera -- python -m app.dojo --env prod
   docker compose exec occultera python -m app.dojo --env prod
   ```

6. **Send.** Set `enabled: true`, restart, then run the same command with `--send`. Run it a second time: the number of
   findings in DefectDojo must not change.
7. **Schedule.** Set `time`, for example `"06:30"`. If that time has already passed today, the export runs right after the restart.

## What becomes a finding

One finding per agent, CVE and package. The agent is recognised by its name. Installed version, score and CVE text are in
separate fields, because DefectDojo matches these findings by their title and description: a risk you accepted survives a
package update that does not fix the CVE.

Start with `Critical`. `High` can be thousands of findings, mostly kernel packages listed once for the meta-package and once
for each installed kernel.

## When it sends nothing

A reimport closes every finding that is missing from the file, so the export stops when:

| Message | Meaning |
|---|---|
| `shard(s) … failed`, `… of … vulnerabilities could be read` | the list would be incomplete; check the indexer |
| `no vulnerabilities found` | wrong index, missing read permission or `min_severity` too high |
| `only N findings, M were sent last time` | more than `max_drop_percent` fewer. If that is real (a patch round, removed agents), run once with `--send --allow-drop` |
| `product type … does not exist` | a typo, or this account may not see it |
| `DefectDojo 403` | the account may not import into this product type |
| `cannot reach DefectDojo` | URL, DNS or NetworkPolicy |

A failed scheduled export is logged and sent to the notification channels.

## The Vulnerabilities page

**Analysis → Vulnerabilities** lists the open findings of `product_type` from every scanner that writes to DefectDojo, not
only Wazuh: severity, product, scanner, age and time left. It appears when `url`, `token` and `product_type` are set, also
while `enabled` is `false`. It only reads and keeps a page for one minute. Duplicates, false positives and out-of-scope
findings are left out; accepted risks are counted apart. *(1.4)*

![Vulnerabilities page with findings from Wazuh and Trivy](images/vulnerabilities.png)

If `url` is a cluster-internal name, set `ui_url` to the address you open in the browser; the findings then link to
DefectDojo.

## Next to secureCodeBox

- `No Product_Type matches the given query` in its persistence hook: the scan names no product type and the hook falls back to
  ID 1. Annotate the scans with `defectdojo.securecodebox.io/product-type-name`.
- DefectDojo 3.6 removes the Tool Type and Tool Configuration APIs that the hook of secureCodeBox 5.9.0 calls (unless
  `lowPrivilegedMode` is on). Test the pair before you upgrade DefectDojo. The Occultera export does not use these APIs.

## Privacy

DefectDojo receives real host names, package names and CVEs. `privacy.mode` masks what goes to the AI, not this export.

More detail: [docs/defectdojo.md](https://github.com/occultera/occultera/blob/main/docs/defectdojo.md) · background:
[Wazuh vulnerabilities in DefectDojo](https://occultera.dev/blog/wazuh-defectdojo-vulnerabilities/)
