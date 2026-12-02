# Weekly telemetry review (maintainers)

Crash reports are stored only in the D1 database of the collector Worker (`occultera/telemetry`). Nothing opens
GitHub issues automatically: a maintainer reviews the table once a week and opens an issue (label `crash`) for the
reports worth fixing. Rows are deleted after 90 days.

Run in the Worker's directory, with a Cloudflare login that can read the database:

```
npx wrangler d1 execute occultera-telemetry --remote --command "SELECT exception, category, count, json_array_length(installs) AS kurulum, versions, last_seen, frames FROM errors ORDER BY last_seen DESC LIMIT 20"
```

| Column | Meaning |
|---|---|
| `exception`, `category` | exception class and where it happened |
| `count` | occurrences of this fingerprint |
| `kurulum` | number of distinct installations that reported it |
| `versions` | Occultera versions that reported it |
| `last_seen` | the latest report |
| `frames` | the masked stack (file, line, function; no values) |

What to look at first: a fingerprint seen by several installations, one that appears on the latest version, and
one whose `last_seen` keeps moving after a release that should have fixed it. When a fix ships, mention the
fingerprint in the CHANGELOG entry so the next review can confirm it stopped.
