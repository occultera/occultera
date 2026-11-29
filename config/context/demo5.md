- `jenkins` is internet-facing on purpose (customers trigger builds); do not suggest closing it, assess compensating controls.
- `laptop-ops` is a personal Windows workstation; 60602 application errors are normal noise.
- Team SSH logins come from the VPN range 100.64.0.0/10.
- Every Linux server runs unattended-upgrades around 06:00 UTC.
- This server runs Wazuh 5.0. The stock rule "Sudo command targeting a persistence path" fires every hour on the
  Ubuntu anacron cron line on every Linux server; it cannot be tuned on the server (no per-rule override in 5.0).
- `deploy` may run `sudo docker …` on db01 for the release pipeline; nobody should read `/etc/shadow` there.
