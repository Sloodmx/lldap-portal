# CrowdSec for lldap-portal

A parser and four scenarios that turn the portal's audit log into CrowdSec decisions,
so an address that hammers the portal is blocked by your bouncers across the whole stack.

| Scenario | Triggers on | Bucket |
| --- | --- | --- |
| `lldap-portal/admin-bf` | failed admin logins | 4 per minute |
| `lldap-portal/admin-probe` | `/admin` opened from outside the admin allowlist | 3 per 5 minutes |
| `lldap-portal/invite-bf` | invalid invite links, wrong email codes, invalid reset links | 8 per minute |
| `lldap-portal/abuse` | rate-limit hits, Turnstile failures, cross-origin posts | 10 per 30 s |

The `ip` in the audit log is the real client address (Cloudflare and trusted proxies are
resolved by the portal), so decisions target the visitor, not your reverse proxy.

## Install (host CrowdSec)

From this `crowdsec/` directory:

```bash
sudo cp parsers/s01-parse/lldap-portal-logs.yaml /etc/crowdsec/parsers/s01-parse/
sudo cp scenarios/*.yaml /etc/crowdsec/scenarios/
sudo cp acquis.yaml /etc/crowdsec/acquis.d/lldap-portal.yaml
sudo systemctl reload crowdsec
```

If you run the commands from the repository root instead, prefix the source paths with
`crowdsec/`. The `collections/lldap-portal.yaml` file is optional: it only groups the
parser and the four scenarios when you install them as a CrowdSec collection (for example
through `cscli collections install`); copying the files as shown above is enough.

For CrowdSec in Docker, mount the same files at those paths, and give the CrowdSec
container read access to the Docker socket (for `source: docker`) or to the data folder
(for the `filenames:` alternative in `acquis.yaml`).

The container name in `acquis.yaml` must match yours (`lldap-portal` by default).

## Check

```bash
# Should list the parser and the four scenarios
sudo cscli parsers list | grep lldap
sudo cscli scenarios list | grep lldap

# Replay a few audit lines and see what matches
sudo cscli explain --file /path/to/lldap-portal/data/audit.log --type lldap-portal

# After a few failed admin logins
sudo cscli alerts list -s lldap-portal/admin-bf
```

Both audit formats (Configuration → Diagnostics → Audit log format) are supported.

Add your own networks to a CrowdSec whitelist (for example `crowdsecurity/whitelists`
plus your home IP) so a typo on the admin password from home never bans you.
