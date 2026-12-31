# LLDAP Portal

[![Trivy scan](https://github.com/Sloodmx/lldap-portal/actions/workflows/trivy.yml/badge.svg?branch=main)](https://github.com/Sloodmx/lldap-portal/actions/workflows/trivy.yml)

A small self-hosted web app that adds the missing self-service pieces to [LLDAP](https://github.com/lldap/lldap):

- **Invitations**: you create a link, the invited person picks a username and password, confirms their email with a 6-digit code, and the account is created in LLDAP and added to the groups you chose.
- **Password reset**: users request a link by email (valid 24 hours while the process keeps running, single use) and choose a new password. They get an email when it changes.
- **Administration console**: invitations, LLDAP accounts and groups, an audit log viewer and every setting, all from `/admin`. No configuration file to edit by hand.

It is built for small private communities (self-hosted services shared with family and friends, for example) and is designed to sit on the internet behind a reverse proxy and Cloudflare.

## Contents

- [Quick start](#quick-start)
- [Pages](#pages)
- [Administration](#administration)
- [Configuration](#configuration)
- [Password reset](#password-reset)
- [Data folder](#data-folder)
- [Reverse proxy and Cloudflare](#reverse-proxy-and-cloudflare)
- [Security](#security)
- [Audit log and CrowdSec](#audit-log-and-crowdsec)
- [Troubleshooting](#troubleshooting)
- [Development and CI](#development-and-ci)

## Quick start

### 1. Docker Compose

```yaml
services:
  lldap-portal:
    image: ghcr.io/sloodmx/lldap-portal:latest
    container_name: lldap-portal
    restart: unless-stopped
    environment:
      DATA_DIR: /app/data
      TZ: Etc/UTC
    ports:
      - "127.0.0.1:5000:5000"
    volumes:
      - ./data:/app/data
    healthcheck:
      test: ["CMD", "python", "-c",
             "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2)"]
      interval: 30s
      timeout: 3s
      retries: 3
      start_period: 10s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```

```bash
mkdir -p ./data
docker compose up -d
```

The quick-start publishes port 5000 on `127.0.0.1` only. To use it from another machine, put your reverse proxy in front of it on the same host (see [Reverse proxy and Cloudflare](#reverse-proxy-and-cloudflare)), or temporarily change the port mapping while setting up; never expose port 5000 directly to the internet (see [Admin access](#admin-access)).

The container starts as root only to fix the ownership of `/app/data`, then drops to an unprivileged user (UID/GID 1000 by default, `APP_UID` / `APP_GID` to change it). It refuses to run if it cannot drop privileges.

**Hardened variant:** [`docker-compose.example.yml`](docker-compose.example.yml) runs the container directly as UID 1000 with a read-only root filesystem, every Linux capability dropped, `no-new-privileges`, memory/CPU/PID limits and a port published on `127.0.0.1` only. Give the data folder to that user first: `sudo chown -R 1000:1000 ./data`.

### 2. First visit

Open `http://localhost:5000/admin` on the host (or through your reverse proxy):

1. **Create the administrator account.** There is no admin password in the compose file; it is stored as a scrypt hash in `settings.json`. The first-run setup form has no separate setup token: until an administrator exists, anyone who can reach `/admin` from an allowed network can claim it. Restrict `ADMIN_ALLOWED_NETS` or use a VPN/firewall before first start if your local/private network is not fully trusted.
2. **Configuration → Email**: fill in the SMTP server, save, then send a test email from **Diagnostics**.
3. **Configuration → Directory**: LDAP URL, base DN (the users OU, e.g. `ou=people,dc=example,dc=org`), GraphQL URL and the technical account (see [Two URLs for LLDAP](#two-urls-for-lldap)).
4. **Groups**: create your groups in LLDAP if needed, then optionally give them a friendly label and service links.
5. **Configuration → General**: optionally set the logo, colours and the default link shown after signup. The public URL (required for password reset and Turnstile) is in the **Network** tab.
6. **Invitations**: create an invite and send the link.

The admin area is only reachable from private networks and localhost by default (see [Admin access](#admin-access)).

### Updating

```bash
docker compose pull lldap-portal && docker compose up -d lldap-portal
```

Back up the data folder first, and read the [changelog](CHANGELOG.md).

To choose when you update, use a version instead of `latest` in the compose file, e.g. `ghcr.io/sloodmx/lldap-portal:1.0.0`, or `:1.0` to get its fixes only. To go back, put the previous version and restore the backup made before the update. Only `latest` is rebuilt every week with the base-image security fixes, so don't stay on an old version for too long.

`latest` is rebuilt after CI succeeds on a push to `main` and every Monday (to pick up base-image security fixes). `dev` is published from the `dev` branch, `v*` tags publish version tags, and an image is only pushed after CI and its Trivy scan succeed.

## Pages

| Path | Who | What |
| --- | --- | --- |
| `/invite/<code>` | Invited person | Signup form, email code, confirmation |
| `/password-reset` | Users | Request a reset link |
| `/reset/<token>` | Users | Choose a new password (link from the email) |
| `/admin` | Administrator | Invitations, accounts, audit log, configuration |
| `/healthz` | Monitoring | `200` when the app and its data folder are healthy, `503` otherwise |

### Signup flow

1. **Account**: username, email, password and confirmation. The password rules (10 characters, an uppercase letter, a digit, a special character) are listed under the field and tick green as you type, and a hint shows whether the confirmation matches. Errors appear under the field they concern. A button shows or hides the passwords.
2. **Email code**: a 6-digit code is sent to the address (shown masked, e.g. `ma•••@example.org`). The code is valid 10 minutes, can be resent after a countdown, and *Wrong address? Start over* returns to the form.
3. **Done**: the username is shown again with a button to your service, e.g. **Open Media library** (link and label configurable).

Pages are available in **English and French** (set for everyone under Configuration → General), and every step keeps working without JavaScript; the scripts only add the live checks and countdowns.

### Password reset flow

1. The user enters their email or username. The page always says the same thing, whether or not the account exists, and shows a countdown before a new request is possible.
2. The email link opens a form that names the account (*Choose a new password for the account **marco***), with the same live password rules. A hidden username field lets password managers such as Bitwarden update the right entry.
3. After the change, a **Sign in** button (shown only when a sign-in page URL is configured under Password reset; the same link adds the back links) and, if enabled, a confirmation email with the date and IP address.

An expired, used or superseded link explains why and offers **Request a new link**.

## Administration

The console has five sections in the sidebar.

**Invitations**
- Create a link: groups to grant, optional name (only you see it), number of uses (1–100) and validity (1–365 days).
- The link is shown **once**, with a copy button. Only a SHA-256 fingerprint of the code is stored.
- The list shows the name, groups, uses (with a small meter), expiry, status and the accounts each link created.
- *Revoke* stops a link immediately; *Clear inactive* removes revoked, expired and used-up links from the list.

**Accounts**
- Every LLDAP account, with its email, groups, state and the invite it came from, if any.
- **Manage** lets you change the groups of an account.
- **Strip granted** removes the groups given by the portal and keeps the account and its other groups.
- **Delete account** removes it from LLDAP; you type the username to confirm.
- Members of `lldap_admin`, `lldap_password_manager` or `lldap_strict_readonly`, and the portal's own service accounts, are always refused.

**Groups**
- The LLDAP groups, with their members. Create or rename them in LLDAP.
- **Friendly label**: only shown in the console, next to the group name.
- **Service links**: buttons shown at the end of the signup and in the welcome email.

**Audit log**
- Free-text search and filters by event, result, level and IP; click an IP to see only its events.
- Reads `audit.log` and its rotations (newest first, up to 500 entries per page).

**Configuration**
- All settings, grouped in tabs (see below), with a status chip for each part that still needs attention.
- **Admin access**: change the admin username or password (the current password is required) and **Sign out all other sessions**.

## Configuration

Everything is set in the web interface and saved to `settings.json`; if the write fails, the previous settings stay in place and an error is shown. Secret fields are never shown again: leave them empty to keep the saved value.

| Tab | Settings |
| --- | --- |
| General | Service name, language (English/French), logo URL, default link and button name after signup, accent and button colours |
| Network | Public URL, trusted proxies |
| Email | SMTP server, security (STARTTLS / SSL / none), port, user, password, sender, timeout, email colours, welcome email on/off, custom subject and text for the code and reset emails |
| Directory | LDAP URL, base DN (the users OU, e.g. `ou=people,dc=example,dc=org`), GraphQL URL, public URL of LLDAP (for the links in the console), technical account and password, LDAP timeout |
| Password reset | Service account and password, allowed groups, delay between requests, sign-in page link, password-changed email on/off |
| Anti-bot | Cloudflare Turnstile site key and secret key |
| Admin access | Admin username and password, access to `/admin` from any address (off by default), sign out other sessions |
| Diagnostics | Test email, audit log format (text or JSON), data folder and files |

Changing the **SMTP server**, **LDAP URL** or **GraphQL URL** requires typing the related password again, so a saved secret is never sent to a new server. Going from `https://` to `http://` or from `ldaps://` to `ldap://` counts as a change. Changing the **public URL** once it is set requires the current administrator password (Admin access tab), because reset links are built from it.

### Two URLs for LLDAP

LLDAP exposes two interfaces and the portal uses both:

| Field | Used for | Example |
| --- | --- | --- |
| **LDAP URL** | Checking that a username or email is free; setting passwords (RFC 3062) | `ldap://lldap:3890` |
| **GraphQL URL** | Creating the account, adding it to groups, removing access, deleting it, rolling back a failed signup | `http://lldap:17170` |

**Base DN:** enter the users subtree, not the directory root. The portal builds bind DNs as `uid=<user>,<Base DN>` and searches for people under it. For example use `ou=people,dc=example,dc=org` (LLDAP's default users OU is `ou=people`), not `dc=example,dc=org`.

**Transport:** `ldap://` and `http://` are plaintext. With `ldap://`, the technical account, reset service account and user passwords cross the network unencrypted; with `http://`, the technical account credentials and GraphQL traffic do. Prefer `ldaps://` (LLDAP's LDAPS port is usually 6360) and `https://` when available, or keep both services on a private Docker network/trusted host that is never exposed to the internet.

With `ldaps://`, the server certificate is verified (trusted authority and host name). For a self-signed certificate or a private authority, mount the CA file and set `LDAP_CA_FILE` to its path. `LDAP_TLS_VERIFY=false` turns verification off: anyone on the network path can then read the passwords.

LDAP cannot create users, so account management goes through LLDAP's web API (port 17170), using the technical account. Both URLs must be filled in.

### Groups and service links

An invitation grants one or more LLDAP groups. LLDAP's built-in groups cannot be used. A group deleted after an invite was created is skipped at signup and logged as `role_absent`.

At the end of the signup, the person sees the service links of their groups. If none of them has a link, the default link (General tab) is shown, or the sign-in page if there is no default link.

Roles from older versions still work for the invitations already sent.

### Cloudflare Turnstile

When both keys are filled in, a Turnstile widget protects the signup form and the *Forgot password* page. The public URL (`APP_URL`) is required for Turnstile, because the hostname in Cloudflare's answer must match it. Add your domain to the widget's hostnames in Cloudflare. To turn it off, empty the site key. The admin login is never behind Turnstile, so you can always fix the keys.

Fields are checked **before** Turnstile, so a typo does not use up the token, and a token Cloudflare already accepted can be reused once within 10 seconds from the same IP (an accidental double submit is not rejected as a duplicate).

### Environment variables

All optional. Most settings only pre-fill the configuration until it is first saved in the interface; after that `settings.json` wins (this includes `TRUSTED_PROXIES`, `INVITES_PATH` and `AUDIT_LOG_PATH` once saved). These bootstrap/runtime variables are always read from the environment and are never stored in `settings.json`: `DATA_DIR`, `SETTINGS_PATH`, `ACCOUNTS_PATH`, `SECRET_KEY`, `APP_UID`, `APP_GID`, `ADMIN_ALLOWED_NETS`, `LDAP_CA_FILE` and `LDAP_TLS_VERIFY`.

| Variable | Purpose |
| --- | --- |
| `DATA_DIR` | Data folder (default `/app/data`) |
| `APP_UID`, `APP_GID` | User the container drops to (default 1000) |
| `SETTINGS_PATH`, `INVITES_PATH`, `ACCOUNTS_PATH`, `AUDIT_LOG_PATH` | Override individual file locations |
| `SECRET_KEY` | Session signing key (otherwise generated in `.secret_key`) |
| `APP_NAME`, `APP_URL`, `APP_LOGO_URL`, `DEFAULT_LANG`, `MAIL_LANG`, `APP_ACCENT_COLOR`, `APP_BUTTON_BORDER_COLOR` | General settings |
| `SERVICE_URL`, `SERVICE_LABEL` | Button on the signup confirmation page when none of the granted groups has its own service link (“Open <label>”, or “Continue” without a label) |
| `TRUSTED_PROXIES` | Comma-separated CIDRs allowed to set `X-Forwarded-*` |
| `ADMIN_ALLOWED_NETS` | Comma-separated CIDRs allowed to open `/admin` (default: localhost and private networks) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `SMTP_TIMEOUT` | Email |
| `LLDAP_URL`, `LLDAP_BASE_DN`, `LLDAP_HTTP_URL`, `LLDAP_PUBLIC_URL`, `LLDAP_ADMIN_USERNAME`, `LLDAP_ADMIN_PASSWORD`, `LDAP_TIMEOUT`, `LLDAP_POLL_INTERVAL_SECONDS` (background check for deleted users and groups, default 60) | Directory |
| `LDAP_CA_FILE`, `LDAP_TLS_VERIFY` | `ldaps://` only, always read from the environment: CA file to trust, and `false` to skip certificate verification (not recommended) |
| `RESET_BIND_USER`, `RESET_BIND_PASSWORD`, `RESET_ALLOWED_GROUPS`, `RESET_COOLDOWN_SECONDS`, `LOGIN_URL` | Password reset (setting `RESET_BIND_USER` also turns the feature on) |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | Anti-bot |
| `AUDIT_LOG_FORMAT` | `text` (default) or `json` |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` | Pre-set admin account (hash only) |

## Password reset

### Setup

1. In LLDAP, create a dedicated service account (e.g. `ldap-reset-pass`) with **only** the `lldap_password_manager` role.
2. In **Configuration → Password reset**, enter its username (not the DN) and password. Optionally limit resets to some groups (members of `lldap_admin`, `lldap_password_manager` and `lldap_strict_readonly` are always refused, even if listed) and set the sign-in page link (optional; it adds the *Back to sign-in* links and the **Sign in** button after reset).
3. Set the **public URL** under General. Reset links are always built from it, never from the request's `Host` header.

### Behaviour

- The response never reveals whether an account exists; the lookup and email happen in the background.
- One request per account per cooldown (10 minutes by default). A new link invalidates the previous ones, and a successful reset invalidates them all.
- Accounts in `lldap_admin`, `lldap_password_manager` or `lldap_strict_readonly`, and the portal's own service accounts, never get a reset link: a compromised mailbox must not become a directory takeover.
- The token is only kept as a hash in memory; the audit log records a short reference, never the token or the password.
- Reset links, pending signups and their email codes, the per-account reset cooldown and the rate-limit counters live only in memory: restarting the container invalidates every pending reset link (even before its 24-hour expiry) and every in-progress signup, and resets cooldowns and rate limits. A reset link is valid for 24 hours only while the process keeps running.
- After a successful change, the user gets a **password changed** email with the date, IP address and an *It was not me* button (can be turned off).

## Data folder

| File | Contents |
| --- | --- |
| `settings.json` | All settings and the admin password hash |
| `invites.json` | Invitations (code fingerprints, uses, expiry) |
| `groups.json` | Friendly labels and service links of the groups |
| `stub_groups.json` | Stub groups (bundles of LLDAP groups), their members and the updates waiting for a retry |
| `groups_snapshot.json` | Last known LLDAP groups and members, used to notice deleted groups |
| `accounts.json` | Accounts created through invitations (username, email, invite, state) |
| `pending_notifications.json` | Access change emails waiting for their delay, restored after a restart |
| `audit.log` | Audit log, rotated at 5 MB (no secrets) |
| `.secret_key` | Session signing key (hidden file, use `ls -A`) |

All data files (`settings.json`, `invites.json`, `accounts.json`, `audit.log`, `.secret_key` and their temporary files) are created with `0600` permissions; existing data files, including `accounts.json` and `.secret_key`, are tightened to `0600` on startup. **Back up this folder.**

- The admin password is only stored as a scrypt hash.
- The SMTP, technical account, reset service account and Turnstile secret are stored **in clear text** in `settings.json`, because the app needs them. Treat the file and its backups as secrets.
- `settings.json` only appears after the first successful save; until then the interface says the defaults are in use.

## Reverse proxy and Cloudflare

- **Public URL**: set it to the address people use (e.g. `https://auth.example.org`). With it empty, the app works on any host (`http://192.168.x.x:5000`, a domain…) and invite links use the address the browser used.
- **Trusted proxies**: add the addresses of your reverse proxy. Only those may set `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`.
- **Cloudflare**: `CF-Connecting-IP` is only trusted when the request reached your proxy from one of Cloudflare's published IP ranges, so someone hitting your origin directly cannot pretend to be `127.0.0.1`.
- Check the result in the audit log: the `ip=` of a visitor should be their own address, not your proxy's.

### Admin access

`/admin` answers only to localhost and private networks by default (it returns `404` to everyone else, including requests that arrive through a proxy from a public address). Change the list with the `ADMIN_ALLOWED_NETS` environment variable. An `X-Forwarded-For` entry that is not a plain IP address is refused.

Until the first administrator account is created, `/admin` displays the initial setup form without asking for a password. It is still restricted to `ADMIN_ALLOWED_NETS`, but there is no separate setup token, so anyone who can reach it from that range can claim the administrator account. On a shared or untrusted network, restrict `ADMIN_ALLOWED_NETS` to your own address (or use a VPN/firewall) for the first start, then create the admin account immediately.

Two setups to avoid, because every visitor then looks like a private address and can open `/admin`: a reverse proxy that does not send `X-Forwarded-For`, and port 5000 published on a host that is reachable from the internet (Docker may replace the visitor's address with its own gateway, notably over IPv6). Publish on `127.0.0.1` as in `docker-compose.example.yml`, or do not publish the port at all.

For remote access, a VPN is the safest choice.

You can also let Cloudflare or your reverse proxy do the filtering: turn on **Configuration → Admin access → Allow /admin from any address**. It is off by default and changing it requires the administrator password. `/admin` then answers to everyone who reaches the portal, whatever `ADMIN_ALLOWED_NETS` says, so:

- **Create the filtering rule first.** For example, a Cloudflare custom rule with the action *Block*: `(http.host eq "auth.example.org" and starts_with(http.request.uri.path, "/admin") and not ip.src in {203.0.113.5})`.
- Make sure nobody can reach your server without going through that rule (e.g. with a Cloudflare Tunnel, or a firewall that only accepts Cloudflare's addresses).
- Without a rule, anyone can try passwords, and 20 failed attempts lock the login for everybody for 15 minutes.

The first setup form always stays limited to `ADMIN_ALLOWED_NETS`.

## Security

- Rate limiting on public routes and sensitive actions (IPv6 clients are counted per /64), plus per-address limits on email codes. Admin-only actions such as creating, purging or revoking invitations require an authenticated admin session and an address allowed by `ADMIN_ALLOWED_NETS` (unless `/admin` was opened to any address, see [Admin access](#admin-access)).
- Optional Cloudflare Turnstile on public forms; enabling it requires `APP_URL`. A solved challenge is accepted once (plus one accidental double submit within 10 seconds), and the hostname in Cloudflare's answer must match `APP_URL`.
- The admin network check (`ADMIN_ALLOWED_NETS`) uses the connection address and trusted `X-Forwarded-For` hops only, never the `CF-Connecting-IP` header, which a client reaching the proxy from a Cloudflare address could forge.
- Admin login is limited per IP and globally: 20 failed attempts in 15 minutes from any address lock the admin login.
- Changing the SMTP host, port or security mode requires the SMTP password again, so saved credentials cannot be redirected.
- Reset tokens and invite codes are masked in every log, including rate-limit and crash entries.
- If `settings.json` exists but cannot be read, the first-run setup page stays closed.
- Log lines written to the container output (stdout/stderr) are flattened to one line, so no value can forge an extra entry for CrowdSec.
- CSRF protection: same-origin check on every POST (scheme and host checked; required on the admin area), `SameSite=Strict` cookies.
- Strict Content Security Policy (no inline scripts or styles; only the app's own scripts and, when enabled, Turnstile), HSTS over HTTPS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer` and `Permissions-Policy`.
- Admin sessions: `HttpOnly`, one-hour absolute lifetime, revocable server-side; logging out also invalidates copies of the cookie (until the container restarts); changing the admin password signs every session out (changing only the admin username does not).
- Changing the admin username or password requires the current password.
- Saved secrets are never sent to a new SMTP or LLDAP address without being typed again.
- Privileged LLDAP accounts can neither be reset by email nor managed from the Accounts page.
- Invite codes, reset tokens and email codes are only stored as hashes and compared in constant time; email codes are locked after 5 wrong attempts, while invite and reset links are high-entropy and rate-limited (reset tokens are kept in memory and invalidated by a restart).
- The container drops root (and refuses to run if it cannot), the image ships without pip, and an image is only published after CI (tests, Bandit, pip-audit) and its Trivy scan pass (no fixable HIGH/CRITICAL vulnerability; the repository scan also gates HIGH/CRITICAL secrets and misconfigurations).

**Password policy:** at least 10 characters with an uppercase letter, a digit and a special character, checked in the browser and on the server.

## Audit log and CrowdSec

Every security-relevant action is written to `audit.log` and to the container output:

```
2026-12-04T16:54:45+0000 [AUDIT] [INFO] signup result=invalid_form ip=203.0.113.42 invite=13225fb54185 reason=password_policy
2026-12-04T16:13:23+0000 [AUDIT] [WARNING] admin_login result=failed ip=203.0.113.50 username=root
```

Timestamps use the container time zone (`TZ`, `Etc/UTC` in the examples above; each line shows the numeric offset, here `+0000`).

Switch to one JSON object per line under **Diagnostics → Audit log format** if you ship logs elsewhere. Both formats are readable in the **Audit log** page, and container output switches to JSON lines too (see the troubleshooting `grep` commands below).

Useful events: `admin_login`, `admin_access` (`ip_denied`), `invite` (`opened`, `invalid_invite`), `signup` (`invalid_form`, `conflict`, `code_sent`, `wrong_code`, `locked`, `account_created`, `mail_failed`, `ldap_failed`), `turnstile` (`rejected`, `missing_token`, `reused`), `reset_request`, `reset_link`, `password_change` (`password_set`, `notified`), `account_access`, `account_delete`, `admin_sessions`, `settings`, `rate_limited`.

The [`crowdsec/`](crowdsec/) folder contains a parser for both formats and four scenarios: admin brute force, admin probing from outside the allowlist, invite/code guessing and general abuse. Installation steps are in [`crowdsec/README.md`](crowdsec/README.md).

## Troubleshooting

**The signup form keeps returning an error.** Look at the red message under the field and at the audit log:

| Log | Meaning |
| --- | --- |
| `signup result=invalid_form reason=password_policy` | The password misses a rule |
| `signup result=invalid_form reason=password_mismatch` | Password and confirmation differ |
| `signup result=conflict` | Username or email already exists in LLDAP |
| `turnstile result=missing_token` | The Turnstile widget did not load (often an ad or DNS blocker blocking `challenges.cloudflare.com`) |
| `turnstile result=rejected codes=...` | Cloudflare refused the token; check the keys and the widget hostnames |
| `signup result=ldap_failed` | LLDAP unreachable or wrong technical account |
| `signup result=mail_failed` | SMTP problem (details in the `detail=` field) |

**"Internal Server Error" or `/healthz` returns 503.** The data folder is not writable by the container user. Fix its ownership on the host (`sudo chown -R 1000:1000 ./data`) and restart; the page shows the exact command.

**The test email fails.** The Diagnostics tab shows the SMTP server's real answer and the settings actually used. Common causes: Gmail/Outlook need an app password (`535`), STARTTLS goes with 587 and SSL with 465, the SMTP host does not resolve from the container, or a relay without authentication needs an empty user field.

**Visitors all have the same IP in the audit log.** Your reverse proxy is not in **Trusted proxies**, so every request looks like it comes from it. Add its address.

```bash
# Text audit format: app logs only
docker compose logs lldap-portal | grep -v "\[AUDIT\]"
# JSON audit format: exclude audit lines
docker compose logs lldap-portal | grep -v '"source": "lldap-portal"'
curl -i http://localhost:5000/healthz
```

## Development and CI

```bash
pip install -r requirements.txt -r requirements-dev.txt
pybabel compile -d translations
python -m pytest -q
bandit -q -ll -r app.py portal entrypoint.py i18n.py
pip-audit -r requirements.txt --strict
```

After changing a translated string, refresh the catalogs (`_l` marks lazy strings; wrap
strings translated later through a variable in `N_()` so they are extracted):

```bash
pybabel extract --no-wrap -F babel.cfg -k _l -o translations/messages.pot .
pybabel update --no-wrap -N -i translations/messages.pot -d translations
```

CI runs on pushes to `main` and `dev`, on `v*` tags and on pull requests (not every branch push): tests on Python 3.12 and 3.15, Bandit and pip-audit, with the development tools pinned in `requirements-dev.txt`. The image workflow builds and scans pull requests without publishing; after CI succeeds on `main`, `dev` or a `v*` tag (and for the weekly schedule or a manual dispatch on the default branch) it scans the image with Trivy and publishes `ghcr.io/sloodmx/lldap-portal` (`latest` from `main`, `dev` from `dev`, version tags from `v*`). The repository Trivy scan also gates HIGH/CRITICAL secrets and misconfigurations. Dependabot proposes updates for Python packages, the base image and the workflow actions every week.

Project layout:

```
app.py               WSGI entry point (gunicorn app:app), facade over portal/
portal/              Flask app: settings, security, storage, LDAP/GraphQL,
                     email, Turnstile, password reset, public and admin routes
entrypoint.py        Fixes data folder ownership and drops privileges
i18n.py              Supported languages and active default locale
translations/        GNU gettext catalogs (.pot / .po) compiled by Flask-Babel
templates/           Public pages, admin console, shared form macros
static/              CSS, icons/images, admin.js and forms.js
crowdsec/            Parser, scenarios and acquisition example
tests/               pytest suite
```

**Stack:** Python 3.15 in the Docker image (CI also tests 3.12), Flask, Gunicorn (1 worker, 8 threads required: the rate limiter, pending signups and reset tokens live in memory), ldap3, Flask-Limiter, Docker.

## License

MIT
