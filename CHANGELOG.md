# Changelog

Versions follow [semantic versioning](https://semver.org/). Each one is published as a Docker image with the same number.

## 1.0.0 (not released yet)

First numbered version. Before it, only the `latest` image existed.

### New

- **Accounts**: the page lists every LLDAP account, not only the ones created by an invitation. You can change their groups, remove the groups the portal granted, or delete them. Administration and service accounts stay protected.
- **Groups**: new page to give a group a friendly label and links to its services. Invitations now use LLDAP groups directly.
- **Service links**: the end of the signup shows one button per service. The general link in Configuration > General is used when no group has its own.
- **Welcome email** after signup, with the username and the service links. It can be turned off in Configuration > Email.
- **Allow /admin from any address** in Configuration > Admin access, off by default, when Cloudflare or a reverse proxy already restricts it.
- **LLDAP public URL** in Configuration > Directory, for the LLDAP links in the console.
- **Network** tab in the configuration, and password confirmation when a sensitive setting changes.
- Clearer handling of duplicate accounts at signup.

### Changed

- The Roles tab is gone, replaced by the Groups page. Invitations already sent keep working.
- The built-in password reset is optional and off by default on a new installation. Setting `RESET_BIND_USER` turns it on.

### Fixed

- A failed signup no longer touches an account that already existed.
- Plain HTTP on a local network and several reverse proxy setups work again.
- An LLDAP outage or a damaged `groups.json` no longer blocks the console or shows a false success.

### Before updating

- Back up the data folder.
- The welcome email is on by default as soon as a service link or a sign-in page is set.
- The console can now change or delete any LLDAP account that is not protected. Keep `/admin` off the internet and use a strong password.
