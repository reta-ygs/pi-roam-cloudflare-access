# Cloudflare Access

Sign in to [Pi Roam](https://pi.dev/roam) through a Cloudflare Access self-hosted application.
This server plugin provisions a Roam person on first sign-in. By default it does not grant an owner role, replace the identity provider, or import a directory.

## Before you install

Use a dedicated HTTPS hostname and a single Roam server. Protect **every path and WebSocket handshake** with the same Access application and a human-only allow policy. Do not configure Bypass. Disable caching for the application.

Use a private tunnel or equivalent trusted transport to a proxy beside Roam. Keep both listeners private. No other route to Roam should be reachable by users. The plugin cannot enforce Access on direct connections, other hosts, local tools, or other sign-in providers. Keep owner access separate and local.

## Install

Use Node.js 26.15.1 or later and a compatible Pi Roam release. Check out a reviewed revision in the target Pi's own `plugins/` directory, with one folder for this repository. For example, with the default Linux configuration:

```sh
git clone https://github.com/reta-ygs/pi-roam-cloudflare-access.git \
  ~/.config/pi/server/default/plugins/cloudflare-access
cd ~/.config/pi/server/default/plugins/cloudflare-access
npm ci --ignore-scripts --omit=dev --omit=peer
```

The Roam host supplies its API. The npm package is marked private to prevent accidental npm publication; the Git repository is public.

### Standalone OCI installer

As an alternative to Git, use `ghcr.io/reta-ygs/pi-roam-cloudflare-access` as an init container on Linux (amd64 or arm64). After tests pass on `main`, CI publishes `sha-<full-commit>` without a floating tag. Pin a reviewed image digest. This image contains neither Roam nor a chart.

Run the default entrypoint as `1000:1000` with a read-only root filesystem, no capabilities, no network access and no credentials. Mount only a dedicated writable `emptyDir` at `/out` (for example, use `fsGroup: 1000`). Do not mount a home directory or persistent volume. The installer must be the only writer. It checks existing files before resuming a matching interrupted install and refuses foreign or changed content. Use a fresh volume for upgrades.

Mount that volume read-only in Roam as **one plugin directory**, for example `plugins/cloudflare-access` under the server directory. Its root already contains `plugin.json`, the TypeScript sources, package metadata, documentation, licenses and the locked `node_modules/jose`. No server-side npm install is needed.

### Server settings

Set these environment variables on the **Roam server process** before starting it:

| Variable              | Value                                                                                |
| --------------------- | ------------------------------------------------------------------------------------ |
| `PI_CF_ACCESS_TEAM`   | Team subdomain only, e.g. `example` for `example.cloudflareaccess.com`               |
| `PI_CF_ACCESS_AUD`    | The application's 64-character lowercase hexadecimal AUD tag                         |
| `PI_CF_ACCESS_ORIGIN` | Exact HTTPS origin, e.g. `https://roam.example.com`, no path, port or trailing slash |
| `PI_CF_ACCESS_GROUPS` | Optional JSON object, e.g. `{"staff":"Staff","writing-team":"Editors"}`              |

Without settings the plugin registers nothing. Incomplete or invalid settings fail plugin initialization. No Cloudflare API token or signing key is needed. Permit outbound HTTPS to the team's `/cdn-cgi/access/certs` endpoint.

### Required proxy headers

For **all** paths, including WebSockets, connect over loopback. Overwrite the upstream `Host` with the actual loopback listener and set `X-Forwarded-Host` and `X-Forwarded-Proto` to fixed values. Pass the single `Cf-Access-Jwt-Assertion` supplied by Cloudflare unchanged. Preserve the browser's `Origin`; do not manufacture one. Do not log cookies, JWTs, authorization headers or sign-in responses.

Example Caddy configuration for a local tunnel targeting HTTP port 8080 and a Roam server on port 8799:

```caddyfile
http://roam.example.com:8080 {
    bind 127.0.0.1
    reverse_proxy 127.0.0.1:8799 {
        header_up Host 127.0.0.1:8799
        header_up X-Forwarded-Host roam.example.com
        header_up X-Forwarded-Proto https
    }
}
```

The tunnel must preserve the external hostname when talking to Caddy. Do not expose this listener or allow clients to supply the assertion themselves. Roam's forwarded-loopback admission is essential: preserving the public Host upstream instead will not enable this plugin.

Start Roam, check `pi-roam plugin list` for `reta.cloudflare`, and visit the site root in a fresh browser profile. After Access authentication, select **Sign in with Cloudflare Access**. The direct sign-in page is `/_pi-roam/sign-in/cloudflare-access/login`. If a previous session is stale, visit this page again. Check the new person's permissions in Roam before granting access to data.

## Optional single-owner mode

For a dedicated personal server, set `PI_CF_ACCESS_MODE=owner` and **unset** `PI_CF_ACCESS_GROUPS`. Restrict Access to the owner. The login URL is now `/_pi-roam/sign-in/cloudflare-access-owner/login`. No new person or groups are created. The first login requires both a verified application JWT and a one-time pairing code.

Request the code locally via the protected Roam server socket: send the newline-delimited JSON command `{"kind":"command","name":"cloudflare-owner-code"}` and read the answer's `value`. Treat socket access and the code as owner credentials. Never share them. On the sign-in page, verify the intended Access account and enter the code within ten minutes. A replacement code invalidates the previous one. After pairing, leave the field blank. Only that issuer, audience and subject can sign in as the existing owner. A changed account or app cannot claim the owner by matching email, and the command will not issue another code while bound. Protect the database and keep an independent local recovery path.

## Identity and permissions

- On sign-in, `jose` checks the RS256 signature against the configured team's JWKS, issuer, audience and token times. Only application tokens with a user subject and email are accepted. Email headers are not proof of identity.
- The key is the combination of issuer, audience and subject. Email is the initial display name, not an account-linking key. Changing applications or recreating an Access user can create a new Roam person. Removing a person only in Roam does **not** block future provisioning.
- Optional group mapping reads the signed `custom.groups` string array, **not** Cloudflare policy groups. Configure the matching IdP claim in Access. Only exact allowlisted values are used. Roam manages groups for this provider separately from manual groups. Assign roles explicitly to the intended groups.
- Each successful login replaces this provider's memberships. Missing claims or an empty mapping clear them. Cloudflare [may omit custom claims](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/application-token/); use positive grants only, never exclusion groups. There is no SCIM, background roster sync, or immediate IdP revocation feed.

## Sessions and removal

Roam stores its browser token as usual. The plugin keeps an in-memory fingerprint of each verified assertion. Roam's relay authentication requires a recognized, unexpired assertion for the **same subject** as the Roam sign-in. A rotated assertion may require another sign-in. Do not share browser profiles between users.

The plugin limits each login to the earlier of JWT expiration and eight hours. It sweeps provider sign-ins every five seconds to end expired connections and untracked sessions after restart or reload. A server restart requires a new login. The plugin targets small deployments and limits tracked logins to 10,000 per validity window. Sign-out points the browser to the Access logout endpoint.

To remove access, deny the user in Access, revoke their Access sessions, and end their sign-ins in Roam. Revoke existing sign-ins before disabling this plugin or changing the proxy. Do not rely on plugin removal to erase users, sessions, or grants.

## Development

```sh
npm ci --ignore-scripts
npm run check
npm test
```

The integration test starts a disposable Roam server on loopback with synthetic identities and an in-process JWKS fixture. It verifies login, identity reuse, group replacement, subject isolation and expiry. Set `ROAM_TEST_CLI` to another compatible Roam CLI JavaScript entry point to exercise that release. The tests do not contact a real Access application or run a browser.

## Licenses

The plugin and installer source use the [MIT License](LICENSE). The installer copies the MIT notice for [jose](https://www.npmjs.com/package/jose) (copyright 2018 Filip Skokan) from the package pinned in `package-lock.json` to `node_modules/jose/LICENSE.md`. The scratch image also includes the Go runtime's BSD-3-Clause notice at `/licenses/Go.txt`.
