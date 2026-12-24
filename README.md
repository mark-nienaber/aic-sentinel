# AIC Sentinel

**Version:** 2.0.0
**Author:** Mark Nienaber

A log viewer for PingOne Advanced Identity Cloud (AIC) that runs on your own machine. It shows AM and IDM logs in one list, live or from the last 30 days, and helps you work out what happened to a request, a login, a recon or a user.

![Node.js](https://img.shields.io/badge/Node.js-18%2B-green)
![Express](https://img.shields.io/badge/Express-5.x-lightgrey)
![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial-blue)

![The log list, with incidents above it](docs/screenshots/live-logs.png)

The screenshots on this page show made-up data.

## Contents

- [What it does](#what-it-does)
- [Setup](#setup): [requirements](#1-check-the-requirements), [API key](#2-create-a-log-api-key), [install](#3-install), [start](#4-start), [connect](#5-connect-to-your-tenant), [saved connections](#6-come-back-later)
- [Using it](#using-it): [live logs](#live-logs), [filters](#filters), [one request](#follow-one-request), [a login](#follow-a-whole-login), [recons](#recons), [one user](#follow-one-user), [CIBA](#ciba-requests), [risk flags](#risk-flags), [older logs](#search-older-logs), [export](#export)
- [Security](#security)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [License](#license)

## What it does

- Shows AM and IDM logs together as they arrive, newest first
- Hides noisy loggers, so the entries you need are easier to find
- Opens one request, or a whole login of several requests, as a timeline
- Lists IDM recons, says why objects failed, and compares a run with the one before it
- Lists everything one user did or had done to them
- Shows a CIBA request from the agent, the tenant and the customer in one place
- Flags things to check, such as brute force, administrator logins, configuration changes and passwords written to a log
- Labels requests made by AI agents, scripts and service accounts
- Searches stored logs, and exports to JSON, text or CSV with secrets masked
- Keeps your API key in the keychain of your operating system, never in the browser

## Setup

### 1. Check the requirements

- **Node.js 18 or later.** Check with `node --version`. Get it from [nodejs.org](https://nodejs.org/).
- **An AIC tenant** where you can create a log API key.
- **A keychain.** macOS and Windows have one built in. Linux needs a Secret Service provider, such as GNOME Keyring or KWallet. Without one, Sentinel forgets your API key when it stops.

### 2. Create a log API key

1. Sign in to the AIC admin console
2. Go to **Tenant Settings** > **Log API Keys**
3. Click **New Log API Key**
4. Copy the **Key ID** and the **Secret**. The secret is shown only once.

This key can only read logs. It cannot change your tenant.

### 3. Install

```bash
git clone https://github.com/mark-nienaber/aic-sentinel.git
cd aic-sentinel
npm install
```

Run `npm install` again after you update to a new version.

### 4. Start

```bash
npm start
```

You should see:

```
AIC Sentinel local-only service running at http://127.0.0.1:3333
```

Open [http://127.0.0.1:3333](http://127.0.0.1:3333) in your browser. To stop Sentinel, press Ctrl+C, or run `npm stop` in another terminal.

If something else already uses port 3333, choose another one: `PORT=4000 npm start`.

### 5. Connect to your tenant

![The connection form with a tenant URL, API key and API secret](docs/screenshots/connect.png)

1. Enter the **Tenant URL**, for example `https://openam-yourtenant.forgeblocks.com`
2. Enter the **API Key** (the Key ID) and the **API Secret**
3. Click **Connect**

Sentinel first checks that the tenant accepts the key. If it does, the connection is saved and the logs start to arrive. If not, nothing is saved and you see the reason.

If your tenant uses its own domain, a checkbox asks you to approve it:

![The checkbox that approves a custom tenant domain](docs/screenshots/custom-domain.png)

### 6. Come back later

![A saved connection, ready to connect without the key](docs/screenshots/saved-connections.png)

Next time, choose the tenant under **Saved Connections** and click **Connect**. You do not need the key again, even after a restart. You can save as many tenants as you like.

- **Change the URL:** edit it after choosing the tenant, and enter the key and secret for the new URL.
- **Remove a tenant:** click **Delete**. This removes both the connection and its key from your keychain.

## Using it

### Live logs

New entries appear at the top. Each row shows the time, source, level, logger, a short message and the request it belongs to. AM rows are amber and IDM rows are teal.

- **Click a row** to see its details and the full payload.
- **Open full view** shows one entry across the whole window.
- **Wrap lines** shows long messages in full.
- **Scroll down** to read older entries, then click **Latest logs** to go back to the top.
- **The strip on the right edge** marks where flagged entries are. Click a mark to go there.
- **The sun or moon button** changes the theme.

![The dark theme](docs/screenshots/dark.png)

Keyboard: the arrow keys move between rows, **Enter** opens a row, **t** opens its request, **Ctrl+H** opens the history search and **Esc** closes what is open.

### Filters

![The noise filter, with its categories](docs/screenshots/noise.png)

| Filter | What it does |
|--------|--------------|
| **Sources** | Chooses the logs to fetch from the tenant |
| **Levels** | Shows only ERROR, WARNING, INFO or DEBUG |
| **Risk** | Shows only flagged entries |
| **Made by** | Shows only requests from AI agents or other automation |
| **Search** | Finds text in messages, loggers and payloads |
| **Request ID** | Shows one request |
| **Noise hidden** | Hides chatty loggers, in 15 categories. High, Medium and IDM are on at first. |

The first noise category hides Sentinel's own requests to your tenant, which the tenant logs like any other. Sentinel signs each request, so a request that only copies its name is still shown.

To hide a single logger, hover over its name and click the mute icon. A flagged entry is always shown, even if its logger is hidden.

### Follow one request

Click the ID in the **Request** column, or press **t** on a row. A panel opens beside the list with every event of that request from AM and IDM, in order. It shows:

- how long it took, who it was for, where it came from and how it ended
- the time between events, with the longest wait marked
- any risks found in it
- the sessions and tokens it used. Click one to list the other loaded requests that used it.

Drag the edge of the panel to resize it, or use the button beside the close button to fill the window.

The tenant stores logs a few seconds after they arrive. If a very recent request is not complete yet, open it again shortly after.

### Follow a whole login

A login usually takes several requests, one for each screen. Open one of them and click **Show the whole journey**.

![A login as one timeline, with each journey step and its outcome](docs/screenshots/journey.png)

You see each step of the journey with its outcome, and how long the person spent on each screen.

### Recons

Click **Recons** to list the IDM recons of the last 24 hours, or of an earlier day.

![Two runs of the same mapping](docs/screenshots/recons.png)

Each line shows the mapping, how it ended, what changed and who started it. Click a run to open it. If you have a recon ID, choose the day it ran and paste the ID.

![One recon, with the reasons why objects failed](docs/screenshots/recon.png)

The recon view shows:

- **Totals.** IDM reports `SUCCESS` when a recon reaches the end, even if objects failed. Sentinel shows the failures separately.
- **Why objects failed.** The same failure on many objects is one line with a count.
- **What it found.** One line for each situation and action, with what it means. Click a line to list its objects.
- **The objects.** Those that failed, changed or need attention. IDM logs `UPDATE` for every linked object it compares. Those it did not change say "no change needed".
- **Other errors** that IDM logged at the same time, which may be unrelated, and the slowest phases.

You do not need an IDM administrator token. Everything comes from the logs. For a very large recon, Sentinel fetches the totals and failures first and says that the list is not complete.

#### Compare with an earlier run

Click **Compare with the last complete run** to see what is different since the last complete run of the same mapping, up to 7 days back.

![New problems since the run before](docs/screenshots/recon-compare.png)

| Group | Meaning |
|-------|---------|
| **New problems** | Failed or needs attention now, and did not before |
| **Failing for another reason** | Had a problem before too, but a different one |
| **Still a problem** | The same problem as before |
| **No longer a problem** | Had a problem before, and was compared without one now. IDM may have fixed it, or may be ignoring the record. |
| **Not compared this time** | Had a problem before, and this run did not reach it. It may still have the problem. |

### Follow one user

Click **User**, enter a username or user ID and choose a day. You can also click **All activity** beside a name in a request, or **Show all activity of this user** on an object in a recon.

![Sign-ins, account changes and recons of one user](docs/screenshots/user.png)

The list shows sign-ins (and failed ones), account changes, recons and syncs, requests, and changes this user made to others, over 24 hours. Click a line to open the request or recon behind it, and use **Back** to return. The username must match exactly. If two realms have the same username, both accounts are shown; search by user ID to see only one.

### CIBA requests

In a CIBA login, an agent asks for a customer to be authenticated, then keeps asking for the token until the customer approves. Open any request of it and click **Show the whole CIBA request**.

![The agent, the tenant and the customer in one timeline](docs/screenshots/ciba.png)

The log does not connect the customer's approval to the agent's request. Sentinel matches them by user and time, and says so.

### Names instead of IDs

IDM logs often show only a user's ID. Sentinel looks for the name in the logs and shows that instead. Service accounts appear as "service account" and the start of their ID.

To give an ID a name of your own, click it beside **Who** in a request. Your names are kept in your browser. Names that Sentinel found are forgotten when you reload the page.

### Risk flags

A flag means "check this", not "this is an attack". Hover over it to see the reason.

| Flag | Severity | Raised when |
|------|----------|-------------|
| **Brute force** | High | 5 failed logins for one user, or 10 from one address, within 5 minutes |
| **Password spray** | High | Failed logins for 5 different users from one address within 5 minutes |
| **Login after failures** | High | A successful login for a user within 5 minutes of 5 or more failures |
| **Environment change** | High | A secret, variable, promotion, or environment setting is changed (reads are ignored) |
| **Agent privileged action** | High | An AI agent performs an administrator login or a configuration or environment change |
| **Admin login** | Medium | A person signs in to the root realm, where tenant administrators sign in. Service accounts have their own flag. OAuth clients and the platform's own services are not flagged. |
| **New service address** | Medium or low | A service account is used from another public address. Low from the fourth address on. |
| **Config change** | Medium | An AM or IDM configuration change (reads are ignored) |
| **Password change** | Medium | A self service password change, or an IDM update that changed the password of an existing account |
| **Denied burst** | Medium | 20 requests answered 401 or 403 from one address within a minute |
| **Secret in log** | High or medium | An entry holds a password, token, key or social security number (high), or a password hash (medium). The flag names the field, never the value. IDM recon entries copy whole user objects, so they often hold password hashes. |
| **No authentication** | Medium or low | A journey succeeded and no step checked a credential. Low when it waited for an approval elsewhere. Registration journeys, and journeys only partly loaded, are not flagged. |
| **Failed login** | Low | Any failed login |
| **Service login** | Low | A service account signs in. This is normal, so it is not counted as flagged or listed as an incident. |

Many people can share one address, such as an office. After a brute force or password spray is flagged for an address, later failures from it join the same incident. They are flagged high again only if the number doubles, or after five quiet minutes.

Flags need the audit logs. `am-everything` and `idm-everything` include them. For secret and promotion changes, add `environment-access`.

#### Incidents

Flagged entries that belong together are shown as one incident above the list. Six failed logins and the brute force they add up to are one incident, not seven.

![The entries of one brute force incident](docs/screenshots/incident.png)

Click an incident to show only its entries, and click it again to show everything. A single failed login is not an incident, but three for the same user are. After ten quiet minutes a new incident starts.

#### AI agents and automation

Requests that do not come from a person at a browser are labelled:

| Label | How it is recognised |
|-------|----------------------|
| **AI agent** (identified) | The request's `User-Agent` names a known AI agent or crawler, such as ClaudeBot, ChatGPT-User, GPTBot, or PerplexityBot |
| **AI agent** (declared) | The OAuth client is listed in `AI_AGENT_CLIENT_IDS` |
| **AI agent** (suspected) | The OAuth client ID contains a word such as `ai`, `mcp`, `llm`, `copilot`, or `assistant`. The word `agent` alone is not used, because policy agents such as `web-agent` are common. |
| **Automation** | The `User-Agent` is a scripting tool or headless browser (curl, Python requests, Playwright and others), or the request is an OAuth client credentials grant. Calls made by Advanced Identity Cloud's own services (listed under `platformServices` in `src/data/agents.json`) are not labelled. |

Once a request is recognised, every later event of that request carries the same label. The known user agents are listed in `src/data/agents.json` and can be edited.

A `User-Agent` can be set to anything, so an agent that pretends to be a browser is not recognised, and "suspected" is only a guess from a name. For agents you run yourself, give each its own OAuth client and list it in `AI_AGENT_CLIENT_IDS`.

### Search older logs

![The history search](docs/screenshots/history.png)

Click **History**.

1. Choose a period, or set a start and end time. One search covers up to 24 hours. AIC keeps logs for 30 days.
2. If you like, add a transaction ID or a query filter
3. Click **Search**, then **Load More Results** for the next page

The live logs pause while you look at stored ones. Click **Resume Live Tailing** to go back.

### Export

![The export window](docs/screenshots/export.png)

Click **Export**, then choose JSON, text or CSV, and all loaded entries or only the ones you see.

**Mask** is on at first. It replaces passwords, password hashes, tokens, keys and social security numbers with a label such as `[masked token]`. It works from field names and known formats, so check the file before you share it. Names, email addresses and IP addresses are not masked.

### Settings

![The settings panel](docs/screenshots/settings.png)

| Setting | Description | Default |
|---------|-------------|---------|
| **Poll Frequency** | Seconds between API polls (2 to 30) | 10 |
| **Max Buffer Size** | Maximum number of logs held in browser memory (1,000 to 10,000) | 5000 |
| **Keep the view on the newest logs** | Go back to the top when new logs arrive | On |
| **Noise Categories** | See and toggle all 15 categories, with the loggers each one covers | |
| **Muted Loggers** | Mute individual loggers. You can also hover a logger name in the list and click the mute icon. | |

Noise category choices and muted loggers are remembered in your browser's local storage.

## Security

Sentinel runs on your own machine and does not accept connections from anywhere else.

- **Loopback only.** The server listens on `127.0.0.1`. HTTP requests and WebSocket upgrades from a non local address are rejected, and a request that carries an `Origin` header must come from `127.0.0.1`, `localhost`, or `[::1]` on the server's own port. This blocks other websites from driving the API through your browser.
- **Credentials stay on the server.** After a successful connection, the API key and secret are written to the OS keychain (macOS Keychain, Windows Credential Manager, or the Secret Service on Linux). The browser only ever receives a tenant ID, name, and URL. The browser refers to a tenant by ID, and the server looks up the key itself.
- **Restricted tenant hosts.** The tenant URL must be an HTTPS origin with no path, query, or fragment. Hostnames must end in `.forgeblocks.com` or `.id.forgerock.io`. A custom domain is accepted only after you tick the approval checkbox for that URL. Every hostname must resolve to public IP addresses, and raw IP addresses are rejected.
- **Tenant profile file.** Names and URLs (never secrets) are stored in `~/.config/aic-sentinel/tenants.json`, or under `$XDG_CONFIG_HOME` if set, or `%APPDATA%` on Windows. The directory is created with mode `0700` and the file with `0600`.
- **Content Security Policy.** All scripts and styles are served from the app itself, with no CDN. The policy includes `'unsafe-eval'` because Alpine.js evaluates template expressions at runtime.
- **If the keychain is unavailable**, Sentinel keeps the credentials in memory until it stops, and shows a warning.

The logs you see in Sentinel are not masked, and they can hold personal data and secrets. Take care with screenshots and screen sharing.

## Configuration

### Environment variables

These are optional. Copy `.env.example` to `.env` to change them. Do not put your API key there: Sentinel does not read it from that file.

| Variable | Description | Default |
|----------|-------------|---------|
| `PORT` | Port the server listens on (always on `127.0.0.1`) | `3333` |
| `POLL_FREQUENCY` | Default seconds between tail polls | `10` |
| `MAX_LOG_BUFFER` | Default maximum logs held in the browser | `5000` |
| `AI_AGENT_CLIENT_IDS` | Comma separated OAuth client IDs that are AI agents | |

### Log sources

| Source | Description |
|--------|-------------|
| `am-everything` | All AM log sources combined |
| `am-access` | AM access audit logs |
| `am-activity` | AM activity audit logs |
| `am-authentication` | AM authentication events |
| `am-config` | AM configuration changes |
| `am-core` | AM core debug logs |
| `idm-everything` | All IDM log sources combined |
| `idm-access` | IDM access audit logs |
| `idm-activity` | IDM activity audit logs |
| `idm-authentication` | IDM authentication events |
| `idm-config` | IDM configuration changes |
| `idm-core` | IDM core debug logs |
| `idm-recon` | IDM reconciliation events |
| `idm-sync` | IDM automatic sync changes |
| `environment-access` | Environment audit logs (ESV changes, promotions) |
| `ws-everything` | All WS-Federation log sources combined |
| `ws-activity` | WS-Federation authentication events |
| `ws-config` | WS-Federation configuration changes |
| `ws-core` | WS-Federation core debug logs |
| `ctsstore` | Core Token Service store logs |
| `ctsstore-access` | CTS access logs |
| `userstore` | User store directory logs |
| `userstore-access` | User store access logs |

## Troubleshooting

### Cannot find module '@napi-rs/keyring'

Dependencies are out of date. Run `npm install` and start the server again.

### Port already in use

If you see `EADDRINUSE: address already in use 127.0.0.1:3333`:

```bash
npm stop

# or pick another port
PORT=4000 npm start
```

### Connection fails

- Use an `https://` URL with no path and no trailing slash
- Check the API Key ID and Secret. A lost secret cannot be recovered, so create a new key.
- A message saying the domain requires explicit approval means the URL is not a `*.forgeblocks.com` or `*.id.forgerock.io` address. Tick the approval checkbox if you trust it.
- A message about the hostname resolving to non public addresses means DNS returned a private or loopback IP, which Sentinel refuses
- Make sure your network can reach the tenant (firewall, VPN, proxy)

### Credentials seem lost after a restart

Credentials are kept in the OS keychain, not in the browser. Select the tenant from **Saved Connections** and click **Connect**. If the form shows an amber "OS keychain unavailable" warning, the keychain could not be used and credentials were held in memory only. Check that your keychain or Secret Service is running and unlocked, then connect again.

### No logs appearing

- Confirm the tenant has activity that produces logs
- Check which log sources are selected
- Open the Noise Filter and disable a few categories to see whether logs are being hidden
- Look at the rate limit counter in the status bar. At 0 remaining, wait for the reset.

### Rate limiting

The Monitoring API allows 60 requests per minute and the status bar shows the current count. If you reach the limit, Sentinel backs off and resumes when it resets.

## Development

```bash
npm run dev         # restart when a file changes
npm test            # unit tests, offline
npm run build       # rebuild the stylesheet and copy Alpine.js
npm run test:e2e    # check the running app against a real tenant
```

The built files in `public/vendor` are committed, so you only need `npm run build` after changing Tailwind classes or updating Alpine.js.

### Live checks

`npm run test:e2e` checks the running app against a real tenant, through a connection you have already saved in the app. It only reads logs, and it never sees the API key: the app keeps that in the keychain. It covers history search, tracing, journeys, the local origin check, and whether the live tail repeats or misses events.

```bash
npm start                 # in one terminal
npm run test:e2e          # in another
```

Set `SENTINEL_URL` if the app is not on `http://127.0.0.1:3333`, and `SENTINEL_TENANT` (name, URL or ID) if you have saved more than one connection. A run takes about a minute and a half. A check with too little tenant activity to judge is reported as skipped, not passed.

## Architecture

```
aic-sentinel/
├── server.js                  # Express and WebSocket entry point
├── package.json
├── tailwind.config.js
├── .env.example               # Optional settings template
├── assets/
│   └── tailwind.css           # Tailwind input used to build the stylesheet
├── src/
│   ├── app.js                 # Assembles the HTTP and WebSocket server
│   ├── api/
│   │   ├── clientIdentity.js  # Signs Sentinel's own requests, so it can hide them and only them
│   │   ├── logClient.js       # AIC Monitoring API client (tail and query)
│   │   └── rateLimiter.js     # Tracks X-RateLimit headers
│   ├── credentials/
│   │   └── credentialStore.js # OS keychain wrapper with in memory fallback
│   ├── tenants/
│   │   ├── savedTenants.js    # Saved tenant lifecycle: onboard, forget, open a client
│   │   └── tenantRegistry.js  # Tenant profiles in tenants.json (no secrets)
│   ├── logs/
│   │   ├── logEntries.js      # Raw log entry to display row, trace IDs, noise filter
│   │   ├── signals.js         # Risk flags and AI agent / automation detection
│   │   ├── recon.js           # One reconciliation, and what changed since the run before
│   │   ├── userActivity.js    # Everything one user did or had done to them
│   │   ├── identities.js      # Looks up the names behind IDs
│   │   ├── ciba.js            # One CIBA request across agent, tenant and customer
│   │   └── trace.js           # One request, or a whole journey, as a timeline with a summary
│   ├── security/
│   │   ├── localOrigin.js     # Loopback and Origin checks, CSP header
│   │   └── originPolicy.js    # Tenant hostname, port, and DNS validation
│   ├── ws/
│   │   └── tailManager.js     # Per client WebSocket polling
│   ├── routes/
│   │   ├── connection.js      # /api/tenants: list, save, test, delete
│   │   └── logs.js            # /api/config, sources, categories, logs/search, logs/trace, logs/journey, logs/recon(s), logs/ciba, logs/user
│   └── data/
│       ├── agents.json        # Known AI agent and automation user agents
│       ├── authentication.json # Which journey nodes check a credential
│       ├── reconciliation.json # What each recon situation and action means
│       ├── categories.json    # 15 noise filter categories
│       └── sources.json       # Log source metadata
├── docs/screenshots/          # The pictures in this README
├── tests/
│   ├── unit/                  # Offline unit tests (npm run test:unit)
│   └── e2e.test.js            # Live checks against a saved connection
└── public/
    ├── index.html             # Single page application
    ├── css/app.css            # Theme tokens (dark and light) and component styles
    ├── vendor/                # Alpine.js, generated Tailwind CSS and IBM Plex fonts (SIL OFL)
    └── js/
        ├── app.js             # Alpine component and WebSocket client
        ├── theme.js           # Applies the saved theme before first paint
        └── utils/
            ├── layout.js      # Panel sizing, risk rail, logger shortening, row batches
            ├── incidents.js   # Groups flagged rows into incidents
            ├── names.js       # Learns names for IDs
            ├── secrets.js     # Finds and masks secrets (also used by the server)
            ├── formatter.js   # Log formatting and JSON highlighting
            └── timeUtils.js   # Date and time helpers
```

- **Backend:** Node.js, Express for HTTP, and the `ws` library for WebSocket streaming
- **Frontend:** Alpine.js, Tailwind CSS and the IBM Plex typefaces, all served from `public/vendor`. Nothing is loaded from the network.
- **API:** the [PingOne AIC Monitoring API](https://docs.pingidentity.com/pingoneaic/tenants/audit-debug-logs-pull.html), which allows 60 requests per minute

### HTTP and WebSocket interface

| Endpoint | Purpose |
|----------|---------|
| `GET /api/tenants` | List saved tenant profiles and keychain status |
| `POST /api/tenants` | Validate and test credentials, then save the profile and keychain entry |
| `POST /api/tenants/:id/test` | Test a saved tenant using its stored credentials |
| `DELETE /api/tenants/:id` | Remove a tenant profile and its keychain entry |
| `POST /api/logs/search` | Historical search for a tenant by ID |
| `POST /api/logs/trace` | Every stored event of one request, as a timeline with a summary |
| `POST /api/logs/journey` | Every request of one journey, by tracking ID, as one timeline with its steps |
| `POST /api/logs/recons` | The recons run in a time window, one line each |
| `POST /api/logs/recon` | One recon by ID: totals, failures, situations and objects |
| `POST /api/logs/recon/compare` | A recon against the last complete run of the same mapping |
| `POST /api/logs/user` | Everything logged about one user in a time window |
| `POST /api/logs/ciba` | One CIBA request by tracking ID, as one timeline |
| `GET /api/config`, `/api/sources`, `/api/categories` | Defaults and static metadata |
| `ws://127.0.0.1:PORT/ws/tail` | Live tailing. The client sends a `connect` message with a tenant ID. |

### Built with

Express, ws, dotenv and `@napi-rs/keyring` on the server; Alpine.js and Tailwind CSS in the browser. Nothing is loaded from other websites.

## Related tools

- [**Frodo CLI**](https://github.com/rockcarver/frodo-cli) manages much more of AIC: journeys, scripts, OAuth clients, IDM configuration, secrets and promotion. It is the better choice for automation.
- [**fidc-debug-tools**](https://github.com/vscheuber/fidc-debug-tools) by Volker Scheuber is a command line log viewer, and gave the idea for this project.

## License

[PolyForm Noncommercial 1.0.0](LICENSE). Free for personal, educational, and noncommercial use. Contact the author for commercial licensing.
