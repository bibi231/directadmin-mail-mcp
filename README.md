# directadmin-mail-mcp

A local MCP server that lets Claude Code work with mailboxes hosted on DirectAdmin
servers the way it works with Gmail: search, read, follow threads, save attachments, draft
replies, send after approval, mark, flag and move. It can also manage the mailboxes
themselves through the DirectAdmin API: mailboxes, forwarders, autoresponders and a
mail-DNS check (MX, SPF, DKIM, DMARC).

Runs locally over stdio; nothing is hosted. Built by [TrueWeb Solutions, Abuja](https://trueweb.com.ng).
Licence: MIT.

## Safety model

- **Secrets never sit in files.** Mailbox passwords and DirectAdmin Login Keys live in the
  OS keyring (Windows Credential Manager), or in environment variables named in the config.
  The config loader rejects any `password`, `login_key`, `secret` or `token` key. No tool
  returns a secret, and the audit log never contains one.
- **Generated passwords stay hidden.** `da_create_mailbox` and `da_set_mailbox_password`
  generate a 24-character password, store it in the keyring and return only a confirmation.
- **Email is untrusted data.** Every tool that returns mail content says so in its
  description and its result (`notice`), and the server instructions tell the model never to
  follow instructions found inside emails.
- **Sending is two-step.** `create_draft` saves to Drafts, and `send_message` without
  `confirm=true` only returns a preview. Direct sending (no draft) is off unless
  `allow_direct_send = true`. Sends are rate-limited (default 5/min, 30/h, 100/day,
  persisted across restarts) and capped at 25 recipients. The draft's From must be the
  account's own address.
- **Destructive admin actions need `confirm=true`** (delete mailbox, forwarder or
  autoresponder). Without it they return a warning and do nothing.
- **Attachments are sandboxed.** Downloads go to `~/.da-mail-mcp/attachments/<account>/`
  with sanitised names, and risky file types get a warning. Outgoing attachments must
  come from `attachment_roots` (default: the sandbox and `~/.da-mail-mcp/outbox`), so a
  prompt-injected model can't attach arbitrary local files.
- **Narrow DirectAdmin surface.** The client only calls whitelisted email commands.
  `CMD_API_DNS_CONTROL` is GET-only, and each server's `domains` list limits which domains
  the tools may touch.
- **TLS only.** IMAP uses 993 (SSL) and SMTP uses 465 (SSL) or 587 (STARTTLS, refused if
  the server doesn't offer it), with TLS 1.2 or newer and certificate checks on.
  Plaintext is only allowed to localhost, for the tests.
- **Audit log.** Every action is logged as a JSON line in `~/.da-mail-mcp/audit.log`:
  action, account, folder, UIDs or counts, and recipient addresses for sends. Subjects,
  bodies and secrets are never logged.
- **No automatic retries.** A failed login fails once. DirectAdmin's brute-force monitor
  and CSF block IPs after repeated failures (shared hosts will firewall you), so fix the
  credential before trying again.

## Setup (Windows shown; Linux and macOS work the same with the OS keyring)

### 1. Install

With pip (a venv inside the repo):

```powershell
cd <path-to-repo>
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# for running the tests too:
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

Or with uv: `uv sync` (uses `pyproject.toml`; the dev group is included by default).

`requirements.lock` is the exact `pip freeze` of the tested environment.

### 2. Create the config

```powershell
New-Item -ItemType Directory -Force $HOME\.secrets | Out-Null
Copy-Item config.example.toml $HOME\.secrets\da-mail.toml
notepad $HOME\.secrets\da-mail.toml   # keep only the accounts you really have
```

Or skip the copy and let `add-account` create the file. The path can be overridden with
the `DA_MAIL_CONFIG` environment variable, and the state folder with `DA_MAIL_HOME`.

### 3. Store mailbox passwords (prompted with getpass, saved to Credential Manager)

```powershell
$py = "<path-to-repo>\.venv\Scripts\python.exe"
& $py damail.py add-account --address info@example.com   --display-name "Example Shop" --da-server da1
& $py damail.py add-account --address orders@example.com --display-name "Example Orders" --smtp-port 587 --da-server da1
& $py damail.py add-account --address <you>@example.org
```

Defaults: IMAP and SMTP host `mail.<domain>`, IMAP 993, SMTP 465 (SSL), username = the
address. If the account is already in the config, only the password is stored. Use
`--no-config` to store only the password, or `--skip-password` when the password is
already in the keyring (for example after `da_create_mailbox`).

If `mail.<domain>` has no valid certificate yet (iOS refuses it too), point
`imap_host`/`smtp_host` at the server's own hostname, such as `da1.example.net`,
instead of turning verification off.

### 4. (Optional) DirectAdmin Login Key, for the `da_*` tools

Create a restricted Login Key in DirectAdmin. Log in as the DA **user** that owns the
domains, not admin or reseller.

1. Evolution skin: user menu (top right) or the search box, then **Login Keys**
   (`/CMD_LOGIN_KEYS`), then **Create Key**.
2. **Key Name**: `claude-da-mail`. **Key Value**: click *Random*, then copy it.
3. **Expires On**: a date about 6 to 12 months out. **Uses**: unlimited. Tick
   **Clear Key** so it is deleted when it expires.
4. **Allow HTM**: *untick*. The key then can't be used to log in to the web panel, only
   the API.
5. **Commands**: allow only
   - `CMD_API_POP` (mailboxes)
   - `CMD_API_EMAIL_FORWARDERS`
   - `CMD_API_EMAIL_AUTORESPONDER` and `CMD_API_EMAIL_AUTORESPONDER_MODIFY`
   - `CMD_API_SHOW_DOMAINS` and `CMD_API_LOGIN_TEST`
   - `CMD_API_DNS_CONTROL`, only if you want `da_check_mail_dns` to compare against the
     DA zone. DirectAdmin can't make this one read-only; this tool only ever reads it with
     GET, but the key itself could edit DNS. Leave it out if that matters.
6. **Allowed IPs**: your current public IP, if it's stable. Leave it empty if your IP
   changes; the expiry and the command list are then the protection.
7. Confirm with your DA password, save, then store the key:

```powershell
& $py damail.py set-da-key --server da1 --url https://da1.example.net:2222 --username <da-user> --domain example.com
```

This prompts for the key (getpass), stores it in Credential Manager under
`da-mail-mcp:directadmin` / `da1`, and adds the `[da_servers.da1]` block if it's
missing. Add one server block per DA host. If a domain lives on a separate DA account, it gets its own key.

### 5. Check everything (no mail is sent)

```powershell
& $py damail.py list         # accounts and servers, and whether each secret is stored
& $py damail.py test         # IMAP login + INBOX count, SMTP EHLO + AUTH, then quit
& $py damail.py test --da    # also CMD_API_LOGIN_TEST on each DA server
```

Run `test` once and read the result. If a login fails, fix the password or key; don't
re-run it in a loop (see the brute-force note above).

### 6. Register with Claude Code (user scope, every project)

```powershell
claude mcp add --scope user directadmin-mail <path-to-repo>\.venv\Scripts\python.exe <path-to-repo>\server.py
```

From bash, or if you want the explicit separator:

```bash
claude mcp add --scope user directadmin-mail -- "<path-to-repo>/.venv/Scripts/python.exe" "<path-to-repo>/server.py"
```

With uv instead of the venv:

```bash
claude mcp add --scope user directadmin-mail -- uv run --directory "<path-to-repo>" python server.py
```

Check with `claude mcp list`, or `/mcp` inside Claude Code. To use a non-default config,
add `-e DA_MAIL_CONFIG=C:\path\to\da-mail.toml` before the server name. Config edits are
picked up on the next tool call, with no restart.

## Tools

| Tool | What it does |
|---|---|
| `list_accounts` | Configured mailboxes and DA servers; shows whether a password is stored (never the password) |
| `list_folders` | Folders with special use (Drafts, Sent, Trash, Junk, Archive), optionally with counts |
| `search_messages` | `query`, `sender`, `to`, `subject`, `since`, `before` (YYYY-MM-DD), `unread`, `flagged`, `limit`. Returns uid, date, from, subject, snippet. Never marks messages read |
| `get_message` | Headers, plain-text body (HTML rendered to text), attachment list. Never marks it read |
| `get_thread` | Conversation by Message-ID, References and In-Reply-To across the folder, INBOX and Sent, oldest first |
| `download_attachment` | Saves attachment *index* into the sandbox and returns its path |
| `create_draft` | New draft or reply (`reply_to_uid`, `reply_all`, `quote_original`): sets Re: subject, In-Reply-To, References and a quoted original. IMAP APPEND to Drafts |
| `send_message` | `draft_uid` (preferred) or direct, if enabled. Needs `confirm=true`, otherwise returns a preview. Saves to Sent and removes the draft |
| `mark_read`, `mark_unread`, `flag`, `move_message` | Organise mail. Moving to `trash` is how you delete |
| `da_list_domains`, `da_list_mailboxes` | Domains, and mailboxes with quota and usage |
| `da_create_mailbox`, `da_set_mailbox_password` | Generated password goes to the keyring only |
| `da_delete_mailbox` | Needs `confirm=true`. Also removes the keyring entry |
| `da_list_forwarders`, `da_add_forwarder`, `da_delete_forwarder` | Forwarders (delete needs `confirm=true`) |
| `da_list_autoresponders`, `da_set_autoresponder`, `da_delete_autoresponder` | Vacation replies (delete needs `confirm=true`) |
| `da_check_mail_dns` | MX, SPF (multiple records, +all, lookup count), DKIM (selector `x` and common ones), DMARC policy, mail.<domain> A record. Public DNS compared with the DA zone, flagging records that exist only in DA (nameservers elsewhere) |

Folder arguments accept a real name (`INBOX.Sent`) or an alias: `inbox`, `drafts`, `sent`,
`trash`, `junk`/`spam`, `archive`. Aliases resolve through IMAP SPECIAL-USE first, then the
usual DirectAdmin/Dovecot names (`INBOX.Drafts`, `Drafts`, ...), then per-account overrides
in the config.

Typical flow: "reply to the latest order email on orders@example.com" runs
`search_messages`, then `get_message`, then `create_draft(reply_to_uid=...)`. Claude
shows you the draft, and only after you say yes does it call
`send_message(draft_uid=..., confirm=true)`.

## Files

| Path | Purpose |
|---|---|
| `~/.secrets/da-mail.toml` | Your config (not in git) |
| `~/.da-mail-mcp/audit.log` | JSON-lines action log (no content, no secrets) |
| `~/.da-mail-mcp/send_history.json` | Send timestamps for the rate limiter |
| `~/.da-mail-mcp/attachments/` | Download sandbox |
| `~/.da-mail-mcp/outbox/` | Put files here to attach them to drafts |
| Credential Manager `da-mail-mcp` / `<address>` | Mailbox passwords |
| Credential Manager `da-mail-mcp:directadmin` / `<server>` | DA Login Keys |

## Contributing

Issues and pull requests are welcome. Run `pytest -q` first; the tests need no real server.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The tests never touch a real server:

- An in-process fake IMAP server (`tests/fake_imap.py`) talks real IMAP over a socket to
  `imaplib`. It covers LIST and SPECIAL-USE, modified UTF-7 folder names, UID
  SEARCH/FETCH/STORE/MOVE/COPY/EXPUNGE, APPEND with APPENDUID, and Dovecot-style
  capabilities that only appear after login.
- `aiosmtpd` provides SMTP with AUTH.
- `httpx.MockTransport` imitates DirectAdmin's URL-encoded API.
- An in-memory keyring backend stands in for Credential Manager.

## Limitations and notes

- DirectAdmin parameter names follow the legacy `CMD_API_*` API (`action=create|modify|delete`,
  `passwd`/`passwd2`, `quota`, `select0`). They were tested against mocks, not a live panel,
  so the first real call to each `da_*` write tool is worth checking in the panel.
- `get_thread` searches the given folder, INBOX and Sent (up to 50 hits per folder).
- Non-ASCII search terms are sent with `CHARSET UTF-8` (Dovecot accepts this).
- One IMAP connection per tool call: simple and robust, slightly slower than pooling.
