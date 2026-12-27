<p align="center">
  <img src="docs/media/munikey-icon.png" width="112" height="112" alt="" />
</p>

<h1 align="center">Munikey</h1>

<p align="center">
  <strong>Just-in-time access for agents.</strong><br />
  Your keys stay on your Mac. A coding agent in a remote sandbox gets only the rights of a profile,<br />
  for a limited time, after one touch of Touch ID.
</p>

<p align="center">
  <a href="https://github.com/munitoai/munikey/actions/workflows/ci.yml"><img src="https://github.com/munitoai/munikey/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/munitoai/munikey/actions/workflows/github-code-scanning/codeql"><img src="https://github.com/munitoai/munikey/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-702cf6" alt="License: Apache 2.0" /></a>
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.27" />
  <img src="https://img.shields.io/badge/macOS-26%2B-211629?logo=apple&amp;logoColor=white" alt="macOS 26 or later" />
</p>

<p align="center">
  <img src="docs/media/munikey-demo.gif" width="880" alt="A terminal asks Munikey for a grant. The Munikey panel shows the profile and its rights, a touch on Touch ID approves it, and the agent in the sandbox pushes to GitHub with only a placeholder in its environment. Then the grant is revoked." />
  <br />
  <sub><a href="docs/media/munikey-demo.mp4">The demo as a video</a></sub>
</p>

## Why

Today a coding agent in a remote sandbox gets your tokens in its environment: GitHub, Linear, an OpenAI key. Each one
has all your rights, it lasts for months, and each package that the agent installs can read it.

Munikey keeps the credentials on your machine, like the valet key of a car: a grant starts the car, but it does not
open the trunk.

| | |
|---|---|
| **One touch** | A grant asks once, with Touch ID, for a scope that you can read. Inside the grant, the agent needs no more prompts. |
| **Scoped and short** | A GitHub token carries only the repositories and permissions of the profile, and GitHub ends it after one hour. |
| **Placeholders, not keys** | The egress proxy in the sandbox adds each credential to the requests to its host. The agent sees `munikey-placeholder`. |
| **MCP with a filter** | Linear, Notion or any remote MCP server reaches the agent through Munikey, which hides the tools that you deny. |
| **Revoke anytime** | A grant ends at its end time, when its sandbox detaches, or in one click. Munikey revokes each token that it gave, where the service allows it. |
| **Any SSH sandbox** | It works with each sandbox provider whose SSH server forwards a remote Unix socket, and with ADEs such as Orca. |

[The design](docs/design.md) records why it works this way, and the alternatives that it rejected.

## Quick start

```bash
# Download Munikey-<version>.zip from the latest release, unzip it, and open the app:
open Munikey.app                     # it installs itself, and its welcome window connects your accounts

munikey grant start --target my-sandbox --for 8h   # approve with Touch ID
ssh my-sandbox 'git push'                          # it works: the environment holds only a placeholder
munikey grant revoke g_abcd1234
```

[Install](#install), [Set up](#set-up) and [Use](#use) give each step.

## How it works

```
your machine                                                 a remote sandbox
┌──────────────────────────────┐                             ┌──────────────────────────────────┐
│ munikey                      │   ssh -R, mutual TLS that   │ munikey-client daemon            │
│  Keychain, Infisical         │   belongs to one grant      │  leases, in memory only          │
│  profiles, grants, audit  ◄──┼─────────────────────────────┼  egress proxy at :8720           │
│  GitHub App, MCP sign-ins    │                             │  git credential helper           │
│                              │                             │  MCP at 127.0.0.1:8719/NAME      │
└──────────────────────────────┘                             └──────────────────────────────────┘
```
- **A profile** is a named set of rights, such as "dev": two repositories with contents and pull requests, Linear issues
  and comments, and one API key.
- **A grant** gives one profile to one sandbox until one end time. You approve it once. Inside the grant, the sandbox
  gets what the profile allows with no more prompts.
- **A grant for all sandboxes** is an explicit choice. Each sandbox that you attach then gets the profile with no
  prompt, as an agent that runs with its permission prompts off.
- **GitHub tokens are minted for each request.** Munikey keeps the private key of a GitHub App, and mints an
  installation token with only the repositories and permissions of the profile. GitHub ends it after one hour.
- **Each remote MCP server goes through Munikey**, such as Linear's or Notion's. Munikey keeps its OAuth sign-in,
  refreshes it, and reaches the server for the agent. It hides and refuses the tools that the profile denies, and it
  asks you about the tools that need a prompt. An agent starts `munikey-client mcp NAME` as a stdio server, or reaches
  `http://127.0.0.1:8719/NAME` with the password in `~/.munikey/password`.
- **Static secrets reach one command at a time**, through `munikey-client exec`, or one request at a time, through
  the egress proxy. Munikey marks them as weaker, because a copy keeps all its rights until you change it.
- **The egress proxy adds credentials to requests**, so an agent needs no setup and holds no credential. It runs in
  the sandbox, in the client daemon, and no other server is needed. See [Egress](#egress).
- **The channel is end-to-end encrypted.** Each attachment has its own pair of certificates, so an SSH server that ends
  SSH at its edge sees only encrypted bytes.
- **The audit trail stays on your machine.** It records each grant, each credential that Munikey gave or refused,
  and each MCP call, and never a credential.

## While your machine sleeps

Each profile has an away mode, `away = "lease"` or `away = "tunnel"`. GitHub and each MCP server can set their own.

| | lease (the profile `dev`) | tunnel (a profile of a file, by default) |
|---|---|---|
| While your machine sleeps | each service works until its lease ends | each service stops |
| GitHub | a token for up to one hour, because GitHub ends each token after one hour | stops |
| An MCP server | its access token, until the token ends | stops |
| An API key or a secret | the key, until the grant ends | stops |
| What stays in the sandbox | each credential, in the memory of the client daemon, until it ends | nothing |
| The filter of MCP tools | applied by the client in the sandbox, which refuses each tool that asks | applied by Munikey |

The client daemon keeps each credential in its memory, and never writes one to a disk. In tunnel mode, it gives a
credential again only while Munikey answered in the last 30 seconds. While Munikey answers, it gets a new lease 30
minutes before the old one ends, so a lease is ready when your machine sleeps. Munikey refreshes the token of an MCP
server first when the token ends sooner than that.

When a grant ends early, Munikey revokes each lease that it gave, where the service can revoke it, and the daemon
drops each credential of the grant. An API key cannot be revoked that way: in lease mode, a copy of it outlives the
grant.

## Egress

With `egress = true`, a profile also turns on the egress proxy at `127.0.0.1:8720` in the sandbox. Each new shell of
the sandbox user sends its HTTPS requests through it, so `gh`, `curl`, git, an SDK and an agent's own tools work with
no setup and no credential in their environment.

- **For a host of a rule**, the proxy ends TLS with a certificate of a CA that belongs to the sandbox. It sets the
  header of the rule with the real credential, and sends the request on to the host. It checks the host with the
  system roots.
- **Each other connection goes through a tunnel.** The proxy cannot read it.
- **A profile with GitHub gets three rules**: `api.github.com`, `uploads.github.com`, and git over HTTPS on
  `github.com`. A page of `github.com` gets no credential. `GH_TOKEN` and `GITHUB_TOKEN` hold the placeholder
  `munikey-placeholder`, so `gh` sends its requests, and the proxy puts the real token into each one.
- **A rule of your own** names a host, a header and a secret of the profile, and the variable of the secret holds the
  placeholder:

  ```toml
  [[profiles.dev.http]]
  host = "api.openai.com"
  header = "Authorization"
  value = "Bearer {secret:OPENAI_API_KEY}"
  ```

When Munikey attaches a grant with egress, it puts one line first in `~/.bashrc`, and in `~/.profile`,
`~/.zshenv` and `/etc/profile.d` when it can. The line reads `~/.munikey/env.sh`, which runs `munikey-client env`
when the attachment changes. That sets `HTTPS_PROXY`, the CA variables of curl, git, Python and Node, and the
placeholders, and it removes them after the grant ends. Munikey does not change the trust store of the system: only
a process with these variables trusts the CA.

The hook also sets `BASH_ENV`, and it runs before each prompt of bash and zsh, as direnv does. So a process that
started after the first grant in the sandbox follows each later grant:

- An agent, or a script in bash or zsh, gets a new grant at its next command, and loses an ended one there.
- An interactive shell gets the change at its next prompt. A command that you type at an older prompt still has the
  old variables, so press Enter once.
- A process that started before the first grant keeps the environment that it had. Start it again once.

An MCP server has no rule. A rule would go around the filter of its tools, so each MCP server stays on the MCP
endpoint.

## The app

<p align="center">
  <img src="docs/media/approval.png" width="420" alt="The approval panel: the profile dev goes to sbx-api for 8 hours, with GitHub for acme/api and acme/web, Linear, an OpenAI key and egress. Touch ID to Approve, or Deny." />
  &nbsp;&nbsp;
  <img src="docs/media/menu.png" width="320" alt="The menu bar: two open grants with their sandboxes and time left, and the commands Start Grant, Revoke All Grants, Connections and Settings." />
</p>

Munikey for macOS lives in the menu bar, and uses the Liquid Glass design of macOS 26 and later. It shows each open
grant with its sandboxes and its time left, and it revokes a grant in one click. When Munikey needs your approval, a
panel shows the profile, the sandbox, the length and each right, and you approve it with Touch ID. Settings show the
connections, the profiles, the activity, the command line, and whether the app opens at login.

The app carries the Munikey service and the sandbox clients, and it starts the service when none runs. When a service
of another copy runs, such as the copy before an update, the app replaces it while no grant is open. The command line
uses the same service, so a grant that a terminal starts is approved in the app.

## Install

Download `Munikey-<version>.zip` from the [latest release](https://github.com/munitoai/munikey/releases/latest),
unzip it, and open `Munikey.app`. The app needs macOS 26 or later. It carries the Developer ID signature of the
project, and Apple notarized it. At its first launch, it installs itself, and you type no command:

1. It moves itself to the Applications folder, and opens from there.
2. It puts the `munikey` command in a folder of your shell's `PATH` that you can write, such as `/opt/homebrew/bin`.
   With no such folder, it asks for your password once, and uses `/usr/local/bin`.
3. It opens at login, and its welcome window connects your accounts.

Each release also has `munikey` alone, for macOS and Linux, and the sandbox clients for Linux. Without the app, keep
the two sandbox clients beside `munikey`. When a sandbox has no client, Munikey copies the one for its architecture
into `~/.munikey/bin`. Check a download with `shasum -a 256 -c SHA256SUMS`.

To build from source, use [mise](https://mise.jdx.dev):

```bash
mise install
mise run build:app  # dist/Munikey.app: the app, the service and the sandbox clients
mise run build      # dist/munikey, and the sandbox clients for Linux on amd64 and arm64
```

A build from source has an ad-hoc signature, so it runs on the Mac that built it. `SIGN_IDENTITY` names a Developer
ID, and `mise run notarize` notarizes the build with a `notarytool` profile in `NOTARY_PROFILE`.

## Set up

Connect your accounts once, in the app (**Settings > Connections**) or in a terminal. You create no app by hand,
and you copy no key.

```bash
munikey connect github              # or: munikey connect github --org acme
munikey connect mcp https://mcp.notion.com/mcp
munikey connect linear              # the same as: munikey connect mcp https://mcp.linear.app/mcp
munikey connect key openai          # also anthropic, gemini, munito, or NAME --host HOST
munikey connect key munito --from munito-login   # the key that munito login saved, with no paste
```

- **GitHub:** Munikey makes a GitHub App of your own. In the browser, you click **Create GitHub App**, then you choose
  the repositories and click **Install**. GitHub gives the key of the app to Munikey, which keeps it in your Keychain.
  No server of Munito holds a key, so each token that Munikey mints stays narrow and yours. With `--org NAME`, the app
  lives in that organization: GitHub lets only an owner or an app manager of the organization make it, and installs a
  private app only on the account that owns it. Each profile names only repositories of the account where the app is
  installed. To move the app to an organization, transfer it in the **Advanced** settings of the app at GitHub, then
  run `munikey connect github` again: Munikey keeps the app and its key, and opens the page where you install it.
- **An MCP server:** Munikey finds the OAuth server of the MCP server, registers itself there, and you approve it
  once. No app is needed. Its name comes from its host, such as `notion` from `mcp.notion.com`, or from `--name`.
- **The key of `munito login`:** one click. Munikey reads it from `~/.config/munito/auth.json` into your Keychain.
- **An API key:** you paste it once. It goes to your Keychain, or on Linux to a file in `~/.munikey/secrets` that only
  you can read. The sandbox gets a placeholder in `OPENAI_API_KEY`, and the egress proxy puts the key in each request
  to `api.openai.com`.

With no file of profiles, the profile `dev` gives each connected account in lease mode: GitHub with the egress proxy,
each MCP server, and each API key. `munikey connections` shows what is connected, with the repositories of the
GitHub App as GitHub has them now, and `munikey disconnect` deletes it.

Edit profiles in the app, under **Settings > Profiles**: the repositories and the permissions of GitHub, the MCP servers
and their tools, the API keys, and the longest grant. The app writes `~/.config/munikey/munikey.toml`, and keeps each
part of the file that it does not edit. **Open the File** shows it. For a file by hand, start from
[examples/munikey.toml](examples/munikey.toml).
An empty `github` or `mcp.NAME` section uses the connection, and `keys = ["OPENAI_API_KEY"]` adds a connected key. A profile can also name an app, a key or a static token
of its own, and `munikey login NAME --profile PROFILE` signs in with an OAuth client of your own, such as a Linear
OAuth app, which can act as an
app user. `munikey check --mint` reads each source, and mints one GitHub token and revokes it at once.

## Use

```bash
# One sandbox, after one approval. The target is an SSH destination or a host of your SSH config.
munikey grant start --target my-sandbox --for 8h

# A Munito sandbox, by its ID: Munikey opens SSH to it with the key of `munito login`.
munikey grant start --target sbx_01abc --for 8h

# All sandboxes, after one approval. Then attach each sandbox with no prompt.
munikey grant start --profile dev --all --for 24h
munikey attach --target another-sandbox

munikey grant list
munikey grant revoke g_abcd1234
munikey audit
```

For a Munito sandbox, Munikey asks the Munito API for an SSH user with the key of `munito login`, and for a new one
before the old one ends. An SSH user of a Munito sandbox is the whole credential of the session, and it lasts one hour
by default, so a grant of eight hours needs more than one. A target that holds such a user, as `munito ssh --print`
gives it, gets the same renewal.

`--profile` is necessary only when there is more than one profile. The Munikey service starts in the background at the
first command. With the app open, the app asks you, with Touch ID. Without it, a command in a terminal asks you there,
and a command with no terminal, such as a step of an ADE, shows a dialog on macOS, or zenity on Linux.

In the sandbox, nothing needs setup. Munikey puts `munikey-client` on the PATH, in `/usr/local/bin` for root or else in
`~/.local/bin`. It adds each MCP server of the grant to Claude Code, Codex, Cursor and Gemini CLI, where the agent has
no server of that name, and removes it when the grant ends.

```bash
git push                                                    # the credential helper asks Munikey
gh pr list                                                  # with egress: the proxy adds the token
munikey-client exec --github-env GH_TOKEN -- gh pr list     # without egress
munikey-client exec --secret OPENAI_API_KEY -- python eval.py
munikey-client mcp linear                                   # an MCP server over stdio, for another agent
munikey-client status
```

## Security model

What Munikey protects:

- No root credential leaves your machine: not the private key of a GitHub App, not the refresh token of an MCP server.
- A credential that enters a sandbox carries only the rights of the profile, and ends by itself where the service
  allows it.
- The channel is end-to-end encrypted, the audit trail stays on your machine, and no file of the sandbox holds a
  credential.

What it does not protect:

- While a grant is open, each process in the sandbox can use its rights. SSH agent forwarding has the same limit.
- An agent that a prompt injection steers can misuse the rights inside a grant. Keep profiles narrow, and use prompts
  for destructive tools.
- The provider of a sandbox controls the VM, and can read its memory.
- The client daemon keeps the credentials of a grant in its memory, and the key of the proxy CA is a file of the
  sandbox user. That user and root can read both. Egress keeps a credential out of the agent's environment, its
  files and its transcripts, not out of reach of that user.
- In lease mode, the sandbox keeps each credential in memory until it ends, and a copy of an API key outlives the
  grant.

[SECURITY.md](SECURITY.md) holds the whole model and the rules of the supply chain, and says how to report a
vulnerability.

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) says how to set up and check the repository, and [SECURITY.md](SECURITY.md) holds
the security model and the rules of its supply chain.

| Folder | Holds |
|---|---|
| `cmd/`, `internal/` | the Munikey service, its command line, and the sandbox client, in Go |
| `app/` | the macOS app, in SwiftUI, and `MunikeyKit`, its client of the service |
| `scripts/` | the build of the app bundle, and its icon |

## Not built yet

- Munikey Cloud, the hosted mode for each service, on your own server or deployed on Munito in one step.
- Approvals on a phone, through Munikey Cloud.
- Transports other than SSH.

## License

Apache 2.0. See [LICENSE](LICENSE).
