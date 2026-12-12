# Munito Broker

Munito Broker gives coding agents in remote sandboxes short, scoped credentials from your machine. Your credentials
stay on your machine. An agent gets only the rights of a named profile, for a limited time, after one approval.

It works with each sandbox provider whose SSH server forwards a remote Unix socket, and with ADEs such as Orca.
[RFD 0011](https://github.com/munitoai/monorepo/blob/main/docs/rfd/0011-credential-broker.md) records the design and
the alternatives that it rejected.

## How it works

```
your machine                                                 a remote sandbox
┌──────────────────────────────┐                             ┌──────────────────────────────────┐
│ munito-broker                │   ssh -R, mutual TLS that   │ munito-broker-client             │
│  Keychain, Infisical         │   belongs to one grant      │  git credential helper           │
│  profiles, grants, audit  ◄──┼─────────────────────────────┼─ exec -- gh, npm, scripts        │
│  GitHub App, Linear OAuth    │                             │  MCP at 127.0.0.1:8719/linear    │
└──────────────────────────────┘                             └──────────────────────────────────┘
```

- **A profile** is a named set of rights, such as "dev": two repositories with contents and pull requests, Linear issues
  and comments, and one API key.
- **A grant** gives one profile to one sandbox until one end time. You approve it once. Inside the grant, the sandbox
  gets what the profile allows with no more prompts.
- **A grant for all sandboxes** is an explicit choice. Each sandbox that you attach then gets the profile with no
  prompt, as an agent that runs with its permission prompts off.
- **GitHub tokens are minted for each request.** The broker keeps the private key of a GitHub App, and mints an
  installation token with only the repositories and permissions of the profile. GitHub ends it after one hour.
- **Linear goes through MCP.** The broker keeps a Linear OAuth sign-in, refreshes it, and reaches Linear's MCP server
  for the agent. It hides and refuses the tools that the profile denies, and it asks you about the tools that need a
  prompt.
- **Static secrets reach one command at a time**, through `munito-broker-client exec`. The broker marks them as weaker,
  because a copy keeps all its rights until you change it.
- **The channel is end-to-end encrypted.** Each attachment has its own pair of certificates, so an SSH server that ends
  SSH at its edge sees only encrypted bytes.
- **The audit trail stays on your machine.** It records each grant, each credential that the broker gave or refused,
  and each MCP call, and never a credential.

## While your machine sleeps

Each service in a profile has an away mode:

| | tunnel (the default) | lease |
|---|---|---|
| While your machine sleeps | the service stops | it works until the lease ends: one hour for GitHub, 24 hours for Linear |
| What stays in the sandbox | nothing | the last token, until it ends |
| The filter of MCP tools | applied by the broker | applied by the client in the sandbox |

When a grant ends early, the broker revokes each lease that it gave, where the service can revoke it. A static secret
is never a lease.

## Install

The first release is not published yet. Build from source with [mise](https://mise.jdx.dev):

```bash
mise install
mise run build      # dist/munito-broker, and the sandbox clients for Linux on amd64 and arm64
mise run test
```

Keep the two sandbox clients beside `munito-broker`. When a sandbox has no client, the broker copies the one for its
architecture into `~/.munito-broker/bin`.

## Set up

1. Copy [examples/broker.toml](examples/broker.toml) to `~/.config/munito-broker/broker.toml`, and edit the profiles.
2. For GitHub, create a GitHub App with the permissions that your profiles need, and install it on your repositories.
   Store its private key in the Keychain:

   ```bash
   munito-broker store keychain:munito-broker/github-app-key < my-app.private-key.pem
   ```

3. For Linear, create an OAuth application in Linear, with the callback `http://127.0.0.1:8721/callback`. Then sign in
   once:

   ```bash
   munito-broker login linear --profile dev
   ```

4. Check each source. `--mint` also mints one GitHub token and revokes it at once.

   ```bash
   munito-broker check --mint
   ```

## Use

```bash
# One sandbox, after one approval. The target is an SSH destination or a host of your SSH config.
munito-broker grant start --profile dev --target my-sandbox --for 8h

# All sandboxes, after one approval. Then attach each sandbox with no prompt.
munito-broker grant start --profile dev --all --for 24h
munito-broker attach --target another-sandbox

munito-broker grant list
munito-broker grant revoke g_abcd1234
munito-broker audit
```

The broker starts in the background at the first command. A command in a terminal asks you there. A command with no
terminal, such as a step of an ADE, shows a dialog on macOS, or zenity on Linux.

In the sandbox:

```bash
git push                                                    # the credential helper asks the broker
munito-broker-client exec --github-env GH_TOKEN -- gh pr list
munito-broker-client exec --secret OPENAI_API_KEY -- python eval.py
claude mcp add --transport http linear http://127.0.0.1:8719/linear
munito-broker-client status
```

## What it does not protect

- While a grant is open, each process in the sandbox can use its rights. SSH agent forwarding has the same limit.
- An agent that a prompt injection steers can misuse the rights inside a grant. Keep profiles narrow, and use prompts
  for destructive tools.
- The provider of a sandbox controls the VM, and can read its memory.

## Not built yet

- The macOS app, with Touch ID approvals and a list of open grants in the menu bar.
- Munito Gateway, the hosted mode for each service, on your own server or deployed on Munito in one step.
- Approvals on a phone, through Munito Gateway.
- Transports other than SSH.

## License

Apache 2.0. See [LICENSE](LICENSE).
