# The design of Munikey

This record states why Munikey works as it does, and the alternatives that it rejected. Munito accepted it on
2026-12-12, and the addenda at the end record each later change. The [README](../README.md) describes Munikey as it is
today.

## Context

Munikey is an open source credential broker. It keeps the credentials of a person on that person's machine, and it gives
an agent in a remote sandbox only the rights of a named profile, for a limited time, after one approval. It works with
each sandbox provider whose SSH server forwards a remote Unix socket, and with ADEs such as Orca. The main tradeoff: by
default, the agent loses its credentials when the person's machine sleeps. Each service in a profile can choose a short
lease or an always-on gateway instead, and each of these gives up some of the protection.

### Words in this document

- **ADE:** an application that runs coding agents in workspaces, such as Orca. It can give each workspace its own
  remote sandbox.
- **Broker:** the program on the person's machine. It holds the sources, the profiles, the grants and the audit trail.
- **Sandbox client:** the small program in the sandbox. Tools and agents in the sandbox ask it for credentials.
- **Channel:** the connection between the sandbox client and the broker.
- **Source:** where the broker reads the root credential: the macOS Keychain or Infisical.
- **Root credential:** what the broker keeps and never sends: a private key of a GitHub App, an OAuth refresh token, or
  a static API key.
- **Profile:** a named set of rights, such as "Dev": which services, which scopes, and the actions that always need a
  prompt.
- **Grant:** one profile, given to one workspace or sandbox, until one end time, after one approval.
- **Away mode:** what a service in a profile does while the person's machine sleeps: tunnel, lease or hosted.

### The problem

A coding agent in a remote sandbox needs credentials: GitHub to read and push code, Linear and Notion through MCP, a
container registry, a cloud account. Today the person copies tokens into the environment of the sandbox, or stores them
with the provider of the sandbox, as a secret store. In both cases:

- a credential with all the rights of its owner lives where the agent, and each package that it installs, can read it;
- the credential outlives the task, often by months;
- the provider stores it, and each provider needs its own copy;
- nothing records which agent used which right.

SSH already gives the forwards that a broker needs: agent forwarding, and remote forwarding to a Unix socket in the
sandbox. Agent forwarding already keeps SSH keys on the person's machine. It does nothing for tokens, web APIs or MCP.

### Goals and non-goals

Goals:

- The root credentials stay on the person's machine by default.
- One approval starts a grant. Inside the grant, requests that match the profile need no prompt.
- A credential that enters a sandbox ends by itself, and carries only the rights of the profile, where the service
  allows it.
- It works with each sandbox provider that forwards a remote Unix socket over SSH, and with each ADE that can run a
  command when it creates or destroys a workspace.
- Each grant has an audit trail on the person's machine.

Non-goals:

- Protection against the provider of the sandbox. The provider controls the VM and can read its memory.
- Different rights for different processes in one sandbox.
- Replacing the secret store of a sandbox provider, which serves work that runs with nobody at a machine.
- A desktop app for Linux or Windows in the first version. The command-line broker runs there.
- Providers with no SSH in the first version.

### Evidence

- A GitHub App installation token expires after one hour. The request that mints it can limit it to selected
  repositories and to a subset of permissions
  (<https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app>).
- A Linear OAuth access token lasts 24 hours, and its refresh token 30 days. Linear can revoke a token. With the app
  actor, "resources are created as the application", which Linear recommends for agents
  (<https://linear.app/developers/oauth-2-0-authentication>, read 2026-12-12). Its scopes are coarse: read, write,
  create issues, create comments.
- Munito SSH forwards a remote Unix socket since 2026-12-12. A forward from a sandbox in the EU carried about 100 MB/s.
- Some sandbox providers add a stored secret to outgoing requests through a proxy, or keep the real credential out of
  their sandboxes with a gateway. Each of these works only at its own provider, and the provider holds the credential.
- An open protocol from a password manager gives an agent one stored vault item, such as a username, a password and a
  TOTP, after an approval in a terminal, through a relay that both sides must reach at the same time. It mints, narrows
  and leases nothing.

## Decision

### The parts

- **The broker** runs on the person's machine. The first version is a command-line program. A macOS app follows: it
  asks for each approval with Touch ID, and it shows each open grant with its time left and a revoke button.
- **The sandbox client** runs in the sandbox. It answers the credential requests of common tools: git over HTTPS, the
  GitHub CLI, container registries and the cloud CLIs. It can give a credential to one command only. It also serves a
  local MCP endpoint, so an agent reaches Linear or Notion through the broker.
- **The channel** is a Unix socket in the sandbox that SSH remote forwarding connects to the broker. The broker and the
  sandbox client encrypt it from end to end, with keys that belong to the grant. So an SSH server that ends SSH at its
  edge never sees a credential in transit.
- **The library for ADEs** starts a grant for a workspace and ends it. To start, it gets the approval, opens the
  channel, and installs the sandbox client when the sandbox has none. An ADE calls it when it creates, resumes, suspends
  or destroys a workspace. Orca runs these steps through its recipe.

The broker, the sandbox client, the protocol and the library are open source.

### Sources

The first sources are the macOS Keychain and Infisical. Each source holds root credentials, and the broker reads them
only on the person's machine. Other sources can come later behind the same boundary.

### Profiles

A profile names, for each service:

- the scope: repositories and permissions for GitHub, OAuth scopes for Linear, the MCP tools that it allows;
- the identity: the person, or an identity for the agent where the service has one;
- the actions that always need a prompt, such as a push to the default branch or a delete;
- the away mode;
- the longest grant that it allows.

The profiles live on the person's machine, in a form that the person can read and review.

### Grants

- A grant gives one profile to one workspace or sandbox until one end time. One approval starts it.
- Inside the grant, a request that the profile allows needs no prompt. Any other request gets a prompt. While the person
  is away, that request fails.
- A grant ends at its end time, when the person revokes it, or when its workspace ends.
- By default, a grant covers one workspace or sandbox. The person can also give a grant to all sandboxes, as an explicit
  mode with a warning, in the way an agent harness can run with all its permission prompts off. Each new sandbox then
  gets the rights of the profile with no prompt. The broker shows such a grant apart from the others, and records each
  sandbox that uses it.
- The broker records each credential that it mints and each MCP call that it passes, for each grant.

### Three kinds of credential

- **A credential that the broker can mint**, such as a GitHub App token. For each request, the broker mints a token with
  only the rights of the profile, which ends by itself: after one hour for GitHub. This is the preferred kind. A leaked
  token ends soon and covers little.
- **A credential that the broker can refresh**, such as a Linear OAuth token. The refresh token never leaves the
  person's machine.
- **A static credential**, such as an API key. The broker supports it, and marks it as weaker. It gives it to one
  command at a time, and never as a lease, because a copy keeps all its rights until the person changes it at its
  service.

### An identity for the agent

Where a service has one, a profile uses an identity for the agent and not the person's: an installation of a GitHub
App, or the app actor of Linear. The actions of the agent then show as the agent's. An admin of the service can see that
identity and remove it. A leaked token gives the rights of the agent, not those of the person.

### Away modes

Each service in a profile has one of three away modes:

| | Tunnel | Lease | Hosted |
|---|---|---|---|
| While the machine sleeps | the service stops | it works until the lease ends | it works |
| Where the root credential is | the person's machine | the person's machine | the gateway |
| What enters the sandbox | short credentials, or nothing for MCP | one credential, until it ends | short credentials, or nothing for MCP |
| The filter of MCP tools | strong, because it runs outside the sandbox | advisory | strong |

- **Tunnel** is the default.
- **Lease:** when the grant starts, the broker gives the sandbox client one credential that ends by itself. The lease
  ends at the end of the grant, or at the end of the credential, whichever comes first. Today that is at most one hour
  for GitHub and 24 hours for Linear. If the grant ends early, the broker revokes the credential when the machine wakes,
  where the service can revoke it. A static credential is never a lease.
- **Hosted:** a gateway that is always on holds the root credential. Only the person can choose it, for each service.
  The host can use the credential, so this mode is custody, not zero trust.

### The hosted gateway

- The hosted gateway is the same open source program as the broker, on a server that is always on. By default, the
  person runs it on a server of their own.
- A helper in the broker deploys the gateway on Munito in one step: a persistent Munito sandbox that runs the gateway,
  reachable only at its own authenticated address. The broker sends the root credentials to it over its encrypted
  channel, so they never pass through the Munito API or its secret store. Munito, as the provider of that sandbox, can
  still read its memory. The helper says so before it deploys.
- When a gateway is always on, it can also send a prompt to the person's phone while the person is away from the
  machine. The first version refuses such a request instead.

### Security and privacy

What the broker protects:

- No root credential is stored in the sandbox or by its provider, in the tunnel and lease modes.
- A credential that enters the sandbox has only the rights of the profile, and ends by itself where the service allows.
- Each grant ends, and the person can revoke it at any time.
- The audit trail stays on the person's machine.

What it does not protect:

- While a grant is open, each process in the sandbox can use its rights, because all processes run as root. Agent
  forwarding in SSH has the same limit.
- An agent that a prompt injection steers can misuse the rights inside the grant. Narrow profiles and prompts for
  destructive actions limit the damage.
- The provider of the sandbox can read the memory of the VM.
- A static credential, once given, can be copied.

### The project

- The project is Munikey, "just-in-time access for agents", an open source repository of Munito on GitHub. Its
  hosted gateway is Munikey Cloud. The program on the person's machine keeps the role of the broker in this record.
- The license is Apache 2.0.
- The first version uses SSH only. Tailscale, or a connection that the sandbox opens to the broker, can serve providers
  with no SSH later.

## Rejected alternatives

### Credentials in the environment of the sandbox

This is what most people do today, and the secret store of a provider makes it better. It lost because a credential in the
environment has all the rights of its owner, outlives the task, and can be read by each process in the sandbox. It
stays right for work that runs with nobody at a machine.

### A gateway at each provider

Some providers keep a credential out of the sandbox with a proxy or a gateway of their own. It lost because the
provider holds the credential, each provider needs its own copy and its own rules, and it does not follow an agent from
one provider to another.

### Confidential VMs to hide credentials from the provider

A confidential VM would keep the memory of the sandbox from its provider. It lost because most sandboxes cannot run
as confidential VMs today, and the cost of that change is large. The broker gives most of the value without it.

### A prompt for each request

It is the simplest policy. It lost because an agent makes many requests, and people soon approve each prompt without
reading it. A grant asks once, for a scope that the person can read.

### A grant for all sandboxes as the default

One approval for each profile, for all sandboxes, asks least. It lost as the default because each new sandbox,
including one that a steered agent starts, would get the rights for free. It stays an explicit mode that the person
chooses.

### A profile for each agent in one sandbox

It lost because the broker cannot tell processes in one sandbox apart: they all run as root. An agent that needs its
own rights gets its own sandbox, as Orca gives each workspace its own.

### Lease or hosted as the default

Both keep the agent working while the machine sleeps. They lost as the default because a lease puts a credential in the
sandbox, and the hosted mode gives the root credential to the host. Each one stays an explicit choice for each service.

### SSH agent forwarding only

It already works, and it keeps SSH keys on the person's machine. It lost as the whole answer because it covers SSH keys
only, and not tokens, web APIs or MCP.

### Build on an open protocol of a password manager

Such a protocol already gives an agent a credential after the person approves, with end-to-end encryption. It lost as the
base because it gives one stored vault item and nothing narrower or shorter, it needs a relay, and its own open
items are capabilities, purpose metadata and approval without a terminal. Munikey can read a password manager as a
source, and it can later speak such a protocol as the side that holds the credentials, when the protocol is stable.

### A broker only inside Munito

A closed broker that works only with Munito sandboxes is less work. It lost because the value of the broker is that it
follows the person to each provider and each ADE. An open source broker can earn that trust, and Munito can be its best
home.

## Addenda

### 2026-12-12: the name

The project started as Munito Broker, and took the name Munikey the same day, because "broker" reads as a stock
broker or a message broker. The hosted gateway became Munikey Cloud. The decision does not change.

### 2026-12-13: a lease for each service

People expect an agent to keep working while the laptop sleeps, so the profile `dev`, which Munikey makes from the
connected accounts, uses lease mode for each service. A profile in a file keeps tunnel mode by default. An API key can
now be a lease too: the sandbox client keeps it in memory until the grant ends, and a copy of it outlives the grant.
Munikey marks such a key as static and as a lease, and the approval shows both. An MCP lease carries all the rights of
the sign-in, and the client in the sandbox applies the filter of tools while the machine sleeps.
