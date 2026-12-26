# Security

## Report a problem

Report a vulnerability in private, with the **Report a vulnerability** button on the Security tab of this
repository. Do not open a public issue for it. The maintainers read each report.

## The model

Munikey keeps your credentials on your machine, and gives an agent in a remote sandbox only the rights of a
profile, for a limited time, after one approval.

### What it protects

- **No root credential leaves your machine** in the tunnel and lease modes: not a private key of a GitHub App, not a
  refresh token of an MCP server.
- **A credential that enters a sandbox is short and narrow** where the service allows it. A GitHub token carries only
  the repositories and permissions of the profile, and GitHub ends it after one hour. GitHub finds a repository by
  its name only, so Munikey refuses a profile that names a repository of another account. Munikey also revokes a
  token that holds a repository that the profile does not name.
- **A grant ends**: at its end time, when you revoke it, or when its sandbox detaches. Munikey then revokes each
  lease that it gave, where the service can revoke it, and the client daemon drops each credential of the grant.
- **No token is written to a disk in the sandbox.** The client daemon keeps each token and lease in its memory.
- **Another user of the sandbox cannot use a grant.** The egress proxy and the MCP endpoint listen on TCP ports, so
  each asks for a password that only the sandbox user can read. `munikey-client mcp NAME` and the other commands
  reach the daemon through a socket that only the sandbox user can open.
- **The egress proxy trusts no one by default.** Only a process with the variables of `munikey-client env` trusts its
  CA, and Munikey never changes the trust store of the system. The proxy opens only the connections to the hosts of
  the rules, and checks each host with the system roots.
- **The channel is end-to-end encrypted.** Each attachment has its own pair of certificates, and each side accepts
  only the certificate of the other. An SSH server that ends SSH at its edge sees only encrypted bytes.
- **The audit trail stays on your machine**, and holds no credential.

### What it does not protect

- **Each process in a sandbox can use the rights of an open grant.** All processes in a sandbox usually run as root.
  SSH agent forwarding has the same limit.
- **An agent that a prompt injection steers can misuse the rights inside a grant.** Keep profiles narrow, and make
  destructive tools ask.
- **The provider of a sandbox controls the VM**, and can read its memory.
- **A static credential, once given to a command, can be copied.** Munikey marks static credentials as weaker. In
  lease mode, the client daemon keeps each API key until the grant ends, and a copy outlives the grant.
- **An MCP lease carries all the rights of your sign-in.** It is the access token that Munikey uses, and the client in
  the sandbox applies the filter of tools. A process that reads the memory of the daemon can skip the filter. Use
  tunnel mode for a server whose filter must hold.
- **The sandbox user can read what the client daemon holds**: the credentials of the grant in its memory, and the
  key of the CA of the egress proxy in `~/.munikey`. Root can too. Egress keeps a credential out of the agent's
  environment and transcripts, not out of reach of that user.
- **A process of your own account can reach the control socket of Munikey**, as it can read your files. The approval
  with Touch ID proves that you are there. It is not a wall against software that already runs as you.

## The supply chain of this repository

- **The app has no dependency outside the SDK of Apple.** The Go code has one module outside its standard library.
- **Each tool is pinned** in `mise.toml`, and mise verifies its checksum.
- **Each action is pinned to a full commit**, and each workflow reads the tree and nothing else. Only the release
  workflow can sign provenance attestations.
- **A new release of a dependency waits seven days**, in Dependabot and in the pins, except a patch of the Go
  toolchain.
- **Each check runs locally and in CI with the same command**: the tests, `govulncheck`, `go mod verify`, gitleaks,
  actionlint and zizmor.
- **Each commit to `main` is signed**, and it comes through a pull request whose checks pass.
- **A release is signed and notarized.** The app and the macOS binaries carry the Developer ID of the project, with
  the hardened runtime and a timestamp, and Apple notarizes them. Until the environment `release` of the repository
  holds the certificate and the notary key, the maintainer builds and signs each release on a Mac, so the release has
  no build attestation. The notes of each release say how it was built. With those secrets, the release workflow
  signs, notarizes and attests in CI, in a keychain that each run makes and deletes. Each version tag makes a release;
  a build with no Developer ID is a pre-release, and it never replaces the files of a signed release. Check a download
  with `shasum -a 256 -c SHA256SUMS`, a release from CI with `gh attestation verify FILE --repo munitoai/munikey`, and
  the app with `spctl --assess -vv Munikey.app`.
