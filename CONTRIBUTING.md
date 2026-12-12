# Contributing

## Set up

```bash
mise install        # every tool, at its pinned version
mise run setup      # the git hook that runs the checks of the files that you commit
```

The app needs macOS 14 or later, and Swift 6. The Command Line Tools are enough: Xcode is not needed.

## Check

```bash
mise run check      # every check over the whole tree: what CI runs
mise run test       # the Go tests, and the tests of the app on macOS
mise run build:app  # dist/Munito Broker.app, with an ad-hoc signature
```

Each check is a hook in `.pre-commit-config.yaml` that calls a task in `mise.toml`. Add a check as one hook and one
task, so it runs the same way here and in CI.

## Rules

- **Add no dependency without a reason that the pull request states.** The app uses only the SDK of Apple, and the
  Go code uses one module outside its standard library. A dependency is code that each user runs with access to
  their credentials.
- **No credential in the tree, in any form**, not even an expired one. The tests make their keys when they run.
- **A change to `main` comes through a pull request**, with signed commits and passing checks.
- **The audit trail and the logs never hold a credential.** A test checks the audit trail for this.
