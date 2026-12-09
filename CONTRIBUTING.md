# Contributing to thesada-app

Short version: read `docs/invariants.md` first. The rules in that file
are load-bearing - every PR has to keep them true.

## Before you open a PR

Claim the issue first. Comment on it and wait for me to assign it to you.
I assign whoever asks first, and I write the scope into the issue when I
do. A PR against an issue that is already assigned to someone else gets
closed however good the code is. Unclaimed bugs are fair game for a
drive-by patch; claimed ones are not. That covers every contributor:
whoever opens the PR has to claim the issue and answer on it, and one that will not hold
a conversation does not get assigned.

`dev` is where work lands and it is the default branch, so branch off
`dev` and target `dev`. `main` is release-only: it moves when a version
ships. If you open against `main` I will just retarget it, no drama.

Workflow runs from a first-time contributor's fork sit at
`action_required` until I approve them. If the checks look like they
never ran, that is why - say so on the PR.

## Local development

```
make run           # build + run, loads .env when present
make test          # go test ./...
make test-integration  # DB-backed tests behind the integration build tag
make lint          # golangci-lint run --build-tags integration ./...
```

Integration tests are fenced behind the `integration` build tag and are
not in `make test`. `make test-integration` starts a throwaway
TimescaleDB through testcontainers (needs Docker), and the CI `coverage`
job runs them. The RLS test can aim at an existing disposable TimescaleDB
instead:

```
THESADA_TEST_DATABASE_URL='postgres://postgres:pw@127.0.0.1:5432/thesada_app?sslmode=disable' \
    go test -tags integration -run TestRLS ./pkg/db/...
```

See `pkg/db/rls_integration_test.go` for the RLS acceptance test and its
database preconditions.

## CI gates

Every PR has to pass six gates before merge. All of them are jobs in
`.github/workflows/ci.yml`.

| Job | What it checks |
|---|---|
| `lint` | The curated linter set in `.golangci.yml` (errcheck, staticcheck, govet, ineffassign, unused, bodyclose, errorlint, misspell, prealloc, unconvert). |
| `pools-app-guard` | No new `pools.App.{Query,Exec,...}` callers outside the grandfathered allowlist. See **Tenant isolation guard** below. |
| `unit` | `make test`, the non-integration lane. |
| `coverage` | 80% statement floor on the security packages (csrf, oauth, pki, authmw) plus `pkg/service/auth.go`, `auth_passkey.go` and `auth_totp.go` gated file by file. Runs `-tags integration`, so it needs Docker for testcontainers. |
| `govulncheck` | Reachable-symbol vuln scan (`golang.org/x/vuln`). |
| `gosec` | HIGH-severity static security findings; full report uploaded as a workflow artifact. |

## Tenant isolation guard

Every read against the application database has to be tenant-scoped.
The contract lives in `pkg/db/tenant.go`:

- `db.WithTenant(ctx, pool, tenantID, fn)` opens a pgx transaction,
  runs `SET LOCAL app.tenant_id = $1`, and hands the tx to `fn`.
  Postgres RLS policies (migration `0016_rls_policies.sql`) read
  `app.tenant_id` and scope rows automatically.
- `db.WithAdminAudit(ctx, pool, ...)` is the explicit cross-tenant
  bypass. Use `pools.Admin` (the `BYPASSRLS` role); every call writes
  an audit row.

Direct `pools.App.{Query,QueryRow,Exec,Begin,SendBatch,CopyFrom,
BeginTx}` calls are forbidden in any file not listed in
`scripts/pools-app-allowlist.txt`. The CI guard
(`scripts/check-pools-app.sh`) is what enforces this.

### Migrating a file off the allowlist

The systematic RLS rollout converts the grandfathered
`pkg/service/*.go` files. The workflow per file:

1. Rewrite each `pools.App.{Query,Exec}` call to flow through
   `db.WithTenant` (or `db.WithAdminAudit` for super-admin-only paths
   - those should already be named `*Any`).
2. Run `make test` - the tx-per-call shape sometimes surfaces missing
   ctx threading or rollback expectations.
3. Delete the file's line from `scripts/pools-app-allowlist.txt`.
4. Re-run `bash scripts/check-pools-app.sh` locally - should still
   pass for the migrated file and fail loudly if you missed a call.

The allowlist is a TODO list, not a permanent exception list.

### Adding a deliberate exception

If a new file genuinely needs the direct pool (a health check, a
migration helper, internal `pkg/db` machinery), add it to
`scripts/pools-app-allowlist.txt` with a comment explaining the
exception in the same PR. The reviewer's job is to push back if the
exception is dodging the contract instead of carving out a
narrow-scope escape hatch.

## Commit messages

- Subject line under ~72 chars, imperative voice.
- Body explains *why*, not *what* - the diff shows the what.

## Licence and sign-off

Contributions are AGPL-3.0-only, same as the rest. No CLA, no document
to sign, no account to make.

What I do ask for is a sign-off: `git commit -s` appends a
`Signed-off-by` line asserting you wrote the patch, or otherwise have
the right to send it under that licence. CI checks every non-merge
commit in the PR for one. If you forget,
`git rebase --signoff origin/dev` fixes the whole branch in one go.
