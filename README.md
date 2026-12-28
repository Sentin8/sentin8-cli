# Sentin8:CLI - Unified Operator CLI
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](../LICENSE)
[![Docs](https://img.shields.io/badge/docs/read-3aa757.svg)](https://sentin8.dev/docs/services/cli)
[![Website](https://img.shields.io/badge/website-sentin8.dev-1a73e8.svg)](https://sentin8.dev)

> A **starter** - builds and boots before any service (RS §2.5). The
> CLI links no service binary (invariant); it owns the platform
> bootstrap plane (`migrations/platform.sql`) and the enrollment +
> captain control paths.

## 1. Summary

`sentin8-cli` is the operator's single entry point for platform
management: device-flow operator sign-in, database bootstrap
(roles/schemas/grants - `db bootstrap`), vertical enrollment
(composable per-repo registration - `vertical init` / `vertical
enroll` / `vertical unenroll`), and captain fleet control (`captain
start/stop/status/upgrade-instance`).

## 2. Motivation

- **One authority for bootstrap.** Roles, schemas, and grants are
  provisioned exactly once, from the repo that owns them - never by a
  service at boot.
- **Composable enrollment.** Each repo ships one
  `service-registration.json` + `catalog.json`; the CLI merges any mix
  of repo directories and legacy aggregate files into the same
  registry tables (RS §6).
- **Declarative everything.** Schedules, admin scopes, policies,
  relations, event triggers - all read from
  `--print-registration --section=…` and provisioned idempotently
  (SDD §2.4 schedules included).

## 3. Architecture & High-Level Design

```mermaid
graph TD
    OP[Operator] --> CLI[sentin8-cli]
    CLI -- device flow --> AUTH[Sentin8:Auth]
    CLI -- db bootstrap --> PG[(Platform DB<br/>roles/schemas/grants)]
    CLI -- vertical init/enroll --> VDB[(Vertical DBs)]
    CLI -- schedules upsert --> CRON[cron.schedules]
    CLI -- captain ctl --> CAPT[Sentin8:Captain]
    REG[--print-registration sections] --> CLI
```

## 4. Key Commands

`sentin8-cli ai chat` opens or resumes the multi-turn Command conversation.
`ai plan`, `ai approve`, `ai apply`, `ai step`, `ai resume`, `ai verify`,
`ai operation`, `ai export`, and `ai promote` cover explicit workflow actions.
`sentin8-cli discover --env <uuid>` lists registered operations for the
environment bound to the signed-in session. The JSON output identifies that
target even when there are no operations. It makes no changes.

```bash
sentin8-cli db bootstrap              # platform roles + schemas + grants
                                      # (refuses when already initialized; run
                                      # automatically by enroll/cold-boot when
                                      # the database is virgin - DESIGN §4.9a)
sentin8-cli vertical init <repo>      # per-repo SQL application
sentin8-cli vertical enroll <repo>…   # registry rows + catalog + schedules
                                      # (bootstraps first when needed)
sentin8-cli captain start             # spawn the fleet (via captain;
                                      # provision-on-boot converges enrollment)
sentin8-cli captain start <types>     # ensure specific types (one comma-joined
                                      # list; split+canonicalized - DESIGN §4.1)
```

Local development reset flow (pure infra reset - `scripts/dev-destroy.sh`,
`SENTIN8_DEV=1` guarded, never shipped):

```bash
make stop                             # graceful fleet stop
SENTIN8_DEV=1 sentin8-cli/scripts/dev-destroy.sh   # infra down -v + TLS seed + up
make enroll                           # bootstrap-if-needed + enroll (idempotent)
make start                            # provision-on-boot + fleet up
```

Each step is individually re-runnable: a failed step is retried by running
the same command again, never by starting over.

## 5. Notes

Enrollment checks explicitly declared environment operation contracts in
owner OpenAPI documents. The check does not execute an operation.

The CLI library validates JSON tenant environment blueprints, checks draft
revisions, and compares requested service flags against a supplied snapshot.
These operations do not resolve a tenant or call an owner service.

Every target host the CLI dials derives from `SENTIN8_DOMAIN` (the fleet's
own `.env`): `auth`, `sys`, and `func` base URLs are built from the SDK
platform domain, and the registry-declared services are built from their
`subdomain` row. An explicit `SENTIN8_SENTIN8_AUTH_URL` (or `config set
sentin8_auth_url <url>`) overrides it, but a stored URL outside the
configured fleet domain is ignored - a config pin left by an earlier
domain switch can never route an operator to a previous fleet.

`migrations/platform.sql` lives here - the cluster-wide role and
platform-schema definitions the whole tree depends on. See `DESIGN.md`
for the enrollment pipeline and the SDD §2.4 schedules provisioning;
`BUSINESS.md` for the operator capability list.

---

**Architecture & Design:** sentin8:cli and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
