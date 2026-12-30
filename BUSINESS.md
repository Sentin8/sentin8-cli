# Sentin8:CLI - Business Requirements & Functionality

> Audience: product owners, business analysts, and anyone evaluating what
> Sentin8:CLI **does for the business**. For architecture read `README.md`;
> for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

`sentin8-cli` is the operator's **single entry point for platform
lifecycle**: it bootstraps a fresh database into a running platform
(roles, schemas, grants), enrolls every service and app at runtime
(composable registration), controls the fleet through Sentin8:Captain,
and answers operator questions (status, machines, autoscaler, secrets).
The business value it delivers:

- **One authority for bootstrap.** The platform database is initialized
  exactly once, from the repo that owns the SQL - never by a service at
  boot. The bootstrap window (pre-identity) is explicit and closed.
- **A signed-in operator, not shared credentials.** Device-flow sign-in
  gives every operator a personal identity; every post-bootstrap action
  is authorized as that identity - no shared admin passwords.
- **Composable enrollment.** Every service repo self-describes its
  registration surface; the CLI merges any mix of repo directories into
  the same registry tables - verticals onboard without platform code
  changes. Enrollment never reports success without provisioning: a
  service whose binary is built but cannot describe itself aborts the run
  and names the defect, while a service that is simply not built on the
  host keeps its declared definition and says so.
- **Fleet control through the supervisor.** Start, stop, upgrade, place,
  status, and autoscaler approval all go through Sentin8:Captain - never
  process kills.

## 2. Business Scope (What the Service Provides)

| Area | Capabilities |
|---|---|
| Platform bootstrap (`db bootstrap`) | Platform SQL (roles, schemas, grants, RLS helpers, OAuth role seeding) applied ONCE; refuses on an initialized platform; also DB listing seeds |
| Vertical init (`vertical init`) | Per-vertical database + schemas + SQL + RLS from per-repo `sql/` directories |
| Vertical enrollment (`vertical enroll` / `unenroll`) | Composable per-repo registration: services, admin scopes, declarative policies, relations, **schedules**, M2M workload grants, error codes, consent providers, app store listings, captain catalog entries, Valkey ACL keys |
| Fleet control (`captain …`) | Fleet start/stop/restart; per-instance restart/stop/start/rolling-upgrade (multi-key parallel); status tables with version+build |
| **Fleet placement (`captain place`)** | Operator hand-placement of a service onto a named machine; the target's placement gate answers with a refusal reason on violation |
| Autoscaler operations (`captain autoscaler*`) | Machine provisioning state (profile, backend, fleet size, leader), pending provision/deprovision requests, approve/reject |
| Declarative service commands (`sentin8 <svc> …`) | Commands resolved from the registry - every enrolled service's command surface is call-table-driven, no CLI rebuild |
| Secrets (`secrets …`) | Secret-reference management (set/list/reveal by reference - values never in logs) |
| Operator identity (`auth`/sign-in) | Device-flow sign-in (PKCE), token persistence + refresh |

### What the CLI does NOT own (business boundary)

| Out of scope | Owner |
|---|---|
| Service business logic | each service (the CLI calls owner APIs) |
| Registry/policy table semantics | the owning services (the CLI writes rows, never re-defines them) |
| Process supervision | Sentin8:Captain (the CLI instructs, never kills) |
| Destructive resets | no shipped command - dev reset is the guarded repo script |
| Machine-provisioning internals | OpenTofu modules + provider credentials |

## 3. Business Capabilities

Enrollment rejects incomplete or misattributed environment operation
declarations. An ordinary documented endpoint is not automatically eligible
for tenant configuration or AI drafting.

The AI command group lets a signed-in operator chat, review, approve, apply,
recover, verify, export, promote, and invoke explicitly exposed operations in
Sentin8:Command. The discovery command lists operation summaries without performing them.
Results for a different environment are rejected.

| Capability | Business rule |
|---|---|
| Two bootstrap states | The platform is either uninitialized (superuser DSN works) or initialized (every CLI action requires the signed-in operator); `db bootstrap` refuses to run twice - a reset is a development-only, guarded operation |
| Guarded dev reset (infra only) | The guarded repo script brings the infra down, removes the volumes (fresh PostgreSQL + Valkey), re-seeds the TLS material, and brings the infra back up - nothing else: no databases are dropped by hand, no bootstrap, no enroll, no fleet start. The next `make enroll` / `make start` bootstraps the platform database automatically when needed (bootstrap-if-needed), so `make stop` → reset → `make enroll` → `make start` works out of the box and every step is individually re-runnable |
| One-time initialization | Platform SQL is applied as one converged unit (idempotent DO-blocks) - a re-run after a database-only restore heals drift instead of failing the fleet |
| Bootstrap-if-needed | Enrolling and cold-booting automatically initialize the platform database first when it is empty (scout-gated) - the operator never runs `db bootstrap` by hand after a reset, and a bootstrapped platform makes the gate a no-op |
| Composable enrollment | Each repo ships one `service-registration.json` + `catalog.json`; enroll merges fragments per vertical; re-running enroll converges to the same rows (idempotent) |
| Operator-chain convergence | Enroll gives the platform operator every runtime-registered service-admin scope by upserting those roles into the SYSTEM realm and nesting them under the platform-admin role - no tenant role is widened |
| Enrollment fails fast | A service is either provisioned or the run stops with a message naming it. Only one skip is legitimate - the binary is not built on this host - and that skip is reported with the expected build location while the service keeps its declared definition. An unbuilt binary is never confused with one that cannot answer |
| Order-independent enrollment | Enrolling any set of services in any order converges completely: migrations apply in a retry loop (a service whose migration needs a sibling's table waits one round), registration rows land after all schemas exist, and a genuinely broken migration fails loudly naming the service - never a silent partial enroll |
| Runtime command surfaces | Service subcommands live in the registry's call table - adding a command to a service needs no CLI release |
| Fleet status truth | Instance tables report version + build hash from the registry - an operator always sees WHICH binary is live |
| Placement-aware control | Restart/stop/upgrade/place all respect and surface placement rules; a refused placement states its reason |
| Approval-gated scaling | Machine provisioning executes only on an operator's approve (in the `manual` profile) or a deliberately configured backend/profile |
| Secret references | The CLI manages references - it never stores provider tokens, keys, or passwords in command history or logs |

## 4. Business Events (Outbound)

The CLI emits no events; it WRITES registry rows (which the owning
services surface as events) and calls APIs. Inbound: command responses,
SSE/HTTP status streams from captain (upgrade/startup/shutdown progress).

## 5. Business Rules & Invariants

1. **`db bootstrap` runs once**; every later action needs the signed-in
   operator.
2. **No destructive command ships** - recovery from a bad bootstrap is
   the guarded dev script, never a CLI path.
3. **Every enrollment upsert is idempotent** - re-running enroll is the
   repair path, not an error.
4. **The CLI links no service binary** - service surfaces are pulled
   from registration output (starters never link services).
5. **Operator identity is personal** (device flow); shared credentials
   exist only in the pre-identity bootstrap window.
6. **Fleet mutations route through captain** - never direct process
   manipulation.
7. **Secrets stay by-reference** - values never enter command output.
8. **Enrollment closes the operator chain** - every service-admin role the
   enrollment catalog names is resolvable by the platform operator after
   enroll, while tenant roles never gain operator or service-admin
   authority they were not provisioned with.

## 6. Target-User Roles & Use Cases

| Persona | What they do with Sentin8:CLI |
|---|---|
| Platform operator (first boot) | `db bootstrap` → `vertical init` → `vertical enroll` → `captain start` |
| Platform operator (steady state) | `captain status`, rolling `upgrade-instance`, autoscaler approval, `captain place` |
| Vertical engineers | Enroll their service repo; init its database; iterate without platform changes |
| Dev/test operators | `make fleet-up` paths in the group Makefiles drive this CLI |
| Support/diagnosis | Read fleet tables, machine summaries, pending queues |

## 7. KPIs / Success Criteria

- **Time-to-platform**: a fresh environment reaches a signed-in operator
  with an enrolled fleet in one guided command chain.
- **Zero ambiguity**: every CLI action either converges idempotently or
  fails with the authoritative reason - no half-applied states.
- **No credential leakage**: no secret appears in output, history, or
  logs.
- **Operational safety**: all destructive intent is unexpressible in the
  shipped tool; all fleet mutations traverse the supervisor.

## 8. Dependencies & Reliance on Other Services

| The business relies on… | For |
|---|---|
| PostgreSQL (superuser DSN) | The pre-identity bootstrap window; vertical `init` |
| Sentin8:Auth | Device-flow operator identity; M2M token minting for API calls |
| Sentin8:Captain | Fleet control + status surfaces (UDS/HTTP) |
| Owner services' APIs | Enrollment targets (`vertical enroll` upserts) and registry-declared commands |
| The SDK plane | Shared config/registration types - linked, never service binaries |

## 9. Acceptance Criteria

1. A fresh database: `db bootstrap` initializes platform + roles; running
   it again is refused with a clear message.
2. `vertical enroll <repo>` for a new service adds its registry rows,
   schedules, catalog entry, and Valkey keys; running it twice changes
   nothing.
3. `captain start` brings the fleet Active (health-gated tiers);
   `captain status` shows version + build per instance.
4. `captain upgrade-instance KEY` performs a zero-downtime swap and
   reports phase progress.
5. `captain place --ip=<machine> <svc>` places the service on that
   machine, or reports the placement-gate refusal verbatim.
6. Registry-declared service subcommands work without a CLI rebuild.
7. All identity-requiring commands fail closed without a signed-in
   operator.
8. Pointing the CLI at a fleet is one decision - `SENTIN8_DOMAIN` - and
   no stored or compiled value can silently send it to a different one.

## 10. Open Business Questions

Tenant environment blueprint validation is a library capability only. It
does not provide an operator workflow to plan, approve, or apply a change.
Leaving a service flag unspecified is distinct from requesting a disable.
Comparing requested flags against a snapshot reports only changes; unknown
current state is an error rather than a proposed toggle.
Checking a draft revision cannot switch environments or silently drop accepted
configuration. The library check does not constitute chat, approval, or apply.

- Packaged-install (deb) enrollment flows land with the packaged-install rollout.
- Remote-machine enrollment convenience (drive a fresh machine's enroll
  from anywhere) may follow the fleet E2E story .

---

**Architecture & Design:** sentin8:cli and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
