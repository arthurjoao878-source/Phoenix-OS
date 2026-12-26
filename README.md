# Phoenix OS

Phoenix OS is an experimental orchestration foundation for Python 3.12+ with an optional local administrative dashboard.
Version `0.41.0` implements forty-one accepted specifications:

- **RFC-0001 — Phoenix Kernel:** asynchronous request lifecycle, routing, authorization,
  confirmation, cancellation, deadlines, safe errors, and lifecycle events.
- **RFC-0002 — Event Bus:** immutable events, deterministic asynchronous delivery, priorities,
  one-shot and wildcard subscriptions, failure isolation, and explicit shutdown.
- **RFC-0003 — Capability Registry:** immutable capability contracts, trusted contexts,
  permissions, confirmation, deadlines, safe provider execution, discovery, and Kernel adapters.
- **RFC-0004 — Phoenix Runtime:** deterministic component startup, rollback, request draining,
  reverse shutdown, lifecycle states, deadlines, and context management.
- **RFC-0005 — Configuration System:** typed immutable configuration, ordered sources, provenance,
  explicit secrets, dependency composition, and Runtime assembly.
- **RFC-0006 — Observability and Diagnostics:** structured logs and metrics, asynchronous spans,
  deterministic sinks, recursive redaction, Event Bus observation, and Runtime ownership.
- **RFC-0007 — State Store and Persistence:** typed namespaced keys, safe JSON serialization,
  optimistic versions, TTL, serializable transactions, snapshots, and named-store lifecycle.
- **RFC-0008 — Plugin System and Adapter SDK:** immutable manifests, semantic compatibility,
  dependency ordering, least-authority exports, allowlisted discovery, rollback, and Runtime lifecycle.
- **RFC-0009 — Policy Engine and Security Context:** immutable identities, declarative rules,
  default-deny decisions, confirmation, explanations, and subsystem enforcement adapters.
- **RFC-0010 — Identity, Authentication and Sessions:** redacted credentials, trusted provider
  adapters, opaque bearer sessions, hashed persistence, expiry, revocation, and context propagation.
- **RFC-0011 — Secrets Vault and Key Management:** versioned secret references, authenticated
  policy enforcement, bounded leases, rotation, revocation, and external cryptographic boundaries.
- **RFC-0012 — Audit Ledger and Security Journal:** immutable redacted security facts, canonical
  hash chaining, optional external signatures, policy-protected inspection, and Event Bus journaling.
- **RFC-0013 — Durable Audit Storage and Recovery:** SQLite WAL persistence, atomic append
  transactions, append-only SQL guards, schema validation, and verify-before-resume recovery.
- **RFC-0014 — Audit Retention, Rotation and Archival:** canonical NDJSON segments, deterministic
  compression, chained manifests, verification, and confirmed prefix-only retention.
- **RFC-0015 — Durable Jobs and Workflow Scheduling:** capability-only jobs, deterministic schedules,
  lease fencing, retries, dead-letter state, State Store recovery, and Runtime-owned bounded workers.
- **RFC-0016 — Durable Workflow Graphs and Orchestration:** immutable DAG definitions, deterministic
  fan-out/fan-in planning, durable job-backed steps, restart recovery, failure propagation, and
  Runtime-owned reconciliation.
- **RFC-0017 — Dashboard Control Plane and Read-Only API:** allowlisted snapshots, authenticated
  loopback HTTP, paginated operational views, bounded event streaming, packaged static assets, and
  Runtime-owned dashboard lifecycle.
- **RFC-0018 — Dashboard Operations and Safe Command API:** exact action permissions, bounded
  idempotency, origin-bound CSRF, one-time destructive confirmations, safe command handlers, audited
  fixed POST routes, and Dashboard operation controls.

- **RFC-0019 — Durable Command Journal and Recovery:** payload-free State Store persistence,
  restart-safe idempotency, interrupted-command reconciliation, bounded history, and terminal-only
  retention.
- **RFC-0020 — Local Operator Identity and Role-Based Access Control:** identified local operators,
  deterministic Viewer/Operator/Maintainer roles, protected credential digests, temporary sessions,
  generic login failures, bounded throttling, operator management, and exact journal attribution.
- **RFC-0021 — Durable Operator Sessions and Step-Up Authentication:** restart-safe rotating sessions,
  absolute and idle expiry, HttpOnly cookies, session-bound CSRF, recent step-up proofs, safe history,
  bounded retention, and Runtime-owned recovery.
- **RFC-0022 — Secure Remote Control Plane and TLS:** opt-in native TLS, optional mutual TLS,
  exact public-origin binding, trusted-proxy client identity, explicit CIDR allowlists, bounded
  remote admission, protected address audit, and Runtime-owned listener health.
- **RFC-0023 — Service Accounts and Scoped API Tokens:** durable machine identities,
  one-time opaque credentials, exact scopes and resources, expiration, rotation, revocation,
  replay protection, transport restrictions, protected audit, Dashboard administration, and
  Runtime-owned lifecycle management.
- **RFC-0024 — Durable Signed Webhooks and Event Subscriptions:** reviewed event disclosure,
  canonical durable envelopes, versioned HMAC signing, fail-closed egress and SSRF controls,
  bounded retry and redrive, safe human and machine administration, and Runtime-owned lifecycle.
- **RFC-0025 — Secure Inbound Event Gateway and External Event Sources:** authenticated,
  replay-resistant, schema-allowlisted, durably accepted external events, bounded publication,
  exact ingress routes, safe administration, and Runtime-owned lifecycle.
- **RFC-0026 — Secure Model Providers and Inference Runtime:** provider-neutral,
  policy-controlled, secret-safe, bounded complete and streamed model inference,
  cancellation, endpoint security, redacted observability, separated
  administration, and Runtime-owned lifecycle.
- **RFC-0027 — Secure Agent Loop and Tool Calling Runtime:** opt-in bounded
  model/tool orchestration, server-owned strict tool registration, independent
  run/model/tool authorization, exact single-use approvals, untrusted result
  isolation, content-free observability, and Runtime-owned lifecycle.
- **RFC-0028 — Durable Agent Runs, Checkpoints, and Controlled Resumption:** opt-in
  restart-resumable agent execution with canonical chained checkpoints, fenced
  leases, fresh authority on recovery, explicit indeterminate reconciliation,
  metadata-only persistence by default, bounded retention, and Runtime-owned lifecycle.
- **RFC-0029 — Secure Multi-Agent Coordination and Delegation:** opt-in
  registered-agent delegation with exact independent authority, Phoenix-owned
  lineage, monotonic root budgets, bounded child lifecycle, untrusted results,
  durable child identity, and fail-closed restart recovery.
- **RFC-0030 — Secure Agent Memory and Context Retrieval:** opt-in persistent
  run/agent/principal memory with exact independent authorization, explicit bounded
  writes and provenance, authoritative retention/tombstones, deterministic retrieval,
  untrusted context assembly, optional semantic indexing, and Runtime-owned recovery.
- **RFC-0031 — Secure Agent Workspaces and Artifact Handling:** opt-in bounded
  run/agent/principal artifact workspaces with exact independent authorization,
  Phoenix-owned logical paths, authoritative versioned storage, explicit transfers,
  untrusted artifact context, fail-closed recovery, and Runtime-owned lifecycle.
- **RFC-0032 - Secure Host Automation and Desktop Control:** opt-in bounded
  OS-neutral host contracts with a reviewed Windows adapter, fresh exact `host.*`
  authority, server-owned application profiles, opaque process/window identities,
  stale-safe focus/close, text-only clipboard boundaries, and Runtime-owned lifecycle.
- **RFC-0033 - Effective Authority and Capability Non-Amplification:** closed-world
  canonical protected-operation inventory, structural principal/session/agent/run
  binding, current-authority freshness, exact intent/resource binding, composition
  non-amplification, and separately authorized redacted point-in-time diagnostics.
- **RFC-0034 - Secure Network Egress and Controlled HTTP Operations:** opt-in
  server-owned egress profiles, exact generation-bound operations, DNS/IP admission,
  literal destination pinning, verified TLS, independent fresh `network.http.request`
  authority, bounded one-shot HTTP exchange, controlled tool composition, and
  content-free Runtime-owned lifecycle and inspection.
- **RFC-0035 - Secure Browser Automation and Controlled Web Interaction:** opt-in
  server-owned browser profiles and navigation targets, exact stale-safe opaque
  session/page/revision/element identities, independent fresh exact browser-action authority,
  bounded top-level destination admission, zero-effect preparation and final commit
  revalidation, controlled tool composition, and content-free Runtime lifecycle.
- **RFC-0036 - Secure Integrated Agent Execution and End-to-End Orchestration:** opt-in
  Phoenix-owned task-level orchestration bound to immutable task digests and exact
  server-owned integrated profiles, advisory planning without authority, exact local/bridge
  tool bindings, conservative provenance/data-flow admission, safe durable recovery, and
  content-free Runtime observation and administration.
- **RFC-0037 - Durable Runs, Recovery, and Reliability Hardening:** deterministic
  crash/failure evidence over RFC-0028/RFC-0036 durability, exact ambiguous-write re-read,
  fenced takeover/concurrent recovery, no-replay indeterminate effects, fresh live recovery
  authority, monotonic deadlines/budgets/cancellation, stale-restore protection, bounded
  recovery loops, and content-free reliability diagnostics.
- **RFC-0038 - Secure Real-Model Provider Execution and Integrated Agent Dogfood:**
  reviewed real-model execution through RFC-0026/RFC-0027, explicit local provider/model
  binding, fail-closed structured real agent turns, narrow real-task dogfood profiles,
  content-free provider failure/restart evidence, no automatic cloud fallback, no
  transparent replay of uncertain attempts, and provider-neutral network-free CI.
- **RFC-0039 - Usable Real-Task Operation and Controlled Workspace Mutation:**
  official config/doctor/task operation, explicit development checkout
  roots, bounded workspace list/read, controlled `workspace.patch`, trusted diff and exact
  approval binding, final stale-safe commit revalidation, content-free operator results,
  and separately invoked official-wheel real-provider dogfood.
- **RFC-0040 - Governed External Executor and Approved Application Launch:**
  one configured program opened from a normal task after a typed approval of that exact file,
  a closed signed protocol with one external executor, and separate answers for opened,
  not opened, and not known.
- **RFC-0041 - Approved Window Close with Preview and Exact Target:**
  one exact open window of a listed program asked to close from a normal task, after a typed
  approval of that window, and separate answers for closed, hidden, still open, not asked, and
  not known.

The core intentionally contains no AI model, remote database driver, external vector database,
concrete tool, concrete identity provider, password database, cloud vault, cryptographic key, job
queue broker, audit signature provider, remote audit archive, telemetry vendor, hosted control-plane
service, implicit remote exposure, or implicit operating-system automation. RFC-0032 adds an explicit
opt-in host-automation boundary with OS-neutral public contracts and a reviewed Windows adapter; it
does not add generic shell, keyboard/mouse, force-kill, elevation, or arbitrary executable authority.
RFC-0035 adds explicit opt-in browser-automation mediation but does not bundle a production browser
engine or expose arbitrary URL, selector, coordinate, script, executable, proxy, cookie, credential,
or host-path control.
RFC-0036 adds explicit opt-in task-level integrated orchestration but does not add a second
agent loop, workflow engine, capability registry, policy engine, downstream authority, provenance
declassification primitive, or generic ambient access to memory, workspace, host, network, or browser.
RFC-0037 hardens RFC-0028/RFC-0036 crash and recovery behavior without adding a second durable
state machine, checkpoint format, authority model, transparent external-effect retry path, or
production chaos-control surface.
RFC-0040 opens only programs listed by the operator, through a companion that is not part of the
package. It adds no program search, argument, shell, elevation, or remembered approval.
RFC-0041 asks a window to close like its own X button. It ends no process, answers no question of a
program, and gives no window title to the model.
The standard-library SQLite adapter is a local reference implementation; stronger storage remains behind
the State Store and Audit Store protocols. Other integrations belong behind capability providers,
lifecycle components, named services, sinks, allowlisted plugins, and external adapters.
The plugin system is an authority boundary for SDK contributions, not a sandbox for hostile code.

## Install for development

```bash
python -m pip install -e ".[dev]"
```

## Validate

```bash
ruff check .
ruff format --check .
mypy
pytest
```

On Windows:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\check.ps1
```

## Webhook release gate

RFC-0024 adds a named release gate for the security-sensitive webhook boundary:

```bash
python scripts/check_webhook_release.py
```

The gate reruns the selected compatibility, signing, SSRF, recovery, management,
and replay suites; builds and inspects wheel and sdist artifacts; rebuilds a
wheel from the sdist; and installs both wheels in offline isolated environments
before importing and exercising the packaged webhook surface.

## Inbound event release gate

RFC-0025 adds a named gate for the external ingress, authentication, replay,
admission, persistence, publication, administration, and Runtime boundaries:

```bash
python scripts/check_inbound_release.py
```

The gate reruns the selected inbound regression and security suites; validates
wheel and sdist metadata, paths, modules, Control Plane integrations, Dashboard
assets, migration guidance, and ADRs; rebuilds a wheel from the sdist; and
installs both wheels in isolated offline environments before exercising the
packaged inbound and administration surfaces without source-tree imports.

## Inference release gate

RFC-0026 adds a named gate for provider/model contracts, exact authorization,
credential leasing, endpoint security, limits, complete and streaming
execution, cancellation, administration, compatibility, and packaging:

```bash
python scripts/check_inference_release.py
```

The gate reruns the selected inference regression and security suites; validates
wheel and sdist metadata, paths, all inference modules, Control Plane and
Dashboard integrations, migration guidance, and ADRs; rebuilds a wheel from the
sdist; and installs both wheels in isolated offline environments before
exercising the packaged deterministic provider, exact action/resource,
configuration, complete and streaming execution, endpoint, credential, and
administration surfaces without source-tree imports.

## Agent release gate

RFC-0027 adds a named gate for strict tools and codecs, independent run/model/tool
authorization, exact approvals, finite agent execution, cancellation, shutdown,
content-free observation, compatibility, and packaging:

```bash
python scripts/check_agent_release.py
```

The gate reruns the selected agent regression and security suites; validates
wheel and sdist metadata, paths, all agent modules, Runtime integration,
migration guidance, threat review, and ADRs; rebuilds a wheel from the sdist;
and installs both wheels in isolated offline environments before exercising a
packaged deterministic final run and strict tool cycle without source-tree
imports.


## Durable-agent release gate

RFC-0028 adds a named release gate for restart-resumable durable agent execution:

```bash
python scripts/check_durable_agent_release.py
```

The gate reruns the durable-agent regression and security suites; validates the
migration guide, ADRs, threat review, RFC, package metadata, and every shipped
`durable_*.py` module; rejects unsafe archive paths and sensitive file types;
rebuilds a wheel from the validated sdist; and installs both wheel forms with
`--no-deps --no-index` in isolated offline environments.

The packaged smoke runs with isolated Python mode, without source-tree imports,
and exercises canonical metadata-only checkpoints, a chained append, stale
lease/fencing rejection, and the exact `agent.resume` and `agent.reconcile`
action/resource surface. The gate derives the package version from
`pyproject.toml`, so the implementation slices can remain on v0.27.0 until the
final v0.28.0 release slice.

## Multi-agent release gate

RFC-0029 adds a named gate for delegation authority, lineage, root budgets,
child lifecycle, durable recovery, migration, security review, and packaging:

```bash
python scripts/check_multi_agent_release.py
```

The gate reruns all `test_agent_coordination*.py` regressions plus RFC-0029
migration, ADR, threat-review, and release suites; validates package metadata,
all shipped `coordination*.py` modules, archive paths, and sensitive-file
exclusions; rebuilds a wheel from the validated sdist; and installs both wheel
forms with `--no-deps --no-index` in isolated environments before exercising
exact `agent.delegate` authority and durable delegation identity without
source-tree imports.

## Agent-memory release gate

RFC-0030 adds a named gate for exact memory authority, scope isolation, retention,
retrieval, untrusted context, semantic indexing, recovery, migration, security
review, and packaging:

```bash
python scripts/check_agent_memory_release.py
```

The gate reruns all `test_agent_memory*.py` regressions plus RFC-0030 release
metadata; validates package metadata, all shipped `memory_*.py` modules, archive
paths, sensitive-file exclusions, migration guidance, ADRs, and threat review;
rebuilds a wheel from the validated sdist; and installs both wheel forms with
`--no-deps --no-index` in isolated environments before exercising packaged exact
scope/resources, authoritative memory, deterministic retrieval, and deletion
without source-tree imports.

## Agent-workspace release gate

RFC-0031 adds a named gate for exact workspace authority, host confinement,
authoritative mutation, transfer boundaries, untrusted artifact context, recovery,
bounded lifecycle, migration, security review, and packaging:

```bash
python scripts/check_agent_workspace_release.py
```

The gate reruns all `test_agent_workspace*.py` regressions plus the RFC-0031
executable specification; validates package metadata, all shipped `workspace_*.py`
modules, archive paths, sensitive-file exclusions, migration guidance, ADRs, and
threat review; rebuilds a wheel from the validated sdist; and installs both wheel
forms with `--no-deps --no-index` in isolated environments.

The packaged smoke runs with isolated Python mode and without source-tree imports.
It exercises exact workspace actions/resources, logical-path traversal rejection,
and authoritative write/read/update/delete behavior. The gate derives the current
package version from `pyproject.toml` and validates the v0.31.0 release-candidate
metadata before final RFC acceptance, tag, artifacts, and checksums.

## Host-automation release gate

RFC-0032 adds a named source-tree gate for exact host authority, bounded Windows
adapter behavior, agent-tool integration, stale-safe effects, clipboard boundaries,
Runtime lifecycle, migration, security review, and ADR coverage:

```bash
python scripts/check_host_automation_release.py
```

The gate reruns every `test_host_automation*.py` regression plus the RFC-0032
executable specification and validates the required host-automation source modules
and release-hardening files.

Gate 4 originally sealed this as a source-tree-only named gate. Gate 6 extends the
same command with package-boundary validation: it builds one wheel and one sdist from the
current `pyproject.toml` metadata, validates archive paths, metadata, required
host-automation package files and release-hardening documents, rebuilds a wheel from the
validated sdist, and installs both wheel forms with `--no-deps --no-index` into isolated
virtual environments. The packaged smoke uses `DeterministicHostAutomationAdapter`, so it
does not perform native desktop effects.

Gate 6 was sealed after the reviewed package-validation run and exact-SHA CI built and
validated the wheel and sdist, rebuilt a wheel from the validated sdist, installed both
wheel forms with `--no-deps --no-index`, and passed isolated deterministic
host-automation smoke validation.

Gate 7 now sets the package metadata to `0.32.0` and adds
`docs/releases/v0.32.0.md`. The same named gate derives the current version from
`pyproject.toml`, requires the v0.32.0 release-candidate specification and release notes
in the package boundary, and keeps real Windows effects manual. Final RFC acceptance,
tag, artifacts, and checksums remain the publication gate.

## Effective-authority release gate

RFC-0033 adds a named gate for structural subject binding, current authority
freshness, exact intent/resource binding, capability non-amplification,
confused-deputy resistance, closed-world operation inventory, redacted
inspect/explain diagnostics, control-plane integration, and packaging:

```bash
python scripts/check_authority_release.py
```

The gate reruns every `test_authority*.py` regression plus the RFC-0033 and
v0.33.0 release specifications; validates the exact reviewed authority package
and control-plane integration; inspects wheel and sdist metadata and paths;
rebuilds a wheel from the validated sdist; and installs both wheel forms with
`--no-deps --no-index` in isolated environments.

The packaged smoke uses only deterministic authority contracts and the
closed-world catalog. It performs no network request, policy mutation, durable
mutation, host effect, or reuse of diagnostic output as authority.

## Network-egress release gate

RFC-0034 adds a named release gate for server-owned profile contracts, DNS/IP/TLS
admission, pinned transport, fresh exact network authority, tool composition,
SSRF/confused-deputy resistance, Runtime lifecycle, content-free observation,
migration, security review, and package boundaries:

```bash
python scripts/check_network_egress_release.py
```

The gate reruns every `test_network_egress*.py` regression plus the RFC-0034,
v0.34.0 release, and relevant agent/authority integration specifications. It
requires the exact reviewed `phoenix_os/network_egress` module set, validates
wheel and sdist metadata and archive paths, rebuilds a wheel from the validated
sdist, and installs both wheel forms with `--no-deps --no-index` in isolated
environments.

The installed-package smoke is deterministic and non-networking. It validates
public network-egress identifiers/contracts and the closed-world
`network.http.request` catalog transition without performing DNS resolution,
opening a socket, sending HTTP bytes, consulting ambient proxies, leasing a
credential, or causing a remote effect.

## Browser-automation release gate

RFC-0035 adds a named release gate for immutable browser profiles/targets,
stale-safe opaque identities, exact browser authority, top-level destination
admission, zero-effect prepare/commit, tool composition, Runtime lifecycle,
content-free observation, migration/ADRs/security review, and package boundaries:

```bash
python scripts/check_browser_automation_release.py
```

The gate reruns every `test_browser_automation*.py` regression plus the RFC-0035
specification. It requires the exact reviewed `phoenix_os/browser_automation`
module set, validates wheel and sdist metadata and archive paths, rebuilds a wheel
from the validated sdist, and installs both wheel forms with `--no-deps --no-index`
in isolated environments.

The installed-package smoke is deterministic and non-networking. It validates
public browser identifiers/contracts and closed-world authority-catalog shape
without DNS resolution, sockets, HTTP exchange, browser-process launch,
navigation, click, fill, page disclosure, credential access, or remote effect.

## Integrated-agent release gate

RFC-0036 adds a named release gate for immutable task/profile binding, advisory
planning without authority, exact local/downstream tool bindings, conservative
provenance and data-flow admission, final `USER_RESULT` disclosure, sequential
effect handling, safe durable recovery, content-free operations, adversarial E2E,
and package boundaries:

```bash
python scripts/check_integrated_agent_release.py
```

The gate reruns the complete `test_integrated_agent_*.py` surface plus the
v0.36.0 release specification, requires the exact reviewed
`phoenix_os/integrated_agent` package, validates the 102-invariant threat review,
runs deterministic external-network-denied E2E, validates wheel/sdist metadata
and archive paths, rebuilds a wheel from the validated sdist, and installs both
wheel forms with `--no-deps --no-index` in isolated environments.

The installed-package smoke validates only bounded integrated contracts,
content-free operational shapes, exact permissions, package identity, and the
reviewed authority catalog. It performs no model/provider call, DNS lookup,
external socket connection, browser navigation, network request, host effect,
memory/workspace mutation, credential access, approval consumption, or remote
effect.

## Reliability release gate

RFC-0037 adds a named network-free gate for durable mutation ambiguity, checkpoint
integrity, fencing/takeover, concurrent recovery, indeterminate effects, live recovery
revalidation, deadline/budget/cancellation continuity, retention/restore safety,
bounded repeated restart, content-free diagnostics, and package boundaries:

```bash
python scripts/check_reliability_release.py
```

The gate runs the reviewed durable/integrated reliability regression surface plus the
v0.37.0 release specification, validates the exact 48-invariant threat review and
release documents, proves the deterministic fault injector is absent from ordinary
production composition, validates wheel/sdist metadata and paths, rebuilds a wheel
from the validated sdist, and installs both wheel forms with `--no-deps --no-index`
in isolated environments.

The installed-package smoke is deterministic and non-networking. It exercises only
the inert no-op reliability seam and ordinary packaged composition; model/tool content,
checkpoint bytes, policy data, or external responses cannot select a fault point.

## Governed-launch release gate

RFC-0040 adds a named network-free gate for the application list, the executor protocol and its process
lifecycle, the launch review, the recorded outcomes, and the complete `phoenix task` command:

```bash
python scripts/check_governed_launch_release.py
```

The gate runs the RFC-0040 tests with an executor written for them, which misbehaves on request. It
checks the 26-invariant threat review and the release documents, validates the wheel and the sdist,
rebuilds a wheel from the sdist, and installs both wheels offline in isolated environments. The
installed smoke confirms that, without configured applications, no executor or application is reported.

The gate opens no program and needs no companion, model, or network. Tests that need Windows are
skipped elsewhere. Opening real programs belongs to the
[operator checklist](docs/rfcs/RFC-0040-operator-checklist.md).

## Window-close release gate

RFC-0041 adds a named network-free gate for the closing list, the reading of windows, version 2 of the
executor protocol, the choice and the review, the recorded outcomes, and the complete `phoenix task`
command:

```bash
python scripts/check_window_close_release.py
```

The gate runs the RFC-0041 tests, checks the 26-invariant threat review and the release documents,
validates the wheel and the sdist, rebuilds a wheel from the sdist, and installs both wheels offline in
isolated environments. The installed smoke confirms that no program can be closed until the operator
lists it, and that the functions that read windows are not loaded.

The gate touches no window of a person and needs no companion, model, or network. Closing real programs
belongs to the [operator checklist](docs/rfcs/RFC-0041-operator-checklist.md).

## Windows host-automation dogfood

Gate 5 is manual and Windows-only because it exercises the interactive desktop through
the real Windows discovery, effect, and clipboard backends. It is deliberately not
invoked from CI, `scripts/check.ps1`, or `scripts/check.sh`.

Before running, close every Notepad window and save any clipboard content you care
about. Then place the fixed non-sensitive baseline on the clipboard and explicitly
confirm the real effects:

```powershell
Set-Clipboard -Value "PHOENIX-RFC0032-DOGFOOD-BASELINE"
python scripts/dogfood_host_automation_windows.py --confirm-real-effects
```

The runner refuses an existing Notepad process or truncated process preflight, launches
only the trusted `System32\notepad.exe` application profile, and sends every dogfood
operation through `HostAutomationService` with `PolicyEngineHostAutomationAuthorizer`.
Focus and close authority are registered only for the exact opaque identities discovered
during that run.

The dogfood performs real process/window discovery, one configured application launch,
one exact window focus, a fixed clipboard write/read plus baseline restoration, and one
graceful application close. Indeterminate effects are not retried, and the runner has no
force-kill or arbitrary executable/command-line escape hatch.

Gate 5 completion was sealed after a reviewed interactive Windows run completed all seven
steps with exit code 0 and left no Notepad process running after the graceful close.

## Release notes

- [Phoenix OS 0.41.0](docs/releases/v0.41.0.md)
- [Phoenix OS 0.40.0](docs/releases/v0.40.0.md)
- [Phoenix OS 0.39.1](docs/releases/v0.39.1.md)
- [Phoenix OS 0.39.0](docs/releases/v0.39.0.md)
- [Phoenix OS 0.38.0](docs/releases/v0.38.0.md)
- [Phoenix OS 0.37.0](docs/releases/v0.37.0.md)
- [Phoenix OS 0.36.0](docs/releases/v0.36.0.md)
- [Phoenix OS 0.35.0](docs/releases/v0.35.0.md)
- [Phoenix OS 0.34.0](docs/releases/v0.34.0.md)
- [Phoenix OS 0.33.0](docs/releases/v0.33.0.md)
- [Phoenix OS 0.32.0](docs/releases/v0.32.0.md)
- [Phoenix OS 0.31.0](docs/releases/v0.31.0.md)
- [Phoenix OS 0.30.0](docs/releases/v0.30.0.md)
- [Phoenix OS 0.29.0](docs/releases/v0.29.0.md)
- [Phoenix OS 0.28.0](docs/releases/v0.28.0.md)
- [Phoenix OS 0.27.0](docs/releases/v0.27.0.md)
- [Phoenix OS 0.26.0](docs/releases/v0.26.0.md)
- [Phoenix OS 0.25.0](docs/releases/v0.25.0.md)
- [Phoenix OS 0.24.0](docs/releases/v0.24.0.md)

The release notes summarize approved window close, governed application launch, durable-recovery reliability, integrated-agent, browser-automation, network-egress, effective-authority, host-automation, agent-workspace, agent-memory, multi-agent, durable-agent, agent, inference, inbound, and webhook behavior,
security boundaries, compatibility, migration, architecture decisions,
validation, and package artifacts.

## Upgrade guidance

The opt-in v0.24.0 durable signed webhook subsystem has a staged migration,
security, persistence, receiver-verification, and rollback guide:

- [Migrate v0.23.0 deployments to v0.24.0 webhooks](docs/migrations/v0.23.0-to-v0.24.0-webhooks.md)

Existing v0.23.0 behavior remains unchanged when webhook configuration is
omitted.

The opt-in v0.25.0 secure inbound event gateway has a staged compatibility,
schema, authentication, persistence, rollout, and rollback guide:

- [Migrate v0.24.0 deployments to v0.25.0 inbound events](docs/migrations/v0.24.0-to-v0.25.0-inbound-events.md)

Existing v0.24.0 behavior remains unchanged when inbound configuration is
omitted.

The opt-in v0.26.0 secure inference subsystem has a staged compatibility,
provider, model, authorization, credential, endpoint, canary, administration,
and rollback guide:

- [Migrate v0.25.0 deployments to v0.26.0 inference](docs/migrations/v0.25.0-to-v0.26.0-inference.md)

Existing v0.25.0 behavior remains unchanged when inference configuration is
omitted.

The opt-in v0.27.0 secure agent subsystem has a staged compatibility, registry,
schema, authorization, approval, limits, canary, observation, and rollback guide:

- [Migrate v0.26.0 deployments to v0.27.0 agent execution](docs/migrations/v0.26.0-to-v0.27.0-agent.md)

Existing v0.26.0 behavior remains unchanged when agent configuration is omitted.
The [RFC-0027 threat-model and security-invariant review](docs/security/RFC-0027-agent-threat-model-review.md)
records the release evidence and residual risks.

The planned opt-in v0.28.0 durable-agent subsystem has staged storage, codec,
metadata-only canary, fencing, recovery, protected-payload, retention, cleanup,
administration, and disable-first rollback guidance:

- [Migrate v0.27.0 deployments to v0.28.0 durable agent runs](docs/migrations/v0.27.0-to-v0.28.0-durable-agent.md)

Existing v0.27.0 behavior remains unchanged when durable-agent configuration is
omitted.

The opt-in v0.29.0 secure multi-agent subsystem has staged registration, exact
delegation policy, bounded root budgets, lineage, cancellation, durable recovery,
content-free observation, and disable-first rollback guidance:

- [Migrate v0.28.0 deployments to v0.29.0 multi-agent coordination](docs/migrations/v0.28.0-to-v0.29.0-multi-agent.md)

Existing v0.28.0 behavior remains unchanged when coordination configuration is
omitted. The [RFC-0029 threat-model and security-invariant review](docs/security/RFC-0029-multi-agent-threat-model-review.md) records the release
evidence and residual risks.

The opt-in v0.30.0 secure agent-memory subsystem has staged exact scopes,
independent memory policy, explicit writes, conservative bounds, isolation,
poisoning resistance, semantic-provider review, restart recovery, safe operations,
and disable-first rollback guidance:

- [Migrate v0.29.0 deployments to v0.30.0 agent memory](docs/migrations/v0.29.0-to-v0.30.0-agent-memory.md)

Existing v0.29.0 behavior remains unchanged when memory configuration is omitted.
The [RFC-0030 agent-memory threat-model and security-invariant review](docs/security/RFC-0030-agent-memory-threat-model-review.md)
records all fifty-four invariants, release evidence, and residual risks.

The opt-in v0.31.0 secure agent-workspace subsystem has staged exact scopes,
logical-path confinement, independent workspace policy, explicit bounded mutation,
authoritative recovery, transfer boundaries, untrusted artifact context,
content-free operations, and disable-first rollback guidance:

- [Migrate v0.30.0 deployments to v0.31.0 agent workspaces](docs/migrations/v0.30.0-to-v0.31.0-agent-workspaces.md)

Existing v0.30.0 behavior remains unchanged when workspace configuration is omitted.
The [RFC-0031 agent-workspace threat-model and security-invariant review](docs/security/RFC-0031-agent-workspace-threat-model-review.md)
records all seventy-one invariants, release-candidate evidence, and residual risks.

The opt-in v0.32.0 secure host-automation subsystem has staged disabled-first rollout,
exact host policy, bounded process/window discovery, server-owned application profiles,
stale-safe focus/close, text-only clipboard controls, manual Windows dogfood, and
disable-first rollback guidance:

- [Migrate v0.31.0 deployments to v0.32.0 secure host automation](docs/migrations/v0.31.0-to-v0.32.0-secure-host-automation.md)

Existing v0.31.0 behavior remains unchanged when host automation is omitted. The
[RFC-0032 host-automation threat-model and security-invariant review](docs/security/RFC-0032-host-automation-threat-model-review.md)
records all fifty-six invariants, release-candidate evidence, and residual risks.

Phoenix OS 0.33.0 adds effective-authority non-amplification across the existing
protected-operation boundaries. The migration preserves existing subsystem
authorizers while requiring structural subject identity, fresh current authority
after untrusted waits, exact approval/intent/resource binding, and closed-world
catalog review:

- [Migrate v0.32.0 deployments to v0.33.0 effective authority](docs/migrations/v0.32.0-to-v0.33.0-effective-authority.md)

Authority inspection remains optional, separately authorized, redacted, and
non-authoritative. The
[RFC-0033 effective-authority threat-model and security-invariant review](docs/security/RFC-0033-effective-authority-threat-model-review.md)
records release-candidate evidence and residual risks.

Phoenix OS 0.34.0 adds an opt-in controlled network-egress boundary. Rollout
starts disabled, creates no profile or grant automatically, preserves independent
webhook/inference authorizers, and requires exact current `network.http.request`
authority for each configured generation-bound operation:

- [Migrate v0.33.0 deployments to v0.34.0 secure network egress](docs/migrations/v0.33.0-to-v0.34.0-secure-network-egress.md)

Remote responses remain untrusted data, redirects and ambient proxies remain
disabled, and tool-mediated requests require both `tool.invoke` and
`network.http.request`. The
[RFC-0034 network-egress threat-model and security-invariant review](docs/security/RFC-0034-secure-network-egress-threat-model-review.md)
maps all forty-five release invariants and residual risks.

Phoenix OS 0.35.0 adds opt-in secure browser automation through immutable
server-owned profiles and navigation targets, opaque stale-safe identities, exact
browser authority, bounded destination admission, and zero-effect preparation
before final effect admission:

- [Migrate v0.34.0 deployments to v0.35.0 secure browser automation](docs/migrations/v0.34.0-to-v0.35.0-secure-browser-automation.md)

Web content and browser state remain untrusted data. Model-originated browser work
retains independent `tool.invoke` plus exact browser action authority, JavaScript
and autonomous browser channels remain disabled, and no production browser engine
is bundled. The
[RFC-0035 browser-automation threat-model and security-invariant review](docs/security/RFC-0035-secure-browser-automation-threat-model-review.md)
maps all fifty release invariants and residual risks.

Phoenix OS 0.36.0 adds opt-in secure integrated agent execution over the existing
agent, inference, memory, workspace, host, network, browser, delegation, and durable
boundaries. Rollout starts disabled and binds each task to one immutable digest plus
one exact server-owned integrated profile generation:

- [Migrate v0.35.0 deployments to v0.36.0 secure integrated agent execution](docs/migrations/v0.35.0-to-v0.36.0-secure-integrated-agent-execution.md)

Task text, planning, model/tool results, downstream content, and persisted orchestration
metadata remain untrusted data. Model-originated protected work retains independent
`tool.invoke` and downstream canonical authority; provenance is conservative, data-flow
routes are server-owned, final output crosses explicit `USER_RESULT` admission, and
indeterminate effects are not replayed automatically. The
[RFC-0036 integrated-agent threat-model and security-invariant review](docs/security/RFC-0036-secure-integrated-agent-execution-threat-model-review.md)
maps all 102 release invariants and residual risks.

Phoenix OS 0.37.0 hardens the existing RFC-0028 durable-run and RFC-0036
integrated durable recovery paths against hostile crash timing, ambiguous persistence
outcomes, stale ownership, repeated restart, live configuration changes, retention
races, and stale backup restoration:

- [Migrate v0.36.0 deployments to v0.37.0 durable recovery reliability hardening](docs/migrations/v0.36.0-to-v0.37.0-durable-recovery-reliability.md)

Persisted checkpoints remain untrusted data and grant no authority. Recovery requires
fresh current authority/configuration/dependency evidence, preserves original deadlines
and consumed budgets, honors cancellation, never transparently replays uncertain
external effects, and fails closed when store freshness cannot be established. The
[RFC-0037 durable-recovery reliability threat-model and invariant review](docs/security/RFC-0037-durable-recovery-reliability-threat-model-review.md)
maps all 48 release invariants, deterministic crash/restart evidence, residual risks,
and package/release boundaries.

Phoenix OS 0.38.0 adds reviewed real-provider execution and serious integrated dogfood while
preserving the existing RFC-0026 inference, RFC-0027 agent, RFC-0028 durable, and downstream
canonical authority boundaries:

- [Migrate v0.37.0 deployments to v0.38.0 real-provider execution and dogfood](docs/migrations/v0.37.0-to-v0.38.0-real-provider-dogfood.md)

A real model gains no authority that a deterministic model did not have.
There is no automatic local-to-cloud fallback. Provider process/model inventory remain operator-controlled,
uncertain external attempts are not transparently replayed, and real-provider canaries remain outside mandatory CI.

Phoenix OS 0.39.0 adds the official real-task operator path and
controlled development-checkout workspace mutation while preserving the existing Phoenix
authority boundaries:

- [Migrate v0.38.0 deployments to v0.39.0 usable real-task operation and controlled workspace mutation](docs/migrations/v0.38.0-to-v0.39.0-usable-real-task-operation-and-controlled-workspace-mutation.md)
- [Review the RFC-0039 threat model and invariants](docs/security/RFC-0039-usable-real-task-operation-threat-model-review.md)

The [real-provider dogfood checklist](docs/rfcs/RFC-0039-real-provider-dogfood-checklist.md) records the
operator evidence for 0.39.0. Ordinary CI remains deterministic and network-free.

Phoenix OS 0.39.1 accepts configured folders in any order and reads names with uppercase letters,
spaces, and accents. Names must match the ones stored on disk exactly:

- [Migrate v0.39.0 deployments to v0.39.1 checkout names and prefix order](docs/migrations/v0.39.0-to-v0.39.1-checkout-names-and-prefix-order.md)

Phoenix OS 0.40.0 lets a task open one program from a fixed list, after a typed approval of that exact
file. Nothing is enabled by the upgrade, and tasks without applications keep their behavior:

- [Migrate v0.39.1 deployments to v0.40.0 governed application launch](docs/migrations/v0.39.1-to-v0.40.0-governed-application-launch.md)
- [Review the RFC-0040 threat model and invariants](docs/security/RFC-0040-governed-application-launch-threat-model-review.md)

Phoenix OS 0.41.0 lets a task ask one exact window of a listed program to close, after a typed approval
of that window. Nothing is enabled by the upgrade, and closing needs a companion that supports it:

- [Migrate v0.40.0 deployments to v0.41.0 approved window close](docs/migrations/v0.40.0-to-v0.41.0-approved-window-close.md)
- [Review the RFC-0041 threat model and invariants](docs/security/RFC-0041-approved-window-close-threat-model-review.md)

## Architecture decisions

Accepted architectural decisions are indexed in
[`docs/adrs/README.md`](docs/adrs/README.md). The RFC-0024 webhook records cover
serializer allowlisting, canonical durable envelopes, versioned signing keys,
fail-closed egress, bounded retry and redrive, and opt-in Runtime ownership.
The RFC-0025 inbound records cover reviewed schemas and normalization,
per-source authentication and durable replay, shared exact ingress routing,
durable acceptance with at-least-once publication, and separated Runtime
ownership and administration. The RFC-0026 inference records cover
provider-neutral contracts and reviewed registration, exact invocation
authorization and untrusted output, exact credential leases and fail-closed
endpoints, bounded streaming and cancellation without transparent retry, and
opt-in Runtime ownership with separated administration. The RFC-0027 agent
records cover server-owned strict tool registration, independent run/model/tool
authorization and exact approvals, bounded serial execution without transparent
retry, untrusted result isolation with content-free observability, and opt-in
Runtime ownership with bounded lifecycle cleanup.
The RFC-0028 durable-agent records cover untrusted chained checkpoints, fenced
conditional mutation, controlled recovery with explicit indeterminate
reconciliation, opt-in protected payloads with content-free operations, and
opt-in Runtime-owned durability with bounded retention and administration.
The [RFC-0028 durable-agent threat-model and security-invariant review](docs/security/RFC-0028-durable-agent-threat-model-review.md)
records release evidence, residual risks, and the mapping of all forty-five security invariants.
The RFC-0029 coordination records cover delegation-without-authority, monotonic
root-budget reservation, Phoenix-owned lineage with stable child identity, and
Runtime-owned bounded lifecycle with fail-closed recovery. The [RFC-0029 multi-agent threat-model and security-invariant review](docs/security/RFC-0029-multi-agent-threat-model-review.md) records all forty-five
coordination invariants and release evidence.
The RFC-0030 agent-memory records cover memory-without-authority, Phoenix-owned
exact scopes without implicit sharing, authoritative source records with derived
indexes, and finite retention with Runtime-owned bounded lifecycle. The
[RFC-0030 agent-memory threat-model and security-invariant review](docs/security/RFC-0030-agent-memory-threat-model-review.md)
records all fifty-four memory invariants and release evidence.

The RFC-0031 agent-workspace records cover files-without-authority, Phoenix-owned
logical paths with host confinement, authoritative workspace records behind
provider-neutral backing, and explicit independently authorized import/export. The
[RFC-0031 agent-workspace threat-model and security-invariant review](docs/security/RFC-0031-agent-workspace-threat-model-review.md)
records all seventy-one workspace invariants and release-candidate evidence.

The RFC-0032 host-automation records cover host-state-as-data with fresh effect
authority, server-owned configured application profiles, opaque Phoenix process/window
identities, and immediate UI TOCTOU revalidation. The
[RFC-0032 host-automation threat-model and security-invariant review](docs/security/RFC-0032-host-automation-threat-model-review.md)
records all fifty-six host-automation invariants and release-candidate evidence.

RFC-0033 adds no new general-purpose policy engine or transferable grant. It
records the closed-world canonical authority catalog, structural
principal/session/agent/run binding, current-authority freshness, and
non-authoritative inspect/explain surface. The
[RFC-0033 effective-authority threat-model and security-invariant review](docs/security/RFC-0033-effective-authority-threat-model-review.md)
records the composition, confused-deputy, replay, freshness, and diagnostic
release evidence.

RFC-0034 adds a separate canonical network boundary rather than ambient Internet
authority: callers select Phoenix-owned operation IDs, destination policy is
server-owned, DNS/IP admission is pinned before connection, and the protected
send remains dominated by final RFC-0033 freshness plus exact
`network.http.request` authorization. Existing webhook and inference network
paths remain independently authoritative. The
[RFC-0034 network-egress threat-model and security-invariant review](docs/security/RFC-0034-secure-network-egress-threat-model-review.md)
records the SSRF, freshness, credential, transport, composition, lifecycle, and
release evidence.

RFC-0035 treats web content and browser state as data rather than authority.
Profiles, navigation targets, origin policy, opaque session/page/revision/element
identity, and tool bindings remain server-owned. Potentially effectful navigation
and clicks use zero-effect preparation followed by final current-authority and
destination revalidation, with no transparent retry after an indeterminate
effect. The
[RFC-0035 browser-automation threat-model and security-invariant review](docs/security/RFC-0035-secure-browser-automation-threat-model-review.md)
records the stale-identity, SSRF, composition, prepare/commit, lifecycle, and
release evidence.

RFC-0036 treats task content, planning, model/tool/downstream results, and persisted
orchestration state as data rather than authority. Exact task digest/profile binding,
integrated tool bindings, provenance atoms, data-flow routes, result audience, budgets,
and recovery compatibility remain Phoenix-owned. Planning cannot manufacture authority,
model-originated protected work retains independent tool/downstream admission, and
possible external effects are never transparently replayed. The
[RFC-0036 integrated-agent threat-model and security-invariant review](docs/security/RFC-0036-secure-integrated-agent-execution-threat-model-review.md)
records all 102 invariants plus confused-deputy, exfiltration, recovery, observability,
package-boundary, and release evidence.

RFC-0037 hardens the existing RFC-0028 durable-run engine and RFC-0036 integrated
recovery path rather than adding a parallel durable architecture. Unknown writes require
exact authoritative re-read; fencing generation decides ownership; uncertain external
effects remain indeterminate; current authority/configuration/dependency evidence wins
after restart; deadlines/budgets/cancellation remain monotonic; stale restore ambiguity
pauses recovery; and fault injection remains a bounded test-only seam. No new ADR was
required by S7 because the final hardening introduced no new durable state machine,
authority boundary, or independent persistence model. The
[RFC-0037 durable-recovery reliability threat-model and invariant review](docs/security/RFC-0037-durable-recovery-reliability-threat-model-review.md)
records all 48 invariants plus mutation, fencing, replay, live-revalidation,
retention/restore, repeated-restart, package-boundary, and release evidence.

## Local dashboard example

```powershell
python .\examples\control_plane_dashboard.py
```

Open the printed loopback URL and enter the bootstrap Maintainer credential. The Dashboard exchanges
it for a durable rotating session carried only in a host-only `HttpOnly`, `SameSite=Strict` cookie and
does not retain the long-lived credential. Packaged HTML,
CSS, JavaScript, and SVG assets load without external scripts or fonts. Read responses use explicit
serializers that omit credential digests, session tokens, job arguments, workflow inputs and outputs,
plugin metadata, audit bodies, Event Bus payloads, and secrets.

When the authenticated principal has exact command permissions, the Dashboard can create safe
capability-backed jobs, cancel jobs or workflows, and retry eligible dead-letter jobs. Browser
commands require an exact loopback origin, a short-lived CSRF token, a fresh idempotency key, and a
one-time confirmation proof for cancellation. The session bearer is never exposed to JavaScript or browser storage. A separate session-bound CSRF
value rotates with the cookie, and reviewed high-risk mutations require recent step-up authentication.
Maintainers can create, update, disable, reactivate, rotate, and revoke local operators;
creation and rotation display a new long-lived credential exactly once.

`RuntimeAssembler` owns the operator registry, temporary access service, command journal, event
stream, command API, and HTTP server when it receives `control_plane_operator_token`. It selects a
State Store-backed registry when a default State Store exists and otherwise uses a bounded in-memory
registry. Static routes are public because they contain no operational data; every operational route
requires a temporary operator session. Legacy `AdminTokenAuthenticator` remains available as a
mutually exclusive compatibility mode. Read permission alone never grants a command action.


## Optional secure remote dashboard

Remote exposure remains disabled unless an explicit `ControlPlaneNetworkPolicy` is supplied to
`RuntimeAssembler`. The policy must use a fixed port and, for remote mode, an HTTPS public origin,
native TLS, Secure cookies, explicit client networks, and durable operator authentication.

```python
from phoenix_os import (
    ControlPlaneExposureMode,
    ControlPlaneNetworkPolicy,
    ControlPlaneTlsMode,
    ControlPlaneTlsPolicy,
)

network = ControlPlaneNetworkPolicy(
    exposure=ControlPlaneExposureMode.REMOTE,
    bind_host="0.0.0.0",
    port=8443,
    public_origin="https://admin.example.com:8443",
    tls=ControlPlaneTlsPolicy(
        mode=ControlPlaneTlsMode.SERVER,
        certificate_file="/etc/phoenix/tls/server.crt",
        private_key_file="/etc/phoenix/tls/server.key",
    ),
    allowed_client_networks=("203.0.113.0/24",),
    secure_cookies=True,
)
```

Proxy headers remain disabled by default. Enabling them requires an explicit trusted-proxy CIDR
and exactly one supported header format. Listener health exposes safe TLS, guard, throttle, and
audit counters without private-key paths, raw client addresses, proxy chains, credentials, or
browser security tokens.
## Durable workflow example

```python
from phoenix_os import WorkflowDefinition, WorkflowStep

definition = WorkflowDefinition(
    "release",
    (
        WorkflowStep("prepare", "release.prepare"),
        WorkflowStep("test", "release.test", dependencies=frozenset({"prepare"})),
        WorkflowStep("publish", "release.publish", dependencies=frozenset({"test"})),
    ),
)
workflow = await orchestrator.start(definition)
```

Workflow definitions are validated directed acyclic graphs. Independent steps fan out in declaration
order, dependent steps wait at fan-in barriers, and every runnable step becomes a durable Phoenix
job. `StateWorkflowRepository` persists definitions and execution state; `WorkflowWorker` reconciles
non-terminal instances under Runtime ownership without storing Python callables or shell commands.

## Durable jobs example

```python
from datetime import UTC, datetime

from phoenix_os import JobSchedule, JobSpec

job = await scheduler.schedule(
    JobSpec(
        capability="report.generate",
        schedule=JobSchedule(datetime.now(UTC)),
        arguments={"report_id": "daily"},
    )
)
runs = await scheduler.run_due()
```

Jobs store capability names rather than Python callables or shell commands. `InMemoryJobRepository` is
process-local; `StateJobRepository` persists versioned records through `StateStore`. Lease fencing
rejects stale completion, but capability providers still need idempotency for external side effects.
`JobWorker` supplies an explicit bounded Runtime lifecycle loop while `run_due()` remains directly
testable.

## Audit example

```python
from phoenix_os import AuditCategory, AuditLedger, AuditQuery

await audit.record_security(
    "policy.evaluated",
    category=AuditCategory.AUTHORIZATION,
    action="secret.read",
    resource="secret:production/database-password",
    context=security_context,
)
records = await audit.read(AuditQuery(limit=100), security_context)
verification = await audit.verify(security_context)
```

Audit details are redacted before hashing. `InMemoryAuditStore` remains ephemeral. For local durable
recovery, construct `SQLiteAuditStore("var/phoenix/audit.sqlite3")`; it verifies an existing chain
before resuming appends by default. `AuditArchiveManager` exports canonical NDJSON segments, verifies
manifest and record continuity, and requires digest-confirmed retention plans before deletion. An
unsigned SHA-256 chain remains tamper-evident rather than tamper-proof; protected storage and
independent anchoring remain deployment responsibilities.

## Secrets example

```python
from phoenix_os import KeyRef, SecretRef, SecretsManager, SecretValue

manager = SecretsManager(policy=policy)
ref = SecretRef("database-password", "production")
await manager.create(
    ref,
    SecretValue(password),
    security_context,
    protection_key=KeyRef("primary", "external-kms", 1),
)
lease = await manager.lease(ref, security_context)
```

Configuration should contain `SecretRef` values rather than raw credentials. The reference in-memory
store is not encrypted at rest; production encryption and key custody belong to reviewed external
`SecretStore` and `SecretProtector` adapters.

## Identity example

```python
from phoenix_os import (
    AuthenticationCredential,
    AuthenticationManager,
    CallableAuthenticationProvider,
    Identity,
    SecretValue,
)

provider = CallableAuthenticationProvider(authenticate_nova_user)
identity = AuthenticationManager((("nova", provider),))
grant = await identity.authenticate(
    "nova",
    AuthenticationCredential("password", SecretValue(password)),
)
session = await identity.resolve(grant.token)
```

Only a one-way digest is retained by the session repository. Password hashing, OAuth, LDAP, OIDC,
and external token verification belong inside trusted provider adapters.

## Policy example

```python
from phoenix_os import PolicyEffect, PolicyEngine, PolicyRequest, PolicyRule

policy = PolicyEngine((
    PolicyRule(
        "allow-profile",
        PolicyEffect.ALLOW,
        actions=frozenset({"state.read"}),
        resources=frozenset({"state:profile:*"}),
    ),
))
decision = await policy.evaluate(
    PolicyRequest("state.read", "state:profile:arthur"),
)
```

The engine is deny-by-default. Capability, State Store, Plugin, and Runtime adapters keep policy
centralized without coupling the Kernel to the authorization implementation.

## Plugin example

```python
from phoenix_os import HookPlugin, PluginManifest

plugin = HookPlugin(
    PluginManifest("nova.voice", "Nova Voice Adapter", "1.0.0"),
)
```

Plugins are loaded explicitly, validated before setup, and owned by `PluginManager`. See
`examples/plugin_system.py` for capability and service exports.

## State example

```python
from phoenix_os import ABSENT_VERSION, MemoryStateStore, StateKey

store = MemoryStateStore()
profile = StateKey("profile", "arthur", dict)
record = await store.put(
    profile,
    {"level": 1},
    expected_version=ABSENT_VERSION,
)
updated = await store.put(
    profile,
    {"level": 2},
    expected_version=record.version,
)
```

See `examples/` and `docs/` for complete contracts, configuration, dependency composition, Runtime
integration, the local dashboard, durable jobs, Runtime workers, authentication providers, sessions, secret references, leases, key providers, policy rules, security contexts, plugin manifests, dependency resolution, durable audit recovery, state transactions, snapshots, trace context, redaction, and architectural decisions.

## License

MIT — Copyright (c) 2026 Phoenix contributors.
