# Changelog

## [0.41.0] - 2026-12-26

### Added
- `phoenix task` can ask one open window of a listed program to close, after the operator approves that exact window, as specified in RFC-0041. A profile lists the programs in `closable_applications`; the model names only a program. The request is the one of the X button, and nothing is forced.
- With more than one window, the operator types the number of one, within 60 seconds. Phoenix shows its program, title, and start, and waits up to 120 seconds for `CLOSE`.
- Phoenix looks at the window for up to 10 seconds after the request. Closed, hidden, still open, asking something, not asked, and not known are separate results. Every task that may close windows ends with `phoenix: windows closed:`.
- Added the permission `host.window.close`, which `phoenix operator permissions` adds to an existing operator.
- `phoenix doctor` reports a companion that opens programs but cannot close windows as `outdated`.
- `phoenix task recover` also ends a task that stopped after a close request, and never asks the window again.
- Added version 2 of the executor protocol, used only by profiles that close windows, the RFC-0041 threat-model review, operator checklist, and `python scripts/check_window_close_release.py`.

### Security
- Each approval is bound to the number, thread, process, creation time, class, and title of one window, and is used once. The window is checked again by Phoenix and by the executor before the request.
- Windows with more permission than Phoenix, consoles, parts of the Windows desktop, and the window that Phoenix runs in are not asked to close.
- Window titles reach only the operator. They stay out of the model context, the records, and the executor messages.

### Compatibility
- Without `closable_applications`, no window is read, no closing tool exists, and an executor receives the same messages as in 0.40.0. No database schema changed. Earlier versions refuse a configuration with the new field. The network-egress release artifact gate accepts the exact v0.41.0 artifact names; future versions remain rejected.

## [0.40.0] - 2026-12-25

### Added
- `phoenix task` can open one program from a fixed list after the operator approves that exact file, as specified in RFC-0040. A profile lists the names in `applications`; the model chooses only among them. A separate process, configured in `[executors]`, opens the program from one signed order.
- Phoenix shows the program file, its folder, and its SHA-256, and waits up to 120 seconds for `OPEN`. Every task with programs ends with what was opened, was not opened, or is not known.
- `phoenix config digests` shows the current SHA-256 of each configured model, executor, and program.
- `phoenix operator permissions` adds the permissions that the configuration needs to an existing operator, after `GRANT`.
- `phoenix doctor` checks the executor, the programs, the platform, and elevation. It opens nothing.
- `phoenix task recover` also closes an interrupted launch, without ordering it again. `phoenix task status` shows the command and the version that it needs, for an interrupted launch or model call.
- `phoenix task` and `phoenix doctor` say when a configured folder is spelled differently on disk.
- Added the RFC-0040 threat-model review, operator checklist, and `python scripts/check_governed_launch_release.py`.

### Changed
- `phoenix doctor` reports a profile as ready only when a task would accept it, and exits with an error otherwise. The configured model must have `expected_digest`, and `context_paths` is not supported in tasks.
- The file written by `phoenix config init` no longer suggests `context_paths`, and explains how to find the digest of the model.

### Fixed
- An invalid configuration says the table, the field, and the reason. Before, it only said `configuration invalid`.
- A task whose model has no `expected_digest`, or whose profile has `context_paths`, is refused with one sentence before the task text is typed. Before, it ended with a Python error.
- A profile with `allow_workspace_patch = false` works over a workspace with `patch_prefixes`. Before, every task ended with `task authorization rejected`.

### Security
- Each approval is bound to the program, its digest and folder, the executor, and the run, and is used once. Policy and the file are checked again after it. Only an authenticated person bound to the task can give it.
- The executor ends with Phoenix, and a task ends only when every process of the executor was seen to exit.
- Programs, executors, and interpreters inside a registered checkout, or behind a link are refused. Phoenix does not launch while it runs elevated.

### Compatibility
- Without `applications`, no executor starts and no launch tool exists. No database schema changed. Earlier versions refuse a configuration with the new tables. The network-egress release artifact gate accepts the exact v0.40.0 artifact names; future versions remain rejected.

## [0.39.1] - 2026-12-24

### Added
- `workspace.list`, `workspace.read`, and `workspace.patch` accept checkout names with uppercase letters, spaces, and accented Latin letters, such as `README.md`. In the protected resource, each of these characters is written as `:` and two hexadecimal digits per UTF-8 byte. Paths that were already valid keep the same resource.

### Changed
- A checkout path or configured prefix must match the stored name exactly. Before, Windows also accepted another letter case, so one file could be reached through more than one path. A configuration that says `src` for a folder named `Src` must be corrected.

### Fixed
- `read_prefixes` and `patch_prefixes` may be written in any order. In 0.39.0, a list that was not in sorted order ended every task with a configuration error before it began.

### Security
- Version-control metadata, Windows device names, and leftovers of interrupted patches are refused in any letter case. Names with a space at either end, invisible characters, decomposed accents, or letters from other scripts are refused.

### Compatibility
- No configuration field, database schema, or command changed. The network-egress release artifact gate accepts the exact v0.39.1 artifact names; future versions remain rejected.

## [0.39.0] - 2026-12-24

### Added
- Accepted RFC-0039 official config/doctor/task operation and controlled development-checkout workspace mutation.
- Added bounded checkout list/read discovery, controlled `workspace.patch`, trusted diff review, exact approval binding, final commit revalidation, and content-free operator patch results through existing Phoenix authority boundaries.
- Added the separately invoked official-wheel real-provider dogfood checklist, completed by the operator before acceptance.
- Added the opt-in `native_tool_calling` profile setting, which offers the reviewed list/read/patch tools through native Ollama tool calling and translates each answer back into the unchanged strict v1 model-turn envelope.
- `phoenix task run` and `phoenix task resume` now show the completed model answer to the local operator on stderr, terminal-escaped and marked as untrusted; the stdout summary, `task status`, HTTP responses, and durable state remain content-free.
- `workspace.list` and `workspace.read` now answer that a missing, protected, or not admitted target is unavailable, with the readable prefixes, so the model can correct a wrong path within the unchanged run limits. Policy denial, a changed checkout root, exhausted budgets, and `workspace.patch` failures still end the task. The output schemas changed, so runs left unfinished by an earlier build cannot be resumed.

- `phoenix task resume` typed at a terminal now asks for the exact task text again and continues a task that was stopped before a model turn or while a patch waited for `PREPARE` or `APPLY`. The run keeps its identity, spent budget, and original time limit; the model starts again from the task alone, reads the files again, and every patch needs a new review. An interrupted model or tool call, a different text, an ended or expired run, and a run still in use are refused with a fixed reason and no durable change. New operators created by `phoenix operator bootstrap` receive `agent.resume`; existing operators are unchanged.

- The fixed `native_tool_calling` instructions now tell the model to read a named file before it answers about it, and to copy file and folder names exactly as written.
- With `native_tool_calling`, a replacement whose old text is missing from the file or appears more than once no longer ends the task. It becomes a new authorized read of that same file, and the model is told how to choose text that appears once. No patch is proposed, no approval is asked, and every attempt spends the unchanged run limits.
- A task run or resumed at a terminal now ends with the files that Phoenix itself changed, or `none`, on stderr, so a model answer that claims a change can be checked at once. An approved patch whose result was not confirmed is named for a manual check.
- A task run or resumed at a terminal that ends without completing now says why on stderr, with one fixed sentence that never contains task, file, or model text. The recorded status, the stdout summary, `task status`, and durable state are unchanged.

- `phoenix task recover` marks one interrupted model call as having an unknown result. It never resumes or repeats the task.
- The opt-in `read_context_utf8` profile setting gives a read-only profile the text of its configured context files directly.

### Changed
- Runtime shutdown now stops new work, waits for admitted work, and closes dependencies in order. A closure that cannot be confirmed raises `ShutdownUnconfirmedError` instead of being ignored.
- A workspace backing must implement the exclusive `create` operation before a workspace accepts writes.

### Fixed
- Durable and workspace storage stop after a commit or rollback that cannot be confirmed, and check the database structure when it is opened.
- Native tool-calling tasks may now use the whole reviewed two-minute agent model turn; the local transport and inference limits no longer end a slow local model after 60 seconds. Other profiles keep their limits.
- A listing now tells the model when the folder has entries that cannot be shown, so it is not described as empty.
- Applied `workspace.patch` results now carry exact content-free provenance, so an approved and applied patch no longer ends its task as failed.

- The durable lease of a task is now kept current while the operator reviews a patch and across many quick model or tool steps. Before, an approval given more than 30 seconds after the last renewal, or a long run of short steps, ended the task with a state conflict and no change applied. Waiting for `PREPARE` or `APPLY` no longer stops the runtime, and ends unapproved when the shown time runs out.
- An applied `workspace.patch` now counts as a tool call in the durable budget and in `task status`, like list and read already did, and the operator sees its before/after content digests on stderr.
- The hidden `Task:` input now reports how many characters arrived and refuses control characters, so a failed paste is noticed before the model is called.

- A resumed task now continues under the limits admitted for its profile and can offer `workspace.patch` for review. Before, every resume of a standalone task ended with an error.

- The operator now sees the `run_id` before the `PREPARE` question, so a task stopped there can be resumed, and a resumed task releases its lease as soon as it ends.

### Security
- The running Phoenix package, the active virtual environment, and the SQLite files beside the durable database are now protected targets of `phoenix task`. Before, a checkout that contained the running Phoenix could offer its own code for a reviewed patch.
- Added the RFC-0039 threat-model and invariant review.
- The temporary file of a `workspace.patch` is now named after its already durable attempt. `task status` reports that name as `workspace_patch_leftover_name` while the attempt is interrupted, indeterminate, or could not be cleaned up. Phoenix never reuses or removes such a leftover by itself, and checkout list/read/patch treat it as reserved.
- Workspace content and model output remain data, not authority; explicit checkout roots, read/patch prefixes, protected targets, freshness, metadata safety, bounds, approval, cancellation, deadlines, and final revalidation remain authoritative.
- Stale, unobserved, binary, special/reparse, metadata-unsafe, oversized, protected-target, and indeterminate-effect cases fail closed without blind replay.
- Git mutation, arbitrary shell, generic filesystem write, cloud routing, desktop-wide control, and connector expansion remain outside RFC-0039 v0.39 scope.

### Compatibility
- Existing v0.38 provider-neutral behavior remains the default when new configuration is omitted, and package installation alone grants no provider, workspace, tool, or patch authority.
- The network-egress release artifact gate is extended fail-closed to the exact supported v0.39.0 artifact names while future versions remain rejected.
- Ordinary CI remains deterministic and network-free; real-provider dogfood stays separately invoked.
- Acceptance of RFC-0039 does not authorize a tag or publication; both remain separately controlled operations.

## [0.38.0] - 2026-09-03

### Added
- Accepted RFC-0038 secure real-model provider execution and integrated agent dogfood through the existing RFC-0026 inference and RFC-0027 agent boundaries, without a parallel provider authority model or second agent loop.
- Added the reviewed local Ollama provider adapter with explicit immutable provider/model binding, loopback endpoint policy, bounded complete/streaming translation, content-free diagnostics, and optional reviewed model revision/digest validation.
- Added the Phoenix-owned structured real model-turn path with exactly one final result or one tool proposal, fail-closed malformed/multiple/mixed result handling, and unchanged RFC-0027 tool authorization/approval/execution semantics.
- Added narrow development, research, and desktop/integrated dogfood profiles that reuse existing Phoenix capabilities without unrestricted shell, filesystem, HTTP, Git lifecycle, provider-installation, model-management, tag, or release authority.
- Added content-free real-provider dogfood evidence across provider/model disappearance, cancellation, restart/revalidation, deadline/budget continuity, revision drift where available, and no-replay indeterminate external attempts.

### Security
- A real model gains no authority that a deterministic model did not have; provider output, model discovery, browser/network content, workspace/memory content, and durable metadata remain data rather than Phoenix authority.
- There is no automatic local-to-cloud fallback and no transparent retry after provider inference may have started; uncertain external attempts remain controlled/indeterminate rather than silently replayed.
- Ollama process lifecycle and model inventory remain operator-controlled. Phoenix does not automatically install providers, pull/delete models, kill/restart Ollama, or derive runtime authority from ambient proxy, redirect, or credential state.
- Provider-native request options are allowlisted and bounded, and provider-advertised resource capacity cannot amplify the smaller trusted Phoenix context/output limits.
- Mandatory CI remains deterministic and network-free; real/paid/provider canaries remain explicit operational dogfood outside mandatory CI and durable evidence remains content-free.

### Compatibility
- Phoenix OS 0.37.0 behavior remains valid when real-provider/dogfood configuration is omitted: no provider is contacted, no model is installed, no credential is created, no new tool is registered, and no additional authority is granted.
- The provider-neutral package retains no mandatory runtime dependency; provider-specific integration remains an explicit RFC-0026 composition boundary.
- Release validation includes the complete existing quality gate, RFC-0038 deterministic provider/model-turn evidence, RFC-0037 adversarial reliability, the complete real-task dogfood checklist, wheel/sdist validation, isolated offline installation, and provider/model/API-independent package import and normal tests.
- Tagging, final-version publication artifacts/checksums, GitHub Release publication, PR review/merge, and green post-merge `main` CI remain separately controlled operations; acceptance of RFC-0038 does not authorize publication.


## [0.37.0] - 2026-08-30

### Added
- Accepted RFC-0037 durable runs, recovery, and reliability hardening over the existing RFC-0028 durable-run engine and RFC-0036 integrated recovery path, without a second durable state machine, checkpoint format, or authority model.
- Added deterministic Phoenix-owned fault injection, exact committed/not-committed/`COMMIT_OUTCOME_UNKNOWN` durable mutation classification, authoritative re-read after ambiguous writes, and adversarial checkpoint corruption/truncation/substitution/rollback coverage.
- Added exhaustive fencing/takeover/concurrent-recoverer evidence, crash-safe `PREPARED`/`STARTED`/`INDETERMINATE` handling, fresh live recovery revalidation, persistent finite recovery-attempt bounds, and repeated-restart soak coverage.
- Added deadline/budget/cancellation continuity, fenced retention and reconciliation cleanup races, schema-v5 store freshness witness / stale-backup anti-resurrection handling, content-free reliability administration, migration/threat-review evidence, and the dedicated `check_reliability_release.py` gate.

### Security
- Recovery is continuation under fresh evidence, never replay by assumption; a restart cannot increase authority, budget, lifetime, or certainty.
- Persisted checkpoints remain untrusted data: current policy, configuration, dependency identity, approval state, limits, deadline, cancellation, lease/fencing ownership, and reviewed reconciliation evidence remain authoritative after restart.
- Unknown durable write outcomes are resolved by exact authoritative re-read and comparison; local success is not durability proof and local failure is not proof that nothing committed.
- Stale workers cannot mutate after newer fencing takeover, concurrent recoverers cannot both transition current state, and uncertain external effects remain `INDETERMINATE` until sufficient reviewed evidence permits progress.
- Total deadlines and finite budgets never reset across restart, cancellation blocks new protected work, recovery loops are bounded, and stale/ambiguous restore state pauses automatic recovery rather than resurrecting authority.
- Fault injection is test-only, Phoenix-owned, bounded, absent from ordinary production composition, and routine reliability diagnostics remain content-free.

### Compatibility
- Phoenix OS 0.36.0 behavior is preserved when durable execution is omitted; RFC-0028 remains the only durable-run state machine and RFC-0036 continues to reuse it.
- The durable SQLite reference schema advances to version 5 with persistent recovery-attempt bookkeeping and store-freshness evidence; rollback guidance forbids in-place schema downgrade or freshness-evidence rewriting.
- Existing agent, inference, integrated-agent, durable, delegation, memory, workspace, host, authority, network, and browser canonical authorization boundaries remain independently authoritative.
- Release validation includes the full regression suite, all 14 named release gates, the adversarial reliability matrix, full `scripts/check.ps1`, wheel/sdist validation, rebuilt-sdist wheel, isolated offline smoke, canonical final security review, and Python 3.12/3.13 CI.
- Release publication uses annotated Git tag `v0.37.0`, wheel and sdist artifacts, and `SHA256SUMS` only after green post-merge `main` CI and explicit release authorization.


## [0.36.0] - 2026-08-28

### Added
- Accepted RFC-0036 secure integrated agent execution and end-to-end orchestration with immutable task identity/digest, exact server-owned integrated profile generations, advisory bounded planning through `integrated.plan.update`, and no second agent/run/tool authority model.
- Added exact server-owned local-transform/downstream-bridge tool composition across existing memory, workspace, host, network, browser, delegation, and durable boundaries while retaining independent `tool.invoke` and canonical downstream authorization.
- Added conservative exact provenance propagation, finite server-owned cross-subsystem data-flow routes, explicit authenticated `USER_RESULT` admission, bounded task-level budgets/deadlines/cancellation, and sequential no-transparent-retry effect handling.
- Added metadata-only durable projection with fresh recovery revalidation, reviewed context resupply, content-free best-effort observation, separately authorized redacted inspection, migration/ADR/threat-model evidence, deterministic adversarial E2E, and a dedicated integrated-agent package release gate.

### Security
- Planning and content are data, never authority: task/model/tool/browser/network/memory/workspace/clipboard/child/persisted inputs cannot choose or widen profiles, credentials, policy resources, approvals, canonical resources, or downstream authority.
- Every model-originated protected operation retains exact current `tool.invoke` plus its independent downstream canonical authority; plans and checkpoints grant no authority and current configuration/policy/freshness/cancellation/deadline/budget always win.
- Provenance remains a bounded exact conservative union with no v0.36.0 declassification primitive; overflow fails closed, and denied data flow occurs before approval consumption or effect admission.
- Final result release crosses the explicit `USER_RESULT` sink for an authenticated Phoenix-owned audience and exact admitted source scope.
- Potentially effectful integrated work is sequential, never transparently retried after possible effect start, and ambiguous outcomes remain `INDETERMINATE` for RFC-0028 reconciliation.
- Routine observability is content-free; `integrated.agent.health.read` and exact-run `integrated.agent.inspection.read` remain separate, bounded, redacted, and non-authoritative.

### Compatibility
- Phoenix OS 0.35.0 behavior is preserved when integrated-execution configuration is omitted; upgrade creates no integrated task, profile, planner, tool binding, bridge, route, durable projection, observer, permission, approval, credential, worker, or external effect automatically.
- Existing inference, agent, durable, delegation, memory, workspace, host, authority, network, and browser services retain their existing identities, authorizers, freshness rules, limits, approvals, and effect semantics.
- Release validation includes the complete regression suite, all global release gates, the dedicated integrated-agent gate, deterministic network-free adversarial E2E, exact wheel/sdist boundaries, rebuilt-sdist wheel, isolated offline smoke, canonical diff/security review, and Python 3.12/3.13 CI.
- Release publication uses annotated Git tag `v0.36.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.35.0] - 2026-08-26

### Added
- Accepted RFC-0035 secure browser automation and controlled web interaction with immutable server-owned profiles and navigation targets, opaque session/page/revision/element identities, finite exact browser actions, and no generic browser-control surface.
- Controlled top-level navigation and click/form effects use exact allowed origins, bounded DNS/IP admission, finite redirects, zero-effect preparation, and final stale-safe authority revalidation before commit.
- Reviewed agent-tool composition preserves independent `tool.invoke` and exact browser action authority, with server-owned browser tool bindings and confused-deputy/cross-agent regression coverage.
- Optional Runtime ownership, content-free best-effort browser observation, separately authorized `browser.health.read` inspection, migration/ADR/threat-model evidence, and dedicated package-release validation.

### Security
- Web content is data. Browser state is data. Neither manufactures Phoenix authority; browser, tool, network, host, workspace, memory, and model boundaries remain independent.
- Callers and models cannot supply arbitrary URLs, selectors, XPath, coordinates, JavaScript, browser executables, proxies, cookies, credentials, host paths, or authority objects.
- JavaScript, autonomous/background networking, automatic subresources, iframes, popups, downloads, uploads, persistent browser storage, and multiple pages remain outside v0.35.0.
- Final subject/profile/session/page/revision/action/intent/tool/destination/cancellation/deadline state is revalidated after the last attacker-controlled wait, with no new untrusted blocking wait before protected commit.
- Potentially effectful browser operations are never transparently retried after effect start may have occurred; ambiguous outcomes remain `INDETERMINATE`, and page disclosure requires separate fresh `browser.page.read` authority.

### Compatibility
- Phoenix OS 0.34.0 behavior is preserved when browser automation configuration is omitted; upgrade creates no browser profile, engine, process, session, page, cookie, navigation, grant, tool binding, network request, host effect, or workspace transfer automatically.
- No production browser engine is bundled; deployments that add one must satisfy the same zero-effect prepare/commit, destination-admission, JavaScript-disabled, subresource-blocked, stale-identity, and no-retry contracts.
- Existing RFC-0034 controlled HTTP, webhook, inference, host, workspace, memory, and agent paths retain their independent canonical authorizers.
- Release validation includes the full regression suite, dedicated browser automation gate, package-boundary inspection, rebuilt-sdist wheel, isolated offline smoke validation, full canonical diff/security review, and Python 3.12/3.13 CI.
- Release publication uses annotated Git tag `v0.35.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.34.0] - 2026-08-24

### Added
- Accepted RFC-0034 secure network egress and controlled HTTP operations with immutable server-owned profiles, exact generation-bound operations, pinned destination transport, and a canonical `network.http.request` authority boundary.
- Controlled agent-tool composition preserves independent `tool.invoke` and `network.http.request` admission, with dedicated SSRF, DNS-rebinding, stale-profile, credential, cancellation, redirect, and confused-deputy regression coverage.
- Runtime-owned optional lifecycle, content-free network observability and health inspection, v0.33.0-to-v0.34.0 migration guidance, formal forty-five-invariant threat review, and isolated offline package validation.
- Dedicated `check_network_egress_release.py` release gate validates the reviewed network-egress package surface, wheel/sdist boundaries, rebuilt-sdist wheel, and deterministic installed-package smoke behavior without performing a network request.

### Security
- Remote data is data. Network effects require fresh, exact, server-owned authority, and effective authority remains an intersection rather than a union.
- Callers and models select only Phoenix-owned profile and operation identifiers; URL, scheme, host, port, DNS resolver, proxy, TLS policy, redirect policy, credentials, literal destination addresses, and arbitrary headers remain server-owned.
- DNS resolution is bounded, every answer must pass destination policy, connections use admitted literal addresses, ambient proxies are ignored, redirects are not followed, and response data never manufactures follow-on authority.
- Final subject, exact profile/operation, credential lease, cancellation/deadline, network authorization, and pinned-destination state are revalidated after the final attacker-controlled wait before the one-shot HTTP exchange.
- Potentially effectful requests are never transparently retried once request bytes may have started; ambiguous post-send outcomes remain indeterminate.

### Compatibility
- Phoenix OS 0.33.0 behavior is preserved when network-egress configuration is omitted; upgrade creates no profile, grant, credential, request, socket, worker, or remote effect automatically.
- Existing webhook and inference transports and authorizers remain independently authoritative and are not silently migrated through RFC-0034.
- `tool.invoke` does not imply `network.http.request`, network authority does not imply tool/browser/webhook/inference/host/workspace/memory authority, and `network.egress.health.read` remains read-only inspection authority.
- Release validation includes the complete regression suite, dedicated network gate, package-boundary inspection, rebuilt-sdist wheel, isolated offline smoke validation, and exact Python 3.12/3.13 CI.
- Release publication uses annotated Git tag `v0.34.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.33.0] - 2026-08-23

### Added
- Accepted RFC-0033 effective authority and capability non-amplification with a closed-world canonical operation catalog, structural subject/intent contracts, current-session freshness validation, and separately authorized read-only inspect/explain diagnostics.
- Cross-subsystem composition coverage for agent, tool, durable, delegation, memory, workspace, and host paths, plus dedicated subject-binding, adversarial, security-review, RFC, release-gate, and package-release evidence.
- Thin operator authority CLI over the existing durable control-plane HTTP boundary, with redacted point-in-time responses and no reusable authority-bearing output.
- Effective-authority migration guidance, formal threat review, v0.33.0 release metadata, and isolated offline wheel/sdist validation.

### Security
- Effective authority is the intersection of currently valid constraints, never the union of permissions encountered along a composed path.
- Principal/session/agent/run identity, exact approval intent, resource freshness, cancellation, and final canonical admission remain independently binding; data never manufactures authority.
- Confused-deputy and cross-agent authority borrowing paths fail closed, and unknown in-scope protected operations are rejected by the closed-world catalog.
- Attribute-derived session IDs cannot create or preserve session-bound authority; current structural session state is authoritative after untrusted waits.
- Authority inspection/explanation and CLI output are redacted point-in-time observations only and are non-authoritative.

### Compatibility
- Phoenix OS 0.32.0 canonical subsystem authorizers remain authoritative; v0.33.0 adds no second policy engine and no ambient capability grant.
- Existing behavior remains compatible when authority diagnostics are unused; callers with session-backed contexts must preserve structural `session_id` binding.
- Release validation includes the dedicated authority gate, complete regression suite, package-boundary inspection, rebuilt-sdist wheel, and isolated offline smoke validation.
- Release publication uses Git tag `v0.33.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.32.0] - 2026-08-19

### Added
- Accepted RFC-0032 secure host automation and desktop control with OS-neutral public contracts, a reviewed Windows adapter, and exact independent `host.process.list`, `host.window.list`, `host.app.launch`, `host.window.focus`, `host.app.close`, `host.clipboard.write`, and `host.clipboard.read` authority.
- Server-owned configured application profiles, opaque Phoenix process/window identities bound to finite host epochs, bounded content-minimized discovery, and immediate target revalidation for interactive effects.
- Graceful-close-only application control, independently configurable bounded text clipboard read/write, content-free host observation/administration, and Runtime-owned availability/shutdown.
- Host-automation migration guidance, four architecture records, formal fifty-six-invariant threat review, manual real-Windows dogfood, release metadata, and isolated offline wheel/sdist validation.

### Security
- Desktop state is data; host effects require fresh authority. Process/window metadata, titles, clipboard text, model output, tool results, prior enumeration, prior approvals, and adapter state never reconstruct current Phoenix authority.
- Model-originated effects retain independent `tool.invoke` plus exact current `host.*` authorization; one host action never implies another.
- Launch exposes no arbitrary executable, command line, working directory, environment, shell, elevation, keyboard/mouse, force-kill, or generic administrator authority.
- Stale or changed process/window identities fail closed, and admitted external effects are never transparently retried after an indeterminate outcome.
- Clipboard support is bounded Unicode text only; sensitive desktop content and native details remain absent from routine operational telemetry and safe public failures.

### Compatibility
- Phoenix OS 0.31.0 behavior is preserved when host-automation configuration is omitted.
- Upgrade creates no host service, adapter, native handle, enumeration, launch profile, clipboard access, host tool, permission, approval, worker, or desktop effect automatically.
- Windows is the only concrete v0.32.0 adapter; unsupported explicit Windows configuration fails safely, while omission remains a no-op.
- Release publication uses Git tag `v0.32.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.31.0] - 2026-08-14

### Added
- Accepted RFC-0031 secure agent workspaces with Phoenix-owned run/agent/principal scopes and exact independent `workspace.list`, `workspace.read`, `workspace.write`, `workspace.delete`, `workspace.import`, `workspace.export`, and `workspace.admin` authority.
- Canonical bounded logical paths separated from opaque backing keys, with confined local reference backing and fail-closed traversal/link/special-object handling.
- Authoritative versioned/digested artifact records with immutable provenance, bounded count/byte quotas, atomic admission, optimistic mutation, finite retention, tombstones, and restart-safe anti-resurrection semantics.
- Explicit independently authorized bounded import/export adapters plus provenance-preserving untrusted `ArtifactContextBlock` agent integration.
- Agent-workspace migration guidance, four architecture records, formal threat review, release metadata, and isolated offline wheel/sdist validation.

### Security
- Files carry data, never authority; artifact content, names, metadata, provenance, historical approvals, credentials, grants, and policy-like text never reconstruct current authority.
- Logical paths remain Phoenix-owned relative identifiers and cannot select arbitrary native host paths; opaque backing identity remains separate from logical naming.
- Symlink, hardlink, reparse, traversal, FIFO, socket, device, and other special-object escapes fail closed in the local reference backing.
- Deleted, expired, wrong-scope, wrong-version, and digest-mismatched artifacts cannot resurrect through reads, context, transfer continuation, administration, or restart recovery.
- Workspaces expose no generic shell, process, browser, desktop, network, host-filesystem, or operating-system authority.

### Compatibility
- Phoenix OS 0.30.0 behavior is preserved when workspace configuration is omitted.
- Upgrade creates no artifact, workspace store, backing root, worker, transfer, permission, context attachment, host-directory mount, memory conversion, model call, tool call, delegation, or external access automatically.
- Release publication uses Git tag `v0.31.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.30.0] - 2026-08-12

### Added
- Accepted RFC-0030 secure agent memory with Phoenix-owned run/agent/principal scopes and exact independent `memory.search`, `memory.read`, `memory.write`, `memory.delete`, and `memory.admin` authority.
- Explicit bounded records with immutable provenance, optimistic versions, finite retention, expiry, tombstones, and authoritative anti-resurrection semantics.
- Deterministic bounded retrieval, source-record version/digest revalidation, and provenance-preserving untrusted `MemoryContextBlock` agent integration.
- Optional provider-neutral semantic retrieval with candidate-only derived indexes, bounded provider/recovery deadlines, and Runtime-owned cleanup/shutdown.
- Agent-memory migration guidance, four architecture records, formal threat review, release metadata, and isolated offline wheel/sdist validation.

### Security
- Memory informs work, never authority; remembered instructions, historical policy-like text, approvals, credentials, grants, and provenance never reconstruct current authority.
- Memory scope identity is Phoenix-owned, cross-scope substitution fails closed, and agents, principals, runs, parents, and children do not share memory implicitly.
- Normal conversations and hidden reasoning are not captured automatically; writes are explicit and sensitive material remains behind the secrets boundary.
- Stale, deleted, expired, wrong-version, and wrong-digest retrieval candidates are rejected against the authoritative source before disclosure.
- Memory exposes no generic shell, filesystem, network, browser, desktop, or operating-system authority.

### Compatibility
- Phoenix OS 0.29.0 behavior is preserved when memory configuration is omitted.
- Upgrade creates no record, memory store, index, provider call, worker, permission, context injection, model call, tool call, delegation, or external access automatically.
- Release publication uses Git tag `v0.30.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.29.0] - 2026-08-11

### Added
- Accepted RFC-0029 secure multi-agent coordination with reviewed registered-child delegation and exact `agent.delegate` authority.
- Phoenix-owned delegation lineage, stable `DelegationId` child identity, bounded result aggregation, parent cancellation, and finite Runtime lifecycle.
- Monotonic root budget, total-child, fan-out, concurrency, queue, deadline, input/result, and aggregation limits.
- Durable delegation linkage with restart-safe lifetime accounting, exclusive recovery claims, indeterminate running-child reconciliation, and SQLite reference persistence.
- Multi-agent migration guidance, four architecture records, formal threat review, release metadata, and isolated offline wheel/sdist validation.

### Security
- Delegation creates work, never authority; parent permissions, approvals, credentials, model grants, tool grants, and policy decisions are never copied to a child.
- Child admission uses current server-owned registration and current policy, while child results remain untrusted data.
- Completing children does not restore lifetime root budget or child capacity, and restart does not reset those reservations.
- One delegation binds to one child run; unknown running work becomes indeterminate and is never replayed automatically.
- Coordination exposes no generic shell, filesystem, network, browser, desktop, or operating-system authority.

### Compatibility
- Phoenix OS 0.28.0 behavior is preserved when coordination configuration is omitted.
- Upgrade creates no delegation, child, worker, store, permission, approval, credential, model call, tool call, or external access automatically.
- Release publication uses Git tag `v0.29.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.28.0] - 2026-08-10

### Added
- Accepted RFC-0028 durable agent runs, checkpoints, controlled recovery, and the five durable-agent architecture records.
- Canonical chained checkpoints, atomic reference stores, fenced leases, deterministic recovery, and bounded workers.
- Explicit execution-attempt and reconciliation records for indeterminate external work without transparent retry or exactly-once claims.
- Optional protected payload persistence, bounded retention, cleanup, tombstones, content-free observation, safe administration, and Runtime composition.
- Durable-agent migration guidance, threat review, release metadata, and wheel/sdist isolated offline package validation.

### Security
- Durable-agent execution remains disabled unless explicitly configured, and checkpoints remain data rather than authority.
- Resume, model, tool, approval, reconciliation, lease, fencing, and compatibility decisions are revalidated against current state.
- Stale workers cannot mutate after fencing changes; malformed, rolled-back, substituted, unsupported, or non-canonical checkpoints fail closed.
- Indeterminate model or tool attempts are never retried automatically, and Phoenix does not claim exactly-once external side effects.
- Protected payloads are absent by default and, when enabled, remain bounded, authenticated, versioned, retention-limited, and excluded from safe output.

### Compatibility
- Phoenix OS 0.27.0 behavior is preserved when durable-agent configuration is omitted.
- Ordinary RFC-0027 agent execution and RFC-0026 inference remain independently configurable.
- Release publication uses Git tag `v0.28.0`, wheel and sdist artifacts, and `SHA256SUMS`.


## [0.27.0] - 2026-07-29

### Added
- Accepted RFC-0027 and the five secure-agent architecture records.
- Immutable agent, tool proposal, invocation, result, strict schema, limit, and safe error contracts.
- Server-owned reviewed tool registration with exact resource resolvers and deterministic fake adapters.
- Independent `agent.run`, per-turn `model.infer`, and per-call `tool.invoke` authorization.
- Action-bound, actor-bound, short-lived, single-use approval evidence for sensitive effects.
- Deterministic serial agent execution with finite budgets, cancellation, shutdown, and no transparent retry.
- Optional Runtime composition, content-free observability, safe administration, migration, threat review, and isolated package gate.

### Security
- Agent execution remains disabled by default with no implicit tool, permission, approval, run, worker, listener, network, filesystem, shell, or operating-system authority.
- Model output and tool results remain untrusted data; policy resources are resolved only by trusted server-side code after strict validation.
- Approvals are bound to the exact normalized invocation and fail closed after mutation, replay, expiry, denial, cancellation, or consumption.
- Prompts, model responses, raw arguments, tool results, credentials, secret references, approval evidence, endpoint details, and raw exceptions remain absent from safe output.
- Model and tool execution are never retried transparently, and ambiguous external failures are not automatically repeated.

### Compatibility
- Phoenix OS 0.26.0 behavior is preserved when agent configuration is omitted.
- RFC-0026 inference remains independently configurable, and existing principals or service accounts gain no agent or tool authority automatically.


## [0.26.0] - 2026-07-27

### Added
- Accepted RFC-0026 and the five secure-inference architecture records.
- Provider-neutral immutable inference contracts and a reviewed provider/model registry.
- Exact `model.infer` authorization for concrete provider-model resources.
- Exact versioned credential leases and fail-closed hosted or loopback endpoint policy.
- Bounded complete execution, ordered streaming, cancellation, admission, and no-transparent-retry semantics.
- Optional Runtime composition, content-free diagnostics, safe lifecycle events, and bounded shutdown.
- Maintainer Dashboard, scoped machine administration, migration guidance, release notes, and an isolated offline packaging and security gate.

### Security
- Inference remains disabled by default with no implicit provider, model, credential, endpoint, grant, listener, or network authority.
- Model output remains untrusted data and receives no implicit capability, command, job, workflow, plugin, filesystem, shell, network, or operating-system authority.
- Credentials, prompts, responses, endpoint details, streaming frames, and raw provider failures remain excluded from safe output.
- Hosted endpoints require verified HTTPS, complete DNS admission, pinned destinations, disabled redirects and ambient proxies, and finite limits.
- Invocation, human administration, and machine administration require independent exact permissions.

### Compatibility
- Phoenix OS 0.25.0 behavior is preserved when inference configuration is omitted.
- Existing service accounts gain no inference grants, and no provider, model, endpoint, credential, request, or network permission is created automatically.


## [0.25.0] - 2026-07-25

### Added
- Accepted RFC-0025 and the five secure-inbound architecture records.
- Reviewed schema allowlisting and deterministic external-event normalization.
- Per-source versioned HMAC-SHA-256 or RFC-0023 service-account authentication.
- Atomic durable replay, source-event idempotency, accepted events, and stable receipts.
- Exact active-source ingress routes on the shared Control Plane listener.
- Bounded asynchronous publication, recovery, dead letter, and explicit redrive.
- Maintainer Dashboard, scoped machine administration, and Runtime lifecycle ownership.
- Migration guidance, release notes, and an isolated offline packaging and security gate.

### Security
- Inbound events remain disabled by default with no implicit source, route, credential, repository, worker, grant, or network authority.
- Raw request bodies never become unrestricted Event Bus payloads or the persisted trusted contract.
- Authentication modes are mutually exclusive, replay evidence survives restart, and public failures remain generic.
- Disabled and revoked sources have no active route; every request remains bounded by listener, source, and global admission controls.
- Source submission, human administration, and machine administration require independent exact permissions.

### Compatibility
- Phoenix OS 0.24.0 behavior is preserved when inbound configuration is omitted.
- Existing webhooks are not converted, service accounts gain no inbound grants, and no ingress or persistence state is created automatically.


## [0.24.0] - 2026-07-24

### Added
- Accepted RFC-0024 and the five durable-webhook architecture records.
- Reviewed event serializers, canonical envelopes, and stable deduplication.
- Versioned HMAC-SHA-256 signing through exact leased secret references.
- Durable repositories with recovery-safe retry and dead-letter history.
- Bounded dispatch, concurrency, interrupted recovery, and explicit redrive.
- Maintainer Dashboard, scoped service-account routes, and Runtime ownership.
- Migration guidance, release notes, and a wheel, sdist, isolated-install, SSRF, replay, and compatibility gate.

### Security
- Webhooks remain disabled by default with no implicit export or egress authority.
- Every attempt revalidates DNS, rejects DNS rebinding and disallowed addresses, pins the admitted address, and never follows redirects.
- Secrets, signatures, canonical bodies, endpoint paths, raw responses, and internal exceptions remain excluded from safe views.
- Machine administration requires exact scopes, a resource grant, replay protection, and deny-by-default policy.

### Compatibility
- Phoenix OS 0.23.0 behavior is preserved when webhook configuration is omitted.
- Existing subscribers, jobs, credentials, endpoints, and outbound permissions are not converted or created automatically.



## [0.23.0] - 2026-07-21

### Added
- Accepted RFC-0023 and ADR-0046/0047.
- Durable service accounts with active, disabled, revoked, and expired lifecycle states.
- One-time API-token issuance, mandatory expiration, bounded rotation overlap, and revocation.
- Protected digest persistence with strict decoding and corruption detection.
- Exact action scopes, resource restrictions, and deny-by-default Policy Engine integration.
- Optional client-CIDR and mutual-TLS identity binding with replay-resistant request evidence.
- Independent client and account throttling, protected audit facts, and safe health metrics.
- Maintainer routes, Dashboard administration, machine routes, and RuntimeAssembler ownership.


## [0.22.0] - 2026-07-19

### Added
- Accepted RFC-0022 and ADR-0044/0045.
- Opt-in loopback or remote exposure policies with exact public-origin binding.
- Native server TLS, optional mutual TLS, certificate health, and atomic reload.
- Strict Host, Origin, direct-client, trusted-proxy, and client-CIDR validation.
- Per-client connection/request bounds and independent client/operator login throttling.
- Secure HttpOnly cookies, public-origin CSRF, and HTTPS-compatible packaged Dashboard assets.
- HMAC-protected remote address audit facts without raw addresses or proxy chains.
- RuntimeAssembler lifecycle ownership and safe combined listener-health snapshots.


## [0.21.0] - 2026-07-19

### Added
- Accepted RFC-0021 and ADR-0042/0043.
- State Store-backed durable operator sessions with checksum and index corruption detection.
- Absolute/idle expiry, atomic token and CSRF rotation, replay-resistant lineage, and restart recovery.
- Authenticated session history, exact operator/status filters, and terminal-only bounded retention.
- HttpOnly SameSite=Strict Dashboard cookies with no browser-readable session bearer.
- Session-bound rotating CSRF and action-specific recent step-up authentication.
- Dashboard session inspection, individual termination, and global operator-session revocation.
- RuntimeAssembler persistence selection and lifecycle ownership for access, recovery, retention, and HTTP.


## [0.20.0] - 2026-07-19

### Added
- Accepted RFC-0020 and ADR-0040/0041.
- Identified local operators with Viewer, Operator, and Maintainer roles.
- Bounded in-memory and State Store-backed operator registries with protected digest indexes.
- Constant-time authentication, generic failures, rotation, disablement, reactivation, and revocation.
- Temporary expiring sessions, bounded login throttling, logout, and administrative session revocation.
- Strict CSRF-protected operator management HTTP routes and allowlisted serializers.
- Dashboard operator administration and operator-filtered durable command history.
- RuntimeAssembler registry selection, bootstrap maintainer, lifecycle ownership, and exact journal attribution.


## [0.19.0] - 2026-07-19

### Added
- Accepted RFC-0019 and ADR-0038/0039.
- Payload-free versioned command journal contracts and bounded repositories.
- State Store persistence with canonical checksums, strict decoding, and corruption detection.
- Restart-safe journal-backed idempotency and terminal receipts.
- Bounded interrupted-command recovery with deterministic side-effect probes.
- Authenticated paginated command history and allowlisted Dashboard presentation.
- Terminal-only age/count retention with optimistic revision fencing.
- RuntimeAssembler ownership of journal, recovery, retention, history, and HTTP lifecycle.


## [0.18.0] - 2026-07-19

### Added
- Accepted RFC-0018 and ADR-0036/0037.
- Exact per-action Dashboard command permissions and operation availability discovery.
- SHA-256-bound idempotency with safe replay, terminal-only eviction, and deterministic command IDs.
- Origin-bound HMAC CSRF tokens and one-time HMAC confirmation proofs for destructive actions.
- Safe job creation, cancellation, dead-letter retry, and workflow cancellation handlers.
- Bounded authenticated POST transport with strict JSON schemas and command concurrency limits.
- Payload-free command events, Security Journal categorization, and allowlisted receipts.
- Dashboard job creation, cancellation, retry controls, release documentation, and v0.18.0 packaging.

## [0.17.0] - 2026-07-18

### Added
- Accepted RFC-0017 and ADR-0034/0035.
- Versioned allowlisted control-plane snapshots and safe aggregate health.
- SHA-256 administrator-token authentication with constant-time comparison.
- Loopback-only bounded HTTP/1.1 read API with authenticated operational routes.
- Paginated job, workflow, capability, plugin, and audit read models.
- Bounded cursor-based Event Bus long polling with retention gaps and backpressure.
- Packaged dependency-free dashboard assets with strict browser security headers.
- RuntimeAssembler ownership, public API, executable example, migration guidance, and regression tests.

## [0.16.0] - 2026-07-18

### Added
- Accepted RFC-0016 and ADR-0032/0033.
- Immutable workflow definitions, steps, records, statuses, plans, repositories, and worker contracts.
- Deterministic DAG validation, cycle rejection, declaration-ordered topological planning, fan-out, and fan-in.
- In-memory and State Store-backed persistence with optimistic revisions and restart recovery.
- Job-backed orchestration with stable UUIDv5 step jobs, retry reconciliation, failure propagation, and cancellation.
- Runtime-owned workflow reconciliation, safe Event Bus facts, and Audit Ledger workflow categorization.
- Public API, migration guidance, executable example, validation notes, and regression tests.

## [0.15.0] - 2026-07-18

### Added
- Accepted RFC-0015 and ADR-0030/0031.
- Immutable durable-job, schedule, retry, lease, run, worker, repository, and snapshot contracts.
- Capability-only one-time and fixed-interval execution with deterministic bounded ticks.
- Atomic lease fencing, stale-result rejection, retries, cancellation, and dead-letter transitions.
- In-memory and State Store-backed repositories with restart and expired-lease recovery.
- Runtime-owned bounded worker lifecycle, safe Event Bus facts, and Audit Ledger job categorization.
- Public API, migration guidance, executable example, validation notes, and regression tests.

## [0.14.0] - 2026-07-18

### Added
- Accepted RFC-0014 and ADR-0028/0029.
- Canonical UTF-8 NDJSON audit archive segments with deterministic optional gzip.
- Dual payload/artifact SHA-256 digests and chained immutable manifests.
- Exact-range export, bounded rotation, atomic publication, and overwrite refusal.
- Individual archive and complete cross-segment verification with optional seal checks.
- Non-destructive retention plans with age, newest-count, and protected-archive constraints.
- Exact digest confirmation, current-chain validation, stale-plan checks, and prefix-only deletion.
- Audit archival example, migration guidance, validation notes, and regression tests.

## [0.13.0] - 2026-07-18

### Added
- Accepted RFC-0013 and ADR-0026/0027.
- Durable standard-library `SQLiteAuditStore` with WAL and full synchronous commits.
- Atomic append transactions that persist records and chain-head metadata together.
- Versioned schema validation and fail-closed recovery verification before append.
- SQL append-only guards for update, delete, sequence continuity, and previous-digest linkage.
- Persistent bounded audit queries, optional signature recovery, and forensic reads after close.
- Runtime lifecycle recovery integration, durable example, migration guidance, and regression tests.

## [0.12.0] - 2026-07-18

### Added
- Accepted RFC-0012 and ADR-0024/0025.
- Immutable redacted audit events, records, seals, queries, verification reports, and snapshots.
- Deterministic canonical JSON and SHA-256 previous-digest chaining with a fixed genesis digest.
- Optional provider-neutral external signatures through `AuditSigner` and `KeyRef`.
- Append-only `AuditStore` boundary and deterministic `InMemoryAuditStore`.
- Authenticated deny-by-default `audit.read` and `audit.verify` Policy Engine integration.
- Event Bus `SecurityJournal` mapping with category, outcome, severity, correlation, and recursion prevention.
- Safe audit events, logs, metrics, RuntimeAssembler ownership, Nova migration guidance, and example.

## [0.11.0] - 2026-07-18

### Added
- Accepted RFC-0011 and ADR-0022/0023.
- Immutable secret, key-reference, metadata, lease, store, and snapshot contracts.
- Identity-required, deny-by-default `SecretsManager` with Policy Engine integration.
- Immutable version creation, rotation ancestry, exact lookup, latest-active lookup, and revocation.
- Principal-bound bounded leases with expiry, explicit revocation, purge, and secret-revocation invalidation.
- Deterministic process-local `InMemorySecretStore` for tests and ephemeral deployments.
- Provider-neutral `SecretStore` and `SecretProtector` boundaries with explicit `KeyRef` metadata.
- Typed Configuration secret-reference decoder and on-demand lease resolver.
- Event Bus, Observability, and RuntimeAssembler integration without material disclosure.
- Nova 3.x secrets migration guidance and executable example.

## [0.10.0] - 2026-07-18

### Added
- Accepted RFC-0010 and ADR-0020/0021.
- Immutable redacted credential, identity, session, grant, repository, registration, and snapshot contracts.
- Explicit synchronous/asynchronous authentication provider registry with safe rejection and failure handling.
- Opaque high-entropy bearer sessions with persisted SHA-256 digests only.
- Absolute and idle expiry, touch intervals, per-identity limits, revocation, and identity-wide logout.
- In-memory and State Store-backed session repositories.
- Session-derived Security, Capability, and State contexts plus task-local propagation.
- Authenticated Kernel adapter and optional Identity lifecycle ownership in `RuntimeAssembler`.
- Correlated events, logs, metrics, and spans without credential or bearer export.
- Nova 3.x identity migration guidance and executable example.

## [0.9.0] - 2026-07-17

### Added
- Accepted RFC-0009 and ADR-0018/0019.
- Immutable security contexts, policy requests, rules, decisions, registrations, and snapshots.
- Deterministic deny-by-default Policy Engine with explicit priority and restriction precedence.
- Explainable allow, deny, and confirmation outcomes with structured enforcement errors.
- Capability permission and confirmation adapters backed by central policy.
- Policy-protected State Store operations and transactions.
- Policy-protected plugin setup and startup while preserving unconditional cleanup.
- Event Bus and Observability decision signals without exporting permissions, scopes, or request attributes.
- Optional Policy Engine service and lifecycle ownership in `RuntimeAssembler`.
- Nova 3.x security migration guidance and executable example.

## [0.8.0] - 2026-07-17

### Added
- Accepted RFC-0008 and ADR-0016/0017.
- Immutable plugin manifests, semantic versions, version ranges, dependencies, exports, and snapshots.
- Deterministic dependency resolution, lifecycle ordering, startup rollback, and aggregate shutdown.
- Least-authority Plugin SDK for declared capabilities, state stores, and plugin-owned services.
- Explicit host permission approval and exact export-name enforcement.
- Side-effect-free entry-point discovery with explicit allowlisted loading.
- Synchronous/asynchronous `HookPlugin` adapter for Nova 3.x migration.
- Event Bus and Observability lifecycle signals, spans, logs, and metrics.
- Optional Plugin Manager composition and lifecycle ownership in `RuntimeAssembler`.

## [0.7.0] - 2026-07-17

### Fixed
- Parameterized `StateKey[T]` and `StateRecord[T]` construction on Python 3.12 when using frozen slotted dataclasses.

### Added
- Accepted RFC-0007 and ADR-0014/0015.
- Typed namespaced state keys, immutable records, snapshots, contexts, and statistics.
- Deterministic safe JSON codec with explicit `SecretValue` rejection.
- In-memory State Store with optimistic versions, TTL, deterministic listing, and lifecycle hooks.
- Serializable atomic transactions with automatic rollback and competing-writer serialization.
- Replace and merge snapshot restoration with fresh live versions.
- Named State Store Registry with deterministic startup and reverse shutdown.
- Correlated Event Bus facts, structured diagnostics, spans, and operation metrics.
- Optional State service ownership in `RuntimeAssembler`.
- Nova 3.x state and persistence migration guidance and executable example.

## [0.6.0] - 2026-07-17

### Added
- Accepted RFC-0006 and ADR-0012/0013.
- Immutable structured log, metric, span, registration, export-report, and snapshot contracts.
- Deterministic synchronous and asynchronous sink delivery with explicit failure policies.
- Recursive structured redaction with conventional secret-key and `SecretValue` protection.
- Asynchronous nested span context with trace, parent, correlation, and causation propagation.
- Event Bus wildcard observer with severity mapping and redacted event attributes.
- Bounded `InMemorySink` for tests and local diagnostics.
- Optional observability ownership and event bridge in `RuntimeAssembler`.
- Nova 3.x observability migration guidance and executable example.

## [0.5.0] - 2026-07-17

### Added
- Accepted RFC-0005 and ADR-0010/0011.
- Immutable configuration schemas, fields, origins, resolved values, and secret wrappers.
- Strict decoders, validators, source precedence, provenance, and unknown-key policy.
- Mapping, JSON file, and environment configuration sources.
- Deterministic asynchronous singleton dependency composition.
- Missing-dependency and cycle detection before Runtime startup.
- Lifecycle-service adaptation and `RuntimeAssembler` integration.
- Nova 3.x configuration and service-composition migration guidance.

## [0.4.0] - 2026-07-17

### Added
- Accepted RFC-0004 and ADR-0008/0009.
- One-shot Phoenix Runtime composition root and immutable named services.
- Deterministic component startup, reverse shutdown, and startup rollback.
- Graceful request rejection and draining during shutdown.
- Retryable aggregate shutdown failures with active-component snapshots.
- Lifecycle deadlines, cancellation propagation, and async context management.
- Correlated Runtime lifecycle events and final core-service ownership.
- Nova 3.x lifecycle-component migration guidance and Runtime example.

## [0.3.0] - 2026-07-17

### Added
- Accepted RFC-0003 and ADR-0006/0007.
- Immutable capability descriptors, contexts, invocations, results, and registrations.
- Deterministic Capability Registry with discovery and safe unregistration.
- Default required-permissions and descriptor-confirmation policies.
- Synchronous and asynchronous provider support with deadlines and cancellation.
- Safe policy/provider error translation and registry lifecycle management.
- Correlated capability lifecycle events through the Event Bus.
- `CapabilityHandler` adapter for Kernel integration without Kernel coupling.
- Nova 3.x provider migration guidance and capability example.

## [0.2.0] - 2026-07-17

### Added
- Accepted RFC-0002 and ADR-0004/0005.
- Deterministic asynchronous in-process Event Bus.
- Immutable event, subscription, dispatch, and failure contracts.
- Exact and wildcard subscriptions, priorities, one-shot handlers, safe unsubscription.
- Failure collection and strict aggregate-error policy.
- Kernel lifecycle integration through the Event Bus.
- Event Bus and Kernel examples and expanded test suite.

## [0.1.0] - 2026-07-17

### Added
- Repository bootstrap, MIT license, governance, Python 3.12 tooling and CI.
- Accepted RFC-0001 and ADR-0001 through ADR-0003.
- First asynchronous headless Phoenix Kernel.
