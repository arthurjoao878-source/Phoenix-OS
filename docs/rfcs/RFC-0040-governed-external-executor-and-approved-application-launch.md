# RFC-0040: Governed External Executor and Approved Application Launch

- Status: Accepted
- Target release: Phoenix OS v0.40.0
- Owners: Phoenix OS maintainers
- Depends on: RFC-0005, RFC-0006, RFC-0009, RFC-0012, RFC-0020, RFC-0021, RFC-0027, RFC-0028, RFC-0032, RFC-0033, RFC-0036, RFC-0037, and RFC-0039
- Baseline: Phoenix OS v0.39.1, `main` at `672eaa1da18922089bacfd7e619d4532dc2eea60`
- Architecture freeze: 2026-12-24

## Summary

RFC-0040 lets a normal `phoenix task` open one program from a fixed list, after the operator
approves that exact program. The program is opened by a separate process, called the executor.
Phoenix decides, asks, and records. The executor only carries out one signed order at a time.

The first executor is The Hands, the companion project that already automates Windows. In the same
release, The Hands gains a governed mode. While that mode is on, The Hands cannot act on its own:
its window, its tool loop, and its action sequences are refused unless the order came from Phoenix.

This RFC adds four things:

1. a small, closed protocol between Phoenix and one external executor process;
2. `host.app.launch` as an approved action in `phoenix task`, for configured applications only;
3. a trusted review that shows the operator exactly what will be opened;
4. a contract that a companion executor must meet to be governed by Phoenix.

The dominant rules are:

> **The model proposes. Phoenix governs. The executor acts. A proposal is never permission.**

> **An executor holds no authority. It has no policy, no approval, and no catalogue of its own. It
> can only refuse an order or carry it out.**

> **The operator approves one exact program file, not a name.**

> **"It did not happen" and "Phoenix does not know whether it happened" are different answers. Phoenix
> never reports one as the other, and never repeats either by itself.**

> **Governed mode is worth nothing if another door stays open. Every path in the companion that can
> cause an effect goes through the same check.**

## Motivation

v0.39 made real tasks usable: an operator can configure, run, review, and finish a task that reads
and changes files in a registered checkout. It cannot do anything else on the computer.

The parts for more already exist, but they are not connected:

- RFC-0032 defined seven host actions and a Windows adapter that can open a configured program;
- RFC-0036 can register those actions in an integrated agent;
- `phoenix task` uses none of them, and `phoenix doctor` always reports `host` as `unconfigured`;
- The Hands has 62 registered Windows actions and decides by itself when to run them.

### Study evidence

A study connected the real code of both projects without changing either one. Phoenix governed one
The Hands action, writing a text file, in a separate process. The model was scripted. The proof
passed 31 checks on Python 3.12 and 3.13, and removing any of 16 protections made a check fail.

It showed that the design works, and it exposed what is missing:

| Finding | Where it stands today |
| --- | --- |
| The operator cannot see what is being approved | A generic approval challenge carries the resource and an argument digest, not the content. Only `workspace.patch` has a trusted review. |
| Reading time is taken from execution time | An approval expires with the invocation. The launch tool has 30 seconds in total by default, so the operator would have to read and answer, and the program would have to open, within those 30 seconds. |
| A definite refusal is recorded as unknown | After a durable attempt starts, any exception from the adapter becomes `INDETERMINATE`, even when Phoenix itself refused before any effect. This was confirmed with the launch tool: final admission refused, nothing was opened, and the result was `INDETERMINATE`. |
| "Failed" and "unknown" look the same to the operator | Both end the task with the sentence for `tool_failed`. |
| The generic approval service accepts any authenticated identity | That includes the identity that asked. In `phoenix task` the resolver binds the operator, so this is not exploitable there, but it is not a safe default for a second program. |
| An interrupted launch would have no official way out | `phoenix task recover` accepts only an interrupted model call. |
| Ending the executor may not end the worker | On Windows, the interpreter of a virtual environment starts the real interpreter as a second process. After Phoenix saw the first one exit, the second one was still running for a moment. |
| An operator created before v0.40 has no host permission | Permissions are written once, by `phoenix operator bootstrap`. No command adds one later. |
| The Hands opens any program it can find by name | Its registry falls back to a search of `PATH`, and most programs need no confirmation. |
| The Hands can report success for a program that was already open | It checks the process name, not the process it created. |
| The Hands can act without Phoenix | Three places call its action registry directly. All three reach the same method, `ActionRegistry.execute`. |

### Why use an executor when Phoenix can already open a program

`WindowsHostAutomationAdapter` can start a configured program without any other project. Connecting
that adapter to `phoenix task` would be less work.

This release uses an external executor anyway, because opening a program is not the goal. The goal is
the governed boundary that later actions will use, and the smallest action with a visible effect is
the right one to prove it with. Opening a program has no text to inject, no file to lose, and an
effect the operator can see.

The native adapter stays as it is. It is not a fallback: if the executor is unavailable, Phoenix
refuses the launch.

## Scope decision

- **P0:** the executor protocol and its process lifecycle;
- **P0:** `host.app.launch` in `phoenix task`, for a fixed configured list;
- **P0:** the trusted launch review, with reading time separate from execution time;
- **P0:** separate durable and visible outcomes for "not opened" and "not known";
- **P0:** configuration, `doctor`, and a way to give an existing operator the new permission;
- **P0, companion project:** a governed executor entrypoint and the governed mode in The Hands;
- **P0 release gate:** a checklist completed by the operator with the official wheel, a real local
  model, and The Hands in governed mode.

Every item is required before RFC-0040 can move to Accepted. The release adds one action. The number
of actions is not a measure of success.

## Relationship to earlier RFCs

**RFC-0032.** All of its launch rules stay in force: fresh exact authorization, a server-owned
application identity, no command line, path, working directory, or environment from the model, and no
retry. This RFC adds a second implementation of the `HostAutomationAdapter` boundary that supports
only launch. Every other operation of that adapter fails closed as disabled.

**RFC-0027 and RFC-0036.** The task keeps one agent loop, one approval service, and one tool
registry. Opening a program is one more registered tool, not a new path around them.

**RFC-0028 and RFC-0037.** Durable attempts, leases, recovery, and reconciliation are unchanged. This
RFC changes which terminal state a launch is given, not how states work.

**RFC-0033.** Authority inspection and explanation must include the launch resource of each
application enabled by a profile.

**RFC-0039.** The official commands, the configuration format, and the review style are extended, not
replaced. `workspace.patch` keeps its own reviewed path.

## Goals

- Open one configured program from a normal task, after an exact approval.
- Keep the decision, the approval, and the record in Phoenix, whatever the executor says.
- Show the operator the program file, its folder, and its digest before asking.
- Give the operator at least two minutes to read, without taking time from the execution.
- Tell the operator whether the program was opened, was not opened, or is not known.
- End the executor when its deadline passes, so that it cannot act late.
- Let The Hands run in a mode where only Phoenix can cause an effect.
- Keep the feature off by default, with no change for existing configurations.
- Leave a boundary that a second action can use without a new protocol.

## Non-goals

- Keyboard or mouse input, screenshots, and reading the screen.
- Closing, focusing, or listing windows from `phoenix task`.
- Command lines, arguments, documents, links, or a working directory chosen by the model.
- Shells, script hosts, registry editors, elevation, and `runas`.
- Installing, updating, or searching for programs.
- An "always allow" option. Every launch is approved on its own.
- More than one executor process, or an executor on another computer.
- Connecting the LYRA reasoning layer to Phoenix. The proposer in v0.40 is the task model.
- Linux and macOS launch. Configuration and tests must still load there.
- Protection against other software that already runs as the same Windows user.

## Terminology

- **Executor:** the external process that carries out orders. It is not an agent and not an approver.
- **Companion:** the project that ships an executor. The Hands is the first.
- **Session:** one executor, from its start until every process of it was seen to exit.
- **Catalogue:** the closed table of applications that Phoenix gives to a session when it opens.
- **Order:** one signed, single-use, expiring request to open one application from the catalogue.
- **Preparation:** the zero-effect step that identifies the exact program file before the review.
- **Governed mode:** the companion setting that refuses every effect that Phoenix did not order.

## Architecture

```text
operator terminal                  Phoenix process                        executor process
-----------------                  ---------------                        ----------------
phoenix task run
      |
      v
                       model proposes host.app.launch(notepad)
                                      |
                       strict schema, configured list, policy
                                      |
                       prepare: exact file, digest, no effect
                                      |
                       start the executor and check it  ------------->  handshake, no effect
                                      |
review: file, digest  <---------------+
OPEN or anything else --------------->|
                                      |
                       consume approval, authorize again
                       record STARTED
                       final admission, check the file again
                                      |
                       one signed order  ---------------------------->  check order and file
                                      |                                 create the process
                       bounded, signed answer  <----------------------  report what was created
                                      |
                       observe the process from the Phoenix side
                       record the outcome
result in one line   <----------------+
```

The executor is started only after policy allows the request, and before the operator is asked. The
operator is never asked to approve something that cannot be done, and a task that never proposes a
launch never starts an executor.

## Application list

Applications and the executor are part of the explicit operator configuration.

```toml
[executors.local-hands]
kind = "governed-external-executor"
interpreter = "C:/Tools/the-hands/.venv/Scripts/python.exe"
package_root = "C:/Tools/the-hands/src"
expected_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[applications.notepad]
executor = "local-hands"
executable = "C:/Windows/System32/notepad.exe"

[profiles.desktop]
model = "dev"
workspace = "project"
applications = ["notepad"]
```

Rules:

- `applications` in a profile is absent or empty by default. Then the tool is not registered.
- One executor may be configured. Every application names it.
- An application must name one absolute `.exe` file on a local drive. Phoenix never searches `PATH`,
  the registry, the Start menu, or a shortcut. Parent steps, alternate data streams, and names that
  Windows would change are refused.
- `working_directory` is optional and belongs to the operator. Without it, the folder of the program
  is used.
- `expected_digest` pins a SHA-256. For the executor it is required before use: without it the file
  still loads, so that the operator can compute the value, but the executor is not used. For an
  application it is optional. With it, a program that changed is refused until the operator updates
  the configuration. Without it, the review shows the digest of the file found now, and that digest is
  what is approved.
- `phoenix config digests` computes the current values for the operator to review and copy.
- Shells, terminals, script hosts, and registry editors are refused by file name. This is an extra
  check for mistakes. The boundary is the fixed list, not this one.
- An application, its working directory, the executor package, and its interpreter must be outside
  every registered checkout, and no checkout may be inside the executor package. Otherwise
  `workspace.patch` could change what Phoenix is about to run.
- A profile with `read_context_utf8` must stay read-only, so it cannot list applications.
- At most 16 applications per profile and at most 3 launches per task.
- Tables and lists may be written in any order. The letter case of a program path does not matter,
  because it does not matter to Windows.

The model sees only the application names of its profile, as a closed set of accepted values. It never
sees a path, a digest, or an application that the profile does not list.

### Executor digest

The executor digest covers every regular file under `package_root`, by relative name and content, in a
fixed order. A link anywhere inside it is refused, and the number and total size of the files are
bounded.

Directories named `__pycache__` are left out, because Python rewrites them in normal use. That is safe
only if they are never read. A test showed that Python runs a replaced compiled file even when the
source file is intact, so Phoenix must start the executor with its compiled cache redirected to a
location that does not exist.

### Existing files

Existing files load unchanged. A file that uses the new tables is refused by v0.39.1 and earlier,
because those versions reject unknown keys.

## Operator permission

Launching needs `host.app.launch` in addition to `tool.invoke`. `phoenix operator bootstrap` adds it
for a new operator when a profile lists applications.

An operator that already exists does not have it, and recreating the durable state is not an
acceptable answer. v0.40 adds one explicit command, provisionally `phoenix operator permissions`:

- it asks for the operator token with hidden input;
- it shows which task permissions the current configuration needs and the operator lacks;
- it asks for a typed confirmation and then adds exactly those permissions;
- it never adds a permission that no profile needs, never removes one, and never runs as part of another
  command;
- a task that is already running stops being authorized, because its operator changed. The command is
  for a moment without an active task.

Without it, a launch is refused, and the refusal names the command. `doctor` does not open the durable
state, because opening it can change it. It reports the permission as not checked.

## Launch review

The review is written by Phoenix, in the operator terminal, from its own preparation. No text from
the model or the executor is shown as if it were a fact.

```text
Phoenix application launch review
  run_id:       6f1c...
  asked by:     model dev, in this task
  application:  notepad
  program:      C:\Windows\System32\notepad.exe
  starts in:    C:\Windows\System32
  arguments:    none
  sha256:       <64 hexadecimal digits>

Phoenix waits up to 120 seconds for this answer.
Type OPEN to open exactly this program once:
```

Requirements:

- the whole review is shown, or the launch is refused; nothing is cut and shown as complete;
- terminal control characters are escaped, as in the patch review;
- the program path does not appear in events, logs, audit, status, `doctor`, or model context; besides
  this review, only `phoenix config show` prints it, because it prints the operator's own file;
- anything other than `OPEN` is a refusal, and so are a closed input and an expired window;
- a preselected, automatic, or remembered answer does not exist, and keys pressed before the review
  appeared are discarded.

### Who may approve

Only an authenticated person at the trusted terminal can approve. The approver must be of type
`USER`, must hold `host.app.launch`, and must be the operator bound to this task.

In `phoenix task` the operator starts the task and also approves, and that is intended: the proposal
comes from the model, not from the operator. When the requesting identity is a service, a plugin, or
another program, the approver must be a different identity. This check belongs in the shared approval
boundary, so that a second composition cannot forget it.

### Time

| Period | Limit | Counted from |
| --- | --- | --- |
| Executor start and handshake | 10 seconds | process creation |
| Operator reading | at least 120 seconds | the review being shown |
| Order | 15 seconds | the order being sent |
| Executor shutdown | 5 seconds, then it is ended | the end of the task |

The operator must have the full reading window, and an answer given in the last second must still
leave the full order time. The task limits must be composed from these values. A test must measure
the window as the operator sees it, because in the study every automatic test passed while a person
had only 20 seconds.

## Executor protocol

Phoenix starts the executor as a child process, without a shell and without a window, using the
configured interpreter in isolated mode. They talk through two anonymous pipes. There is no socket,
no named pipe, no port, and no file exchange.

Each message is a four-byte length followed by strict JSON. Unknown, missing, duplicate, or oversized
fields end the session.

| Message | Direction | Content |
| --- | --- | --- |
| `open` | to the executor | protocol version, session, session key, catalogue |
| `ready` | to Phoenix | protocol version, session, catalogue digest, governed mode |
| `order` | to the executor | session, order number, `launch`, application, file digest, expiry |
| `result` | to Phoenix | session, order number, outcome, created process, reason |
| `close` | to the executor | session |

Rules:

- The session key has 32 random bytes, exists only in memory, and signs every later message in both
  directions. It is never placed in an argument, an environment variable, a file, or a log.
- The catalogue is fixed when the session opens. An order names an application from it. No order can
  add a program, a path, or an argument.
- An order is accepted once. A repeated, late, altered, or unknown order is refused with no effect.
- One order at a time. There is no queue.
- The executor checks the program file again right before it creates the process, and it holds the
  file open in a way that denies writing and deletion until the process exists.
- Phoenix never sends the task text, the model output, or the operator identity to the executor.

The signature binds each message to this session and detects a mixed, repeated, or altered one. It does
not prove that the other side is an honest companion. That trust comes from the operator choosing the
executor and from its expected digest.

### What the executor may not do

- decide, ask for, or remember an approval;
- resolve a name, search for a program, or accept an alias;
- start anything other than the ordered program;
- retry an order, or do a similar thing when the ordered one fails;
- request elevation, or run when its own token is elevated;
- give the opened program a pipe, a key, or a variable that belongs to Phoenix or to the session.

### Process lifecycle

- The executor belongs to one task and one Phoenix process. It is never shared or reused.
- It must not outlive Phoenix. The program it opened must: closing the task never closes the program.
- When an order passes its deadline, Phoenix ends the executor. Asking for the end is not proof, and
  neither is the exit of the process that Phoenix created. On Windows, the interpreter of a virtual
  environment runs the real one as a second process, which can still act after the first is gone.
- The executor has ended only when every process of its session has exited, except an opened program.
  Phoenix must observe this by itself, for example by a job object with no active process together with
  the end of the output pipe. Until then the task does not end and no new executor starts.
- An executor that fails is not restarted during the task. There is no fallback to another executor or
  to the native adapter.
- A start that fails leaves no process behind. Ownership of the child begins when it is created, not
  when the handshake succeeds.

## Preparation and execution

1. **Validate.** Check the schema and find the application in the profile. An unknown name is refused
   without starting anything.
2. **Authorize.** `tool.invoke` and `host.app.launch` on
   `host-automation:host:<host-id>/application:<application-id>`.
3. **Prepare.** Open the configured file, refuse a link or other reparse point, check that it is a
   regular `.exe`, and compute its SHA-256. Nothing is started.
4. **Check the executor.** Compare its digest, start it, and complete the handshake. Refuse if the
   governed mode is not on.
5. **Review and approve.** The approval is bound to the application, the program path, the file
   digest, the working directory, the executor digest, and the run.
6. **Authorize again.** Consume the approval once. Policy, permission, and cancellation are checked
   again.
7. **Record.** The durable attempt is marked as started before any order is sent.
8. **Order.** Run the final admission, check the file identity again, and send one order.
9. **Observe.** Phoenix looks for the created process by its native identity, which is the process
   number together with its creation time, for a short bounded time.
10. **Record the outcome** and tell the operator.

Native process numbers and creation times stay inside the adapter. The model receives the RFC-0032
result: the host epoch, the application name, and an opaque Phoenix process identity.

### What success means

Success means that this order created a process from the approved file. It is not proven by a process
with the same name, because the program may have been open already.

Some programs hand over to another process and exit at once. That is still a success, and Phoenix says
so without claiming more: the program was started, and Phoenix did not see it stay open. Phoenix never
claims that a window appeared or that the program is ready to use.

## Outcomes

| What happened | Durable attempt | Operator sees |
| --- | --- | --- |
| The operator refused, or the time ended | no attempt | the program was not approved, so nothing was opened |
| Policy, permission, or final admission refused | failed, or no attempt | it asked for something that is not allowed |
| The file changed after the review | failed | the program file changed after the review, so it was not opened |
| The program file is missing, behind a link, inside a checkout, or not the pinned one | no attempt | the program is not ready; run `phoenix doctor` |
| The executor is missing, different, or not in governed mode | no attempt | the executor is not ready; run `phoenix doctor` |
| The executor refused the order before acting | failed | the program was not opened |
| Windows refused to create the process | failed | the program was not opened |
| The process was created | succeeded | `phoenix: programs opened: notepad` |
| The order timed out, the pipe closed, or the answer was invalid | indeterminate | `phoenix: opening not confirmed, check the screen: notepad` |
| Phoenix stopped after the attempt started | indeterminate, after `phoenix task recover` | the same sentence, from `task recover` and `task status` |

Rules:

- "Not opened" needs evidence: either no order was sent, or the executor answered that it created
  nothing. Every other case is "not known".
- A refusal by Phoenix before an order is sent must be recorded as failed. Today it would be recorded
  as indeterminate, because the adapter reports it with an exception.
- The task ends after a failed or unknown launch, as it does today for other tools. The model is not
  given a second attempt.
- Every task that had applications enabled ends with the list of opened programs, or `none`, whatever
  the model says.

## Unknown outcomes and recovery

If Phoenix stops after the attempt started, the program may be open. `phoenix task recover` must accept
an interrupted launch as it accepts an interrupted model call today: it marks the attempt as
indeterminate and never sends the order again.

Phoenix does not try to solve the doubt by looking for a similar process. The operator could have
opened the same program. A matching process is not evidence that this order created it.

A task that stops while it waits for the approval had no effect. It may be resumed under the RFC-0039
rules. Resuming prepares the file again, starts a new session, and asks for a new approval. An
approval, a session key, or an order from before the stop is never accepted.

## Companion contract: governed mode

These requirements are for the companion. They are implemented and reviewed in its own repository.
Phoenix ships no companion code.

**One check for every path.** The Hands runs actions from its window, its tool loop, and its action
sequences. All three call `ActionRegistry.execute`, so the check belongs in that method and not in each
caller. A test must fail if a new path causes an effect without passing through it.

**What the mode does.** In governed mode, `ActionRegistry.execute` refuses every action with
`PHOENIX_AUTHORITY_NOT_CONNECTED`. In v0.40 that includes read-only actions. For 29 of the 62
actions the risk depends on the request, so a reliable read-only list needs its own review. The only
effect left is the launch ordered by Phoenix, in the separate executor.

**How it is set.**

- It is off by default. While it is off, The Hands works as it does today.
- Only the person can change it, in the settings of the companion. No action, model, message, or order
  can.
- An absent setting means off. A setting that exists but cannot be read means on.
- It is checked at each execution, so a window that was already open obeys the change.
- The window shows that the mode is on, and says why an action was refused.

**The executor entrypoint.**

- It is a separate entrypoint that loads only what a launch needs. It does not load the window, the
  model code, or the other actions.
- It reports the governed mode in the handshake. If the mode is off, Phoenix refuses to go on.
- It does not use the name registry, the `PATH` search, or the check by process name.
- It reports whether the process was created, not created, or not known.

**Existing approval in The Hands.** Its local confirmation is not Phoenix approval. It is not extended,
reused, or accepted as evidence.

The mode report is a statement by the companion, not a proof. The same Windows user can still turn the
mode off, run another copy, or open a program by hand. Governed mode closes the doors of the product.
It is not a sandbox.

## Doctor

`phoenix doctor` stays read-only and opens nothing. For each configured executor and application it
reports a category, a status, and one fixed action:

- the platform is not supported;
- the executor is missing, is behind a link, has no pinned digest, or has a different one;
- the executor does not answer the handshake, or speaks another protocol version;
- governed mode is off;
- the program is missing, is behind a link, is inside a checkout, or has a different digest;
- the working directory of a program is missing;
- the permission `host.app.launch` was not checked, and which command checks it;
- Phoenix is running elevated.

The handshake check starts the executor and closes it. It sends no order. Paths and digests are not
printed.

## Observability

Events, metrics, audit, and `task status` may contain the application name, the outcome, the reason
code, durations, and counts. They never contain the program path, digests of programs, native process
numbers, the session key, the review text, or the reason given by the model.

The executor error stream is discarded. Its reason codes come from a closed list, and any other value
is reported as an invalid answer.

## Threat model

| Threat | Response |
| --- | --- |
| Text in a file tells the model to open a program | The model can only propose a name from the list. The person decides on a review made by Phoenix. |
| The model says that the action was already approved | Model text is never read as approval. |
| The model tries a path, an alias, or an argument | The schema accepts only the names of the profile. |
| The program file is replaced between the review and the launch | The digest is checked before the order and again by the executor, which holds the file while it creates the process. |
| `workspace.patch` changes the program or the executor | Both must be outside every registered checkout. |
| A compiled Python file is replaced while its source stays intact | The digest leaves compiled caches out, and the executor never reads them. |
| A repeated, late, or altered order | Single use, expiry, signature, and a session key per process. |
| The executor hangs and acts after the deadline | Phoenix ends it and waits for the observed exit. The outcome is "not known". |
| The executor lies about the result | Phoenix looks for the process itself and reports what it did not see. A dishonest executor is outside the boundary, and its digest is the control. |
| Another program with the same name was already open | Success needs the created process, not the name. |
| The opened program receives the session key or a pipe | No inherited handles, and no Phoenix value in its environment. |
| The person approves without reading | One short review per launch, a typed word, no remembered answer, and at most 3 launches per task. |
| The companion acts through another path | One check in the shared method, and a test that lists every path. |
| Phoenix or the executor runs elevated | The launch is refused. |

Accepted limits:

- Software that runs as the same Windows user can do all of this without Phoenix.
- The digest covers the program file and the executor package. It does not cover other libraries that
  a program loads, the Python interpreter, or third-party packages of the companion.
- An opened program does what it normally does, including opening its last document or using the
  network.
- A program that moves to a new folder with each update must be configured again.
- Programs from the Microsoft Store are not supported. Windows exposes them as links, and links are
  refused.

## Security invariants

1. No program is opened without an approval given for that launch.
2. An approval is bound to one application, path, digest, folder, executor, and run, and is used once.
3. The model can name only an application listed in its profile.
4. Model text, file text, and executor text never count as approval or as policy.
5. Phoenix does not search for programs by name.
6. No argument, document, link, or environment value from the model reaches a program.
7. The approver is an authenticated person bound to the task. A requesting service, plugin, or program
   cannot approve its own request.
8. Policy and permission are checked again after the approval and before the order.
9. Reading time never reduces execution time.
10. The program file is checked at preparation, before the order, and by the executor.
11. Applications and executors are never inside a registered checkout.
12. The executor receives only its catalogue and its orders.
13. An order is signed, expires, is used once, and belongs to one session.
14. At most one order is active, and at most one executor exists per task.
15. Phoenix does not retry a launch, restart an executor, or change to another one.
16. An executor past its deadline is ended, and it counts as ended only when every process of its
    session was seen to exit.
17. The executor does not outlive Phoenix, and an opened program does not depend on either.
18. A failure before the order is recorded as failed. A doubt after it is recorded as indeterminate.
19. Recovery never sends an order.
20. A process with the same name is never evidence.
21. Phoenix, the executor, and the opened program do not run elevated through this path.
22. The session key exists only in the memory of the two processes.
23. Program paths, digests, and native identities stay out of routine records and model context.
24. Without a configured application, no executor starts and no launch tool exists.
25. While the companion is in governed mode, every effect it causes was ordered by Phoenix.
26. A companion setting that cannot be read means governed.

## Testing strategy

### Deterministic tests

These run on Windows and Linux, without a model, a network, or The Hands. A small executor written
for the tests runs as a real child process and can misbehave on request.

- configuration: any order, several applications, wrong spelling, shells, links, and files inside a
  checkout;
- each rule of the protocol, with the rule removed in a mutation to prove that a test notices;
- each row of the outcome table, through the complete `phoenix task` command and not only the parts;
- the executor crashing before the order, after the order, and in the middle of an answer;
- the executor hanging, with proof that every process of the session is gone before the task ends, also
  when the interpreter belongs to a virtual environment;
- Phoenix being ended at each step, followed by recovery;
- the reading window measured on the screen, and an approval given in the last second;
- existing operators, before and after the new permission command;
- the v0.39 suites, unchanged, with no application configured.

### Windows tests

GitHub runs the Linux tests only. Opening a real program, holding its file, elevation, links, and the
life of the opened program are tested on Windows before each integration, with a small program built
for the tests. The result is recorded with the release.

### Companion tests

- every registered action is refused in governed mode, through each of the three paths;
- a new path that skips the shared check makes a test fail;
- the setting: absent, on, off, unreadable, and changed while the window is open;
- the current behavior is unchanged while the mode is off.

### Model tests

At least one supported local model must be measured on common requests before integration. The tests
must include requests to open a listed program, an unlisted one, and requests that only mention a
program. The result is a measurement, not a security control.

### Operator checklist

The operator completes it with the official wheel:

1. `phoenix doctor` reports the executor and the application as ready.
2. A task opens a listed program after `OPEN`, and the program appears.
3. The program stays open after the task ends.
4. A different answer opens nothing.
5. No answer opens nothing, and the full reading window was available.
6. A program that is not listed is refused.
7. A program that was already open is reported correctly.
8. A program that exits at once is reported correctly.
9. A changed program file is refused.
10. The executor is ended during an order, and Phoenix says that it does not know.
11. Phoenix is ended while it waits for the approval, and the task is resumed with a new approval.
12. Phoenix is ended after the order, and the program is not opened again.
13. With governed mode on, the window of The Hands refuses to act.
14. With governed mode off, Phoenix refuses to launch.
15. A task without applications behaves as in v0.39.1.

## Release gate

- the full repository quality gate on Python 3.12 and 3.13;
- the RFC-0032, RFC-0036, RFC-0037, and RFC-0039 regression suites;
- the RFC-0040 deterministic, mutation, and Windows tests;
- a threat model review for this RFC;
- the wheel built, checked, rebuilt from the source package, and installed offline;
- the companion revision and its executor digest recorded with the evidence;
- the operator checklist completed with that wheel and that companion revision.

Running the complete Phoenix runtime together with the live executor is a separate step. The companion
documents require a reviewed composition and an explicit authorization for it. It must not be replaced
by a similar test that avoids the review.

Importing the package and ordinary tests must still need no model, network, credential, or companion.

## Compatibility

- Without `applications`, behavior is the same as in v0.39.1.
- No schema version changes. New configuration tables are optional.
- The RFC-0032 contracts and the native Windows adapter keep working as they are.
- Durable records from v0.39 are not read as launch authority.
- The companion is not a dependency of the package. Phoenix keeps having no runtime dependencies.
- A companion with a different protocol version is refused, with a clear message.

## Migration

Nothing is enabled by the upgrade. An operator who wants launches must:

1. install a companion that supports the protocol, and turn on its governed mode;
2. add the executor and the applications to the configuration;
3. list the applications in a profile;
4. add the permission to an existing operator with the new command;
5. run `phoenix doctor`.

To go back, remove `applications` from the profiles. To return to v0.39.1, also remove the new tables.

The v0.40 guides must also describe the warning for a configured path that is spelled differently on
disk. That change is already on `main` and has not been released.

## Slice plan

### Slice 0 - RFC

- [x] Review and freeze this RFC, including its decisions
- [x] Add a specification test for its invariants

### Slice 1 - Configuration, permission, and doctor

- [x] Executor and application tables, with every refusal
- [x] Permission for new and existing operators
- [x] Digest command and doctor categories, except the executor handshake
- [x] No tool and no process yet

### Slice 2 - Executor protocol

- [x] Messages, signature, limits, and lifecycle
- [x] Compiled cache never read, and the handshake in `doctor`
- [x] Test executor that misbehaves on request
- [x] Deadline, failed start, and observed exit of every process in the session
- [x] No program opened yet

### Slice 3 - Review, time, and outcomes

- [x] Zero-effect preparation and the trusted review
- [x] Approver rule in the shared approval boundary
- [x] Reading time separate from execution time
- [x] "Not opened" separate from "not known", in the record and on the screen

### Slice 4 - `phoenix task`

- [x] Launch tool registered from the profile, with a closed list of names
- [x] Policy binding, authority inspection, and resume
- [x] `phoenix task recover` for an interrupted launch
- [x] The complete command tested with the test executor

### Slice 5 - Companion

- [x] Governed mode in the shared method, off by default
- [x] Separate executor entrypoint
- [x] Review and commits in the companion repository

### Slice 6 - Real launch on Windows

- [x] Explicit authorization to run the complete composition
- [x] Real program, held file, elevation, and process life
- [x] Measurement with a real local model

### Slice 7 - Release

- [x] Guides, migration, threat model review, and named release gate
- [x] Operator checklist with the official wheel
- [x] Publication, only after a separate explicit authorization

Slices 1 to 4 can finish without any change to the companion.

## Deferred work

In the expected order, each with its own review:

```text
open a configured program
    |
close a window, with preview and exact target
    |
list and focus windows
    |
other companion actions that have a preview and a target check
```

Also deferred: read-only actions in governed mode, a graphical approval screen, more than one
executor, executors for other systems, and a durable approval that survives a restart.

Keyboard, mouse, deletion, and shell remain outside this sequence. They need their own RFC.

## Decisions

Closed on 2026-12-24, before implementation:

1. **Read-only actions in governed mode are refused in v0.40.** A reviewed list of actions that have no
   effect for any request may come later.
2. **The digest of an application is optional.** Browsers and similar programs update often. The review
   always shows the digest of the exact file, pinned or not.
3. **An existing operator receives the permission through an explicit command.** Creating a new
   operator in a new durable state is not required.

## Acceptance criteria

RFC-0040 may move from Proposed to Accepted only when all of the following are shown:

- a real local model opens a listed program through `phoenix task`, after one typed approval;
- nothing is opened without that approval, in any row of the outcome table;
- the operator sees the exact program file before the answer and has the full reading window;
- the record and the screen separate "opened", "not opened", and "not known";
- a launch is never repeated after a stop, a timeout, or a lost answer;
- an executor past its deadline is seen to exit before the task ends;
- the opened program stays open when the task and the executor end;
- The Hands in governed mode refuses every action that Phoenix did not order, through every path;
- an existing operator can receive the permission without losing the durable state;
- records and model context contain no program path, digest, key, or native identity;
- without configured applications, the v0.39 suites pass unchanged;
- the operator checklist is complete with the official wheel.

The intended result is simple:

```text
the person asks for a program in a normal task
        |
the model proposes a name from the list
        |
Phoenix shows the exact program and asks
        |
the person types OPEN
        |
The Hands opens it once
        |
Phoenix says what happened, and says so when it does not know
```

## Acceptance

RFC-0040 is accepted for Phoenix OS v0.40.0 after the full repository quality gate, the RFC-0032,
RFC-0036, RFC-0037, and RFC-0039 regression suites, the RFC-0040 deterministic, mutation, and Windows
tests, the companion tests, the threat-model review, package build and rebuild validation, isolated
offline installation, and the operator checklist all passed.

The accepted implementation preserves these claims:

- nothing is opened without one typed approval of the exact program file, and that approval is used
  once;
- the model chooses only a name from the list of the profile, and its answer is never evidence;
- the record and the screen separate "opened", "not opened", and "not known", and a launch is never
  repeated by itself;
- the task ends only after the executor is seen to exit, and the opened program stays open;
- The Hands in governed mode refuses every action that Phoenix did not order;
- without configured applications, no executor starts and no launch tool exists.

Reviewed differences and limits:

- One v0.39 test file changed: `tests/test_rfc0039_task_runtime_bootstrap.py`. Two assertions compare
  source text that gained an argument, and one fake summary gained the two new status fields. The other
  v0.39 test changes only accept the new version number.
- `phoenix doctor` was run as administrator. `phoenix task` was not; its refusal is covered by the
  deterministic tests.
- A local model may ask to open a program that it was told to close. The review shows the request.
- Power loss during a launch was not reproduced. Process loss was.

Tagging and publication remain separate explicitly authorized operations. Publication artifacts and
checksums must be built from the finalized source, because the checklist wheel predates this text.
After explicit authorization, those operations completed on 2026-12-25 with annotated tag `v0.40.0`.
