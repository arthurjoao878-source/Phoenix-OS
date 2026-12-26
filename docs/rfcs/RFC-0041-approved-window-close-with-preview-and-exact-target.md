# RFC-0041: Approved Window Close with Preview and Exact Target

- Status: Accepted
- Target release: Phoenix OS v0.41.0
- Owners: Phoenix OS maintainers
- Depends on: RFC-0005, RFC-0006, RFC-0009, RFC-0012, RFC-0020, RFC-0021, RFC-0027, RFC-0028,
  RFC-0032, RFC-0033, RFC-0036, RFC-0037, RFC-0039, and RFC-0040
- Baseline: Phoenix OS v0.40.0, `main` at `7fd1721ef923aa5c9b5c25c4250f39448643ece5`
- Architecture freeze: 2026-12-25

## Summary

RFC-0041 lets a normal `phoenix task` ask one open window of a configured program to close, after
the operator approves that exact window. It is the second action of the boundary that RFC-0040
created. The same executor carries it out, under the same rules.

Closing is different from opening in one way that shapes this whole document. When Phoenix opens a
program, it decides what happens. When it closes a window, it can only ask. The program may close,
ask whether to save, hide, take its time, or ignore the request. Phoenix must choose the right
window and must then tell the truth about what the program did.

This RFC adds four things:

1. `host.window.close` as an approved action in `phoenix task`, for programs of a separate list;
2. a reading of the windows of one program, a choice made by the person, and a trusted review;
3. a second version of the executor protocol, used only by a profile that closes windows;
4. a closed list of results that never calls a window closed unless Phoenix saw that it is gone.

The dominant rules are:

> **The model names a program. The person chooses the window. Phoenix shows it, asks, and checks it
> again. The executor asks it to close, once.**

> **Asking a window to close is not closing it. Only a window that Phoenix saw disappear is
> closed.**

> **The operator approves one exact window with one exact title. Any change cancels the approval.**

> **Phoenix never forces. It ends no process and answers no question of a program.**

> **A title is private text written by a program. It is shown to the person and to nobody else.**

## Motivation

v0.40 opens programs and cannot close them. The deferred work of RFC-0040 names this as the next
step, "close a window, with preview and exact target". The need is also visible in its measurements:
asked to close a program, the local model sometimes asked to open it, because opening was the only
action it had.

The parts that already exist do not solve it:

- RFC-0032 defined `host.app.close`, which `phoenix task` never uses. It asks every window of a
  process to close, also hidden ones, and does not look at the result.
- The Hands has a close action with a target and a check. It counts a hidden window as closed, and
  governed mode refuses it like every other action.
- The executor protocol of RFC-0040 knows one order, which opens a program.

### Study evidence

A study measured how Windows closes windows, and then closed real ones through two processes with an
approval between them. It ran on a separate Windows desktop. The proof passed 25 cases, and removing
any of 23 protections made a case fail.

| Finding | Consequence |
| --- | --- |
| There are two ways to ask. The window message `WM_CLOSE` closes a program underneath its own open question, without waiting for the answer. The close command of the X button, `SC_CLOSE`, is ignored by Windows in that case. | Phoenix uses the close command. |
| The close command reaches a program that runs with more permission than the sender. Windows stops the message, but not the command. | Phoenix and the executor compare the permission levels themselves. |
| A program that does not respond keeps the request in its queue, and may close much later. | A window that does not respond is never asked. |
| A common window closes in less than a tenth of a second, and a slow program takes seconds. | Phoenix watches for a bounded time before it says that a window is still open. |
| Some programs hide their window and keep running. | Hidden is a result of its own. |
| A program that asks "save before leaving?" disables its window while it waits. | Phoenix can say that the program is asking something. |
| Two windows often have the same title. | A title alone is never the target. |
| A window number was not reused in 30,057 new windows, but Windows promises nothing. | The target also has the thread, the process, its creation time, the class, and the title. |
| Titles contain file names, contacts, and text from web pages. | A title never reaches the model, a log, or a record. |
| `qwen3:8b` did 24 of 27 requests as asked, and none of its 3 errors closed something wrong. A longer instruction lowered that to 20. | The instruction to the model stays short, and the explanation comes with the result. |

## Scope decision

- **P0:** `host.window.close` in `phoenix task`, for a separate configured list;
- **P0:** a reading of the windows of one program, with the reasons that make a window untouchable;
- **P0:** a choice by the person when there is more than one window, and a trusted review of one;
- **P0:** version 2 of the executor protocol, with no change for a profile that only opens programs;
- **P0:** a result that separates closed, hidden, still open, not asked, and not known;
- **P0:** configuration, permission, `doctor`, and recovery;
- **P0, companion project:** the close order in the governed executor of The Hands;
- **P0 release gate:** a checklist completed by the operator with the official wheel, a real local
  model, and The Hands in governed mode.

Every item is required before RFC-0041 can move to Accepted.

## Relationship to earlier RFCs

**RFC-0040.** Everything in it stays in force: the executor process, its lifecycle, the signature,
the session key, the approver, the separate reading time, and the difference between "did not
happen" and "not known". Opening a program does not change, neither on the screen nor on the wire.

**RFC-0032.** `host.app.close` keeps its meaning and stays outside `phoenix task`. The new action
has its own name, because one window and every window of a process are different permissions. The
existing adapter and authorizer interfaces do not gain a method. Closing uses interfaces of its own,
so other implementations keep working.

**RFC-0033.** Authority inspection and explanation include the resource of each application that a
profile may close.

**RFC-0027, RFC-0028, RFC-0036, and RFC-0037.** The task keeps one agent loop, one approval service,
and one tool registry. Durable attempts, leases, and recovery work as they do for a launch.

**RFC-0039.** The commands, the configuration format, and the review style are extended, not
replaced.

## Goals

- Close one exact window from a normal task, after an exact approval.
- Let the person choose when the program has more than one window.
- Show the program, the title, and what may be lost, before asking.
- Never act on a window that changed while the person was reading.
- Say what the program did, from what Phoenix saw, and say so when Phoenix does not know.
- Leave a question of the program on the screen, for the person to answer.
- Keep window titles between Windows and the person.
- Keep closing off by default, and separate from opening.
- Keep working with a companion that only opens programs, for profiles that only open programs.

## Non-goals

- Ending a process, or closing a window by any other means when the program refuses.
- Answering a question of a program, saving a file, or discarding a change.
- Closing every window of a program with one approval.
- Listing, focusing, moving, or minimizing windows for the model.
- Telling the model which windows are open, or what they show.
- Closing consoles, parts of the Windows desktop, or folders of File Explorer.
- An "always allow" option. Every request is approved on its own.
- Linux and macOS. Configuration and tests must still load there.

## Terminology

The terms of RFC-0040 keep their meaning. In addition:

- **Window:** a top-level window that a person can see on the current desktop, or minimized. Tool
  tips, dialogs that belong to another visible window, and windows of another virtual desktop are
  not.
- **Target:** the exact window. It is the window number together with its thread, its process, the
  creation time of that process, the window class, and the title.
- **Choice:** the number that the person types when the program has more than one window. A choice
  is not an approval.
- **Close request:** one close command sent to the target, the same one that its X button sends.
- **Question:** a dialog of the program that keeps its window disabled until somebody answers it.

## Architecture

```text
operator terminal                  Phoenix process                        executor process
-----------------                  ---------------                        ----------------
phoenix task run
      |
      v
                       model proposes host.window.close(notepad)
                                      |
                       strict schema, configured list, policy
                                      |
                       look at the windows of this program only
                                      |
        none is open: the result goes to the model, and nobody is asked
                                      |
                       start the executor and check it  ------------->  handshake, no effect
                                      |
list of windows  <--------------------+   only when there are two or more
number of one  ---------------------->|
                                      |
review: program and title  <----------+   only when this window can be asked
CLOSE or anything else  ------------->|
                                      |
                       consume approval, authorize again
                       record STARTED
                       final admission, check the window again
                                      |
                       one signed order  ---------------------------->  check order and window
                                      |                                 send one close command
                       bounded, signed answer  <----------------------  report what was asked
                                      |
                       watch the window from the Phoenix side
                       record the outcome
result in one line   <----------------+
```

The person is never asked to approve something that cannot be done. A task that never proposes to
close a window never reads one.

## Configuration

Closing has its own list. Being allowed to open a program is not permission to close it.

```toml
[profiles.desktop]
model = "dev"
workspace = "project"
applications = ["calculator", "notepad"]
closable_applications = ["notepad"]
```

Rules:

- `closable_applications` is absent or empty by default. Then the tool does not exist, no window is
  read, and an executor receives the same messages as in v0.40.
- Every name must be one of the configured `[applications.<name>]` tables. It does not have to be in
  `applications`: a program may be closable without being openable.
- The two lists together name at most 16 different applications.
- A profile with `read_context_utf8` must stay read-only, so it cannot list closable applications.
- `explorer.exe` is refused for closing, because the same program draws the Windows desktop. Shells,
  terminals, script hosts, and registry editors stay refused for both, as in RFC-0040.
- The names may be written in any order.

A program is identified by its configured path. Its digest is not compared for closing, because
nothing is run. A window of another copy of the program, in another folder, is not a window of it.

An existing file loads unchanged. A file with the new key is refused by v0.40.0 and earlier.

## Operator permission

Closing needs `host.window.close` in addition to `tool.invoke`. `phoenix operator bootstrap` and
`phoenix operator permissions` add it when a profile lists closable applications, under the rules of
RFC-0040. A profile that only opens programs does not need it, and `host.app.launch` does not give
it.

## Looking at the windows

Phoenix looks by itself, without the executor and without any effect.

1. It asks Windows for the top-level windows of the current desktop, from front to back.
2. For each visible one, it reads which process owns it and which file that process runs.
3. Only for windows of the configured program, it reads the class and the title.

A title is never read for a window of another program. Reading a title sends no message to the
program, so a program that does not respond cannot stop Phoenix.

Each window gets one condition:

| Condition | Meaning |
| --- | --- |
| ready | it can be asked to close |
| protected | it runs with more permission than Phoenix, or its permission cannot be read; it is a console or a part of the desktop; or Phoenix itself runs inside it |
| not responding | Windows says that the program stopped answering |
| question open | the window is disabled, because the program is already asking something |

Phoenix runs inside a window when the process of that window started the terminal, directly or not,
or owns its console. Closing it would end Phoenix in the middle of the task.

## Choosing and reviewing

### Choice

With one window there is no choice. With two or more, the person sees them, from front to back:

```text
run_id=6f1c...
Phoenix found 3 open windows of notepad, the front one first.
The program wrote these titles.

  1  "notes.txt - Notepad"
     program started 2026-12-25 14:31:08
  2  "notes.txt - Notepad"
     program started 2026-12-25 14:35:40, minimized
  3  "Untitled - Notepad"
     program started 2026-12-25 15:02:11, already asking something

Phoenix waits up to 60 seconds for this answer.
Type the number of one window:
```

At most nine windows are listed. When there are more, the text says how many there are and that
these are the nine closest to the front. Anything that is not a listed number is a refusal. The
first line lets the person resume a task that stopped here.

A window that cannot be asked stays in the list with its reason, because the person can see it on
the screen. Choosing it asks nothing, and the result says why.

### Review

```text
Phoenix window close review
  run_id:           6f1c...
  asked by:         model dev, in this task
  application:      notepad
  program:          C:\Windows\System32\notepad.exe
  window title:     "notes.txt - Notepad"
  program started:  2026-12-25 14:31:08

The program wrote this title. Phoenix asks this window to close once, like a click on its X.
Everything inside this window closes with it. What was not saved may be lost.
If the program asks something, the question stays on the screen, and Phoenix does not answer it.

Phoenix waits up to 120 seconds for this answer.
Type CLOSE to ask exactly this window to close, once:
```

Requirements:

- a title is shown between quotation marks, as text of the program, and never as a fact of Phoenix;
- characters that do not show, that change the direction of the text, or that control the terminal
  are written as codes, so a title cannot imitate a line of Phoenix;
- a long title is shown in short lines, each between quotation marks, because the edge of a terminal
  would continue it at the start of the next line, where Phoenix writes;
- a title is cut only with a visible mark that tells its full length;
- anything other than `CLOSE` is a refusal, and so are a closed input and an expired window;
- a preselected, automatic, or remembered answer does not exist, and keys pressed before a question
  appeared are discarded.

The rules of RFC-0040 about who may approve apply without change.

### Time

| Period | Limit | Counted from |
| --- | --- | --- |
| Executor start and handshake | 10 seconds | process creation |
| Choice | 60 seconds | the list being shown |
| Operator reading | at least 120 seconds | the review being shown |
| Order | 15 seconds | the order being sent |
| Watching the window | up to 10 seconds | the answer of the executor |
| Executor shutdown | 5 seconds, then it is ended | the end of the task |

The choice does not use the reading time, and the reading does not use the time to act. Before each
question, Phoenix compares what the task and the sign-in still have with the time that the question
and the rest may take. When they are not enough, nothing is asked.

## Executor protocol, version 2

A profile that closes windows speaks `phoenix.governed-executor.v2`. Every other profile speaks
version 1, and its messages are the same bytes as in v0.40. The version belongs to the session: it
is fixed when the session opens, and an executor never changes it.

Version 2 keeps the framing, the limits, the strict fields, the session key, and the lifecycle. The
differences are:

| Message | Version 2 |
| --- | --- |
| `open` | the protocol name; and each catalogue entry has `actions`, a sorted list with `close_window`, `launch`, or both |
| `ready` | the protocol name |
| `order` with `launch` | no difference |
| `order` with `close_window` | `window` in the place of `sha256` |
| `result` of `close_window` | `outcome` is `requested`, `not_requested`, or `unknown`; `process` is always null; `reason` comes from the closed list below |

The signature and the catalogue digest use names of their own,
`phoenix.governed-executor.message.v2` and `phoenix.governed-executor.catalogue.v2`, so a message of
one version is never valid in the other.

`window` has exactly six fields: `number`, `thread`, `process`, `creation_time`, `class_sha256`, and
`title_sha256`. A digest covers the text as Windows returns it, in UTF-16 little-endian, up to 1,023
units. No text written by a program crosses the pipe.

Rules for the executor:

- An order is refused when its application does not have that action in the catalogue.
- Before it acts, the executor reads the window by itself. It compares the six values, the program
  file, the permission level, whether the program responds, and whether a question is open.
- It sends the close command exactly once. It never sends another message, ends a process, presses a
  key, or tries again.
- `requested` means that Windows accepted the command. It says nothing about the window.
- `not_requested` means that nothing was sent.

| Reason | Meaning |
| --- | --- |
| `order_refused` | the order is not valid in this session |
| `window_changed` | one of the six values is different, or the window is gone |
| `window_protected` | the window or its program may not be asked |
| `window_not_responding` | the program stopped answering |
| `question_open` | the program is already asking something |
| `windows_refused` | Windows did not accept the command |

### A companion that only knows version 1

It refuses the first message of a version 2 session, as it should. Phoenix then reports that the
executor is not ready, before anybody is asked. There is no fallback to version 1 inside a task. The
same companion keeps opening programs for a profile that does not close windows.

## Preparation and execution

1. **Validate.** Check the schema and find the application in the closing list of the profile. An
   unknown name is refused without reading any window.
2. **Authorize.** `tool.invoke` and `host.window.close` on
   `host-automation:host:<host-id>/application:<application-id>`.
3. **Look.** Read the windows of the program. When there is none, that is the result.
4. **Check the executor.** Compare its digest, start it, and complete the handshake, as for a
   launch.
5. **Choose.** With more than one window, the person types a number.
6. **Check the condition.** A window that is protected, does not respond, or is already asking
   something is not asked. That is the result, and there is no review.
7. **Review and approve.** The approval is bound to the application, the program path, the six
   values of the target, the executor digest, and the run.
8. **Authorize again.** Consume the approval once. Policy, permission, and cancellation are checked
   again.
9. **Record.** The durable attempt is marked as started before any order is sent.
10. **Check the window again.** Run the final admission and read the windows once more. If the
    target is not there with the same values, or cannot be asked any more, nothing is asked, and
    the result says which of the two happened.
11. **Order.** Send one order.
12. **Watch.** Phoenix looks at the target until it is gone, until its state is settled, or for ten
    seconds. It watches in the same way when the answer of the executor was lost.
13. **Record the outcome** and tell the operator.

A state is settled when the program has been asking something for one second, or when the window has
been hidden for three seconds. Some programs hide first and end a moment later.

### What closed means

Closed means that the target no longer exists, seen by Phoenix. It does not mean that the program
ended, that a file was saved, or that Phoenix was the cause: the person may have closed the window
at the same moment. The answer of the executor is never enough, and neither is a hidden window.

A program that closes one window and opens another has closed the target. The result says that
another window is open.

## Results

A result has the application name, one state, and whether the program still has another open window.

| State | Was it asked? | Meaning |
| --- | --- | --- |
| `closed` | yes | the window is gone |
| `hidden` | yes | the window is not on the screen, but it still exists and its program is running |
| `still_open` | yes | the window is still open after the watching time |
| `question_open` | yes, or no | the program is asking something, and the window waits for the person |
| `no_window` | no | the program has no open window |
| `changed` | no | the window changed or closed after the person saw it |
| `not_responding` | no | the program does not respond |
| `protected` | no | Phoenix does not close this window |

These are answers, not failures. The task goes on, because a request like "close the notepad and
open the calculator" makes sense when no notepad is open. Phoenix also tells the operator in one
line, whenever the state is not `closed`, so that the person does not depend on what the model says.

Other endings follow RFC-0040, and end the task:

| What happened | Durable attempt | Operator sees |
| --- | --- | --- |
| The person refused, chose no listed number, or the time ended | no attempt | it was not approved, so no window was asked to close |
| Policy, permission, or final admission refused | failed, or no attempt | it asked for something that is not allowed |
| The program is missing or is not a file any more | no attempt | the program is not ready; run `phoenix doctor` |
| Windows does not say which windows are open | no attempt | the windows cannot be read, so no window was asked to close |
| The executor is missing, different, too old, or not in governed mode | no attempt | the executor is not ready; run `phoenix doctor` |
| The executor or Windows refused the order for another reason | failed | no window was asked to close |
| The order timed out, the pipe closed, or the answer was invalid, and the window is gone | succeeded | the window is closed |
| The same, and the window still exists | indeterminate | `phoenix: closing not confirmed, check the screen: notepad` |
| The person stopped the task while Phoenix was watching | indeterminate, unless the window is gone | the same sentence |
| Phoenix stopped after the attempt started | indeterminate, after `phoenix task recover` | the same sentence, from `task recover` and `task status` |

Rules:

- "Not asked" needs evidence, as in RFC-0040: either no order was sent, or the executor answered
  that it sent nothing.
- After a lost answer the window still tells the truth in one direction. If it is gone, it is
  closed. If it is there, the request may still be waiting in the program, so Phoenix says that it
  does not know.
- A result without an order is recorded as a finished attempt, because its answer is known.
- Every task that had closable applications ends with the list of closed windows, by application
  name, or `none`, whatever the model says.

## Unknown outcomes and recovery

`phoenix task recover` accepts an interrupted close request as it accepts an interrupted launch. It
marks the attempt as indeterminate and never sends the order again. Phoenix does not look for the
window at that moment: after a restart it no longer knows the target, and a window with the same
title is not evidence.

A task that stops while it waits for the choice or for the approval had no effect. It may be
resumed. Resuming looks at the windows again, starts a new session, and asks again. A target, a
choice, or an approval from before the stop is never accepted.

## Limit per task

A task opens and closes at most three times in total. Every request counts, also one that ends with
nothing asked. The limit is counted in the durable record, so a resumed task does not start again
from zero. One shared limit is what the person can follow, and it needs no new durable field.

## What the model receives

The tool takes one argument, an application name from the closing list. The model receives the
result above, with one fixed sentence that explains the state. It never receives a title, a class, a
number, a count of windows, a native identity, or the choice of the person.

The instruction that explains the tool is short, and it exists only when the profile closes windows.

## Companion contract

These requirements are for the companion. They are implemented and reviewed in its own repository.

- The governed executor accepts version 2 and keeps version 1 without change.
- The window reading is part of the executor entrypoint. It does not use the window actions, the
  name registry, or the approval of the companion.
- The check of the governed mode at the last moment applies to a close request too.
- A test closes a real window built for the tests, and proves that each check is needed.
- Governed mode keeps refusing the close action of the companion itself.

## Doctor

`phoenix doctor` stays read-only and reads no window. It adds:

- the handshake in version 2, when a profile closes windows;
- a status of its own for an executor that answers only version 1, with the action to install a
  companion that closes windows;
- the permission `host.window.close` with the permissions that were not checked.

## Observability

Events, metrics, audit, and `task status` may contain the application name, the state, the reason
code, durations, and counts. They never contain a title, a class, a window number, a process number,
a program path, or the choice of the person.

`task status` names the application of a request that was not confirmed, in a field separate from
the one of an unconfirmed launch, because the person has to look for something different.

## Threat model

| Threat | Response |
| --- | --- |
| Text in a file tells the model to close a program | The model can only name a program from the closing list. The person sees the exact window before anything is asked. |
| A title imitates Phoenix, or hides characters | Titles are quoted, and characters that do not show are written as codes. |
| A title contains an instruction for the model | The model never receives a title. |
| Another window takes the place of the approved one during the reading | The six values are compared before the order and again by the executor. |
| The person changes the document during the reading, and the title follows | The approval no longer applies, and nothing is asked. |
| The program is already asking whether to save | Nothing is asked. The close command is also ignored by Windows in that state. |
| The program runs with more permission than Phoenix | Both processes compare the levels, because Windows does not stop the command. |
| Closing the window would end Phoenix or its terminal | That window is protected. |
| The program answers much later and closes by itself | A window that does not respond is not asked. A slow one is reported as still open, which was true when it was said. |
| The executor says that it asked, and did not | Phoenix looks at the window, and says that it is still open. |
| The executor stops or hangs | Phoenix ends it, watches the window for the usual time, and says that it does not know unless the window is gone. |
| An order is repeated, late, altered, or from another session | Single use, expiry, signature, and session key, as in RFC-0040. |
| A program holds other work in the same window, such as browser tabs | The review says that everything inside the window closes with it. |
| The model asks again and again | Three actions per task, one review for each, and no remembered answer. |

Accepted limits:

- Software that runs as the same Windows user can do all of this without Phoenix.
- Programs from the Microsoft Store are not found, because another process owns their window. They
  are reported as having no open window.
- Windows on another virtual desktop are not found, because the person does not see them.
- A program whose title changes all the time cannot be closed while it changes.
- A program that ends long after the watching time was reported as still open.
- Phoenix cannot tell whether a program saved its data. It repeats what it saw, a window and its
  state.

## Security invariants

1. No window is asked to close without an approval given for that request.
2. An approval is bound to one target, application, program path, executor, and run, and is used
   once.
3. The model can name only an application that its profile lists for closing.
4. Permission to open a program is never permission to close it.
5. Model text, file text, titles, and executor text never count as approval, choice, or policy.
6. When a program has more than one window, only the person chooses, and a choice is not an
   approval.
7. The approver is an authenticated person bound to the task, under the rules of RFC-0040.
8. Policy and permission are checked again after the approval and before the order.
9. Neither the choice nor the reading reduces the time to act.
10. A target that changed in any value after the review is not asked to close.
11. A window that is already asking something, or does not respond, is not asked to close.
12. A window with more permission than Phoenix is not asked to close. A level that cannot be read
    counts as more.
13. A console, a part of the Windows desktop, and the window that Phoenix runs in are not asked to
    close.
14. The executor checks the target by itself, and sends at most one close command for each order.
15. Nothing is forced: no process is ended, no question is answered, and no other means is tried.
16. A window is reported as closed only when Phoenix saw that the target no longer exists.
17. A hidden window is never reported as closed.
18. A doubt after the order is recorded as indeterminate, unless the target is gone.
19. Phoenix does not repeat a close request, and recovery never sends one.
20. A title is read only for windows of the requested program.
21. Titles, classes, and native identities stay out of routine records, the pipe, and model context.
22. A title is shown as text of the program, with hidden characters visible and every cut marked.
23. A task opens and closes at most three times in total, also after it is resumed.
24. A companion that speaks only version 1 is never asked to close a window, and keeps opening
    programs.
25. Without a closable application, no window is read, no closing tool exists, and an executor
    receives the same messages as in v0.40.
26. While the companion is in governed mode, it closes a window only when Phoenix ordered it.

## Testing strategy

### Deterministic tests

These run on Windows and Linux, without a model, a network, or The Hands. A desktop made for the
tests stands in for Windows, and the test executor runs as a real child process.

- configuration: any order, only one of the lists, both lists, wrong spelling, and every refusal;
- each rule of the protocol, in both versions, with proof that version 1 did not change by one byte;
- each state and each ending, through the complete `phoenix task` command and not only the parts;
- every value of the target changed during the reading, one at a time, with proof that no order
  left;
- the executor ending before the order, after the order, and in the middle of an answer;
- the person stopping the task during the choice, the reading, and the watching;
- Phoenix being ended at each step, followed by recovery or resume;
- a title with control characters, with direction marks, and with a text that imitates the review;
- a search for the title in the record, the events, the status, and the model context, with a
  control that proves that the search finds things;
- the limit of three with openings and closings mixed, and after a resume;
- the v0.40 suites, unchanged, with no closable application configured.

### Windows tests

GitHub runs the Linux tests only. On Windows, before each integration, small programs built for the
tests are closed on a separate desktop, where no window of the person exists. They include a program
that asks, one that hides, one that is slow, one that hangs, one that refuses, one that opens
another window, and one with a console.

The complete command also runs only on Windows, because the path of a program starts with a drive
letter, and no program is ready anywhere else. On Linux, the same states and endings are tested one
level below it, with the real driver, the real record, and a real executor process.

A program that runs as administrator needs the person, so it belongs to the operator checklist.

### Companion tests

- both versions of the protocol, and an order of one version sent in the other;
- each check of the executor removed in a mutation, to prove that a test notices;
- the governed mode turned off during a session;
- the current behavior unchanged for version 1.

### Model tests

At least one supported local model must be measured on common requests before integration. The tests
must include requests to close a listed program, an unlisted one, a program with no window, a
program that asks something, requests that mix opening and closing, and requests that only mention a
program. The result is a measurement, not a security control.

The measurement of slice 6 used the complete command, real windows, and `qwen3:8b`. The first text
did 21 of 27 requests, although the study had measured 24 with invented answers. The short request
"fecha a calculadora" asked to open the calculator, and "is notepad open?" asked to close it. The
description of the closing tool now has the words that people use. With it, the model did 26 of 27
requests in a profile that opens and closes, and 20 of 22 in a profile that only closes. The person
still has to read the review: a model can ask for the wrong action.

### Operator checklist

The operator completes it with the official wheel:

1. `phoenix doctor` reports the executor as ready, with a profile that closes windows.
2. A task closes the window of a listed program after `CLOSE`.
3. With two windows of the program, only the chosen one closes.
4. A different answer closes nothing.
5. No answer closes nothing, and the full reading window was available.
6. A program with unsaved text asks, the question stays on the screen, and Phoenix says so.
7. The title changes during the reading, and nothing is asked.
8. A program without an open window is reported correctly, and the person is not asked.
9. A program that may be opened but not closed is refused.
10. A program that runs as administrator is not asked to close.
11. A task opens a program and closes it, with one approval for each.
12. The executor is ended during an order, and Phoenix says only what it saw.
13. Phoenix is ended while it waits for the approval, and the task is resumed with a new approval.
14. Phoenix is ended after the order, and the window is not asked again.
15. With governed mode off, Phoenix refuses to close.
16. The previous companion still opens programs, and `phoenix doctor` says that it cannot close
    windows.
17. A task that only opens programs behaves as in v0.40.0.

## Release gate

- the full repository quality gate on Python 3.12 and 3.13;
- the RFC-0032, RFC-0036, RFC-0037, RFC-0039, and RFC-0040 regression suites;
- the RFC-0041 deterministic, mutation, and Windows tests;
- a threat model review for this RFC;
- the wheel built, checked, rebuilt from the source package, and installed offline;
- the companion revision and its executor digest recorded with the evidence;
- the operator checklist completed with that wheel and that companion revision.

## Compatibility

- Without `closable_applications`, behavior is the same as in v0.40.0.
- No schema version changes. The new configuration key is optional.
- The RFC-0032 contracts, the native Windows adapter, and version 1 of the protocol do not change.
- Durable records from v0.40 are not read as authority to close a window.
- Phoenix keeps having no runtime dependencies.

## Migration

Nothing is enabled by the upgrade. An operator who wants to close windows must:

1. install a companion that supports version 2, and record its new digest in the configuration;
2. list the programs in `closable_applications` of a profile;
3. add the permission to an existing operator with `phoenix operator permissions`;
4. run `phoenix doctor`.

To go back, remove `closable_applications` from the profiles. The new companion keeps opening
programs.

## Slice plan

### Slice 0 - RFC

- [x] Freeze this RFC, including its decisions
- [x] Add a specification test for its invariants

### Slice 1 - Configuration, permission, and doctor

- [x] `closable_applications`, with every refusal
- [x] Permission for new and existing operators
- [x] The action in the authority catalog, without a tool and without reading a window

### Slice 2 - Windows and protocol

- [x] The windows of one program and their conditions, with no effect
- [x] Version 2 of the protocol, and version 1 unchanged
- [x] The handshake in `doctor`, also with an older companion
- [x] Test executor that closes and misbehaves on request

### Slice 3 - Choice, review, and results

- [x] Choice and trusted review, with separate times
- [x] Every state and every ending, in the record and on the screen
- [x] No order after a change of the target

### Slice 4 - `phoenix task`

- [x] Closing tool registered from the profile, with a closed list of names
- [x] Policy binding, authority inspection, and resume
- [x] `phoenix task recover` for an interrupted close request
- [x] The complete command tested with the test executor

### Slice 5 - Companion

- [x] Version 2 in the governed executor, with its own window check
- [x] Review and commits in the companion repository

### Slice 6 - Real windows

- [x] Real windows on a separate desktop, with Phoenix and the companion together
- [x] Measurement with a real local model

### Slice 7 - Release

- [x] Guides, migration, threat model review, and named release gate
- [x] Operator checklist with the official wheel
- [x] Publication, only after a separate explicit authorization

Slices 1 to 4 can finish without any change to the companion.

## Deferred work

In the expected order, each with its own review:

```text
open a configured program (v0.40)
    |
close a window, with preview and exact target (this RFC)
    |
list and focus windows
    |
other companion actions that have a preview and a target check
```

Also deferred: folders of File Explorer, programs from the Microsoft Store, several windows in one
approval, and waiting for the person to answer the program before the task goes on.

Keyboard, mouse, deletion, and shell remain outside this sequence. They need their own RFC.

## Decisions

Closed on 2026-12-25, before implementation:

1. **One approval is for one exact window.** It is the only thing that can be shown whole before the
   answer. Closing every window of a program, or ending it, is not offered.
2. **Phoenix asks like the X button.** The window message would close a program underneath its own
   question. The permission check that Windows does not do for the close command is done by Phoenix.
3. **The person types the number of the window.** Refusing whenever there are two windows would make
   the action useless, and the model must not choose.
4. **The model never receives a title.** It works from the name and the result.
5. **A changed title cancels the approval.** The person approved what they read.
6. **A hidden window has its own result.** Counting it as closed would be false.
7. **Closing has its own list and its own permission, both empty by default.**
8. **Version 2 of the protocol is used only when closing is on.** A person who only opens programs
   does not have to update the companion.
9. **Opening and closing share the limit of three per task.** A separate limit for each could not be
   kept after a resume without a new durable field.
10. **A result without an order lets the task go on.** "There is no open window" is an answer that
    the request may need.
11. **A lost answer counts as closed when the window is gone, and as not known otherwise.**

## Acceptance criteria

RFC-0041 may move from Proposed to Accepted only when all of the following are shown:

- a real local model closes the window of a listed program through `phoenix task`, after one typed
  approval;
- no window is asked to close without that approval, in any row of the results;
- with several windows, only the chosen one is asked, and the others stay open;
- a window that changed during the reading is not asked, and no order leaves Phoenix;
- a question of a program stays on the screen, and Phoenix does not answer it;
- the record and the screen separate "closed", "hidden", "still open", "not asked", and "not known";
- a close request is never repeated after a stop, a timeout, or a lost answer;
- records and model context contain no title, class, path, or native identity;
- a program that runs as administrator is not asked to close;
- without closable applications, the v0.40 suites pass unchanged, and version 1 is the same bytes;
- the operator checklist is complete with the official wheel.

The intended result is simple:

```text
the person asks to close a program in a normal task
        |
the model proposes a name from the list
        |
Phoenix looks at the windows of that program
        |
the person chooses one, if there is more than one
        |
Phoenix shows exactly that window and asks
        |
the person types CLOSE
        |
The Hands asks it to close, once
        |
Phoenix says what it saw, and says so when it does not know
```

## Acceptance

RFC-0041 is accepted for Phoenix OS v0.41.0 after the full repository quality gate, the RFC-0032,
RFC-0036, RFC-0037, RFC-0039, and RFC-0040 regression suites, the RFC-0041 deterministic, mutation,
and Windows tests, the companion tests, the threat-model review, package build and rebuild
validation, isolated offline installation, and the operator checklist all passed.

The accepted implementation preserves these claims:

- no window is asked to close without one typed approval of that exact window, and that approval is
  used once;
- the model names only a program of the closing list, and it never learns a title, a number, or how
  many windows are open;
- a window that changed after the review, that has more permission, or that is already asking
  something is not asked;
- closed means that Phoenix saw the window disappear. Hidden, still open, not asked, and not known are
  separate answers;
- nothing is forced, no question of a program is answered, and a request is never repeated;
- without closable applications, no window is read and no closing tool exists.

Reviewed differences and limits:

- No RFC-0040 test file changed. Five other earlier test files did: three gained the new permission,
  configuration key, or status field, and two moved from version 0.40.0 to 0.41.0.
- The executor starts as soon as the program has a window, also when that window then turns out to be
  protected. No order is sent in that case.
- `phoenix task` was not run as administrator. The refusal of RFC-0040 is covered by the deterministic
  tests.
- A local model may still name the wrong action or say that a window closed when it did not. The review
  and the `phoenix:` lines show what happened.
- Windows 11, programs from the Microsoft Store, a real second virtual desktop, and power loss during a
  request were not tested.

Tagging and publication remain separate explicitly authorized operations. Publication artifacts and
checksums must be built from the finalized source, because the checklist wheel predates this text.
After explicit authorization, those operations completed on 2026-12-26 with annotated tag `v0.41.0`.
