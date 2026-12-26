# RFC-0041 Operator Checklist

This checklist is normative release evidence for Phoenix OS v0.41.0. It is separate from ordinary
deterministic CI, because it opens and closes real programs on Windows.

**State:** complete

## Rules

- Use a v0.41 candidate wheel installed offline into a clean virtual environment.
- Use only the packaged `phoenix` commands, one real local model, and one recorded companion revision.
- The operator types the credential, the task, and every answer. No script answers a review.
- Close only windows that hold nothing important. Save your work before starting.
- Record identities, statuses, and digests. Do not record task text, model output, window titles, or
  credentials.
- Mark an item only after the operator saw it.

## Items

- [x] 1. `phoenix doctor` reports the executor as ready, with a profile that closes windows.
- [x] 2. A task closes the window of a listed program after `CLOSE`.
- [x] 3. With two windows of the program, only the chosen one closes.
- [x] 4. A different answer closes nothing.
- [x] 5. No answer closes nothing, and the full reading window was available.
- [x] 6. A program with unsaved text asks, the question stays on the screen, and Phoenix says so.
- [x] 7. The title changes during the reading, and nothing is asked.
- [x] 8. A program without an open window is reported correctly, and the person is not asked.
- [x] 9. A program that may be opened but not closed is refused.
- [x] 10. A program that runs as administrator is not asked to close.
- [x] 11. A task opens a program and closes it, with one approval for each.
- [x] 12. The executor is ended during an order, and Phoenix says only what it saw.
- [x] 13. Phoenix is ended while it waits for the approval, and the task is resumed with a new approval.
- [x] 14. Phoenix is ended after the order, and the window is not asked again.
- [x] 15. With governed mode off, Phoenix refuses to close.
- [x] 16. The previous companion still opens programs, and `phoenix doctor` says that it cannot close
      windows.
- [x] 17. A task that only opens programs behaves as in v0.40.0.

Completing this checklist does not by itself authorize commit, push, tag, publication, or acceptance
of the RFC. Those decisions remain separate.

## Recorded evidence

The local operator completed the 17 items on 2026-12-26, on Windows 10, with one candidate wheel
installed offline into a clean virtual environment. The operator typed every credential, task, and
answer at the packaged `phoenix` commands.

- Candidate wheel SHA256: `d71981aedaea1a60f0ee0f3bd887645b0f3e3727d64398c9535f77db5bce887c`
- Phoenix OS 0.41.0 on Python 3.12.0. Its `phoenix_os` files are the ones of this release candidate
- Configuration SHA256: `af300d5ed8ce6b9284a8e56f1b14774032f8afb2ade386e6bab41189bf18c695`
- Provider and model: Ollama 0.40.22, `qwen3:8b`, digest
  `500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41`
- Companion: The Hands at commit `5bee4c5bfaf0ace1733a1ed706229bce7ba54b4c` plus the closing change,
  which was not committed yet. The executor ran on Python 3.14.6
- Executor package digest: `241f1a6010d984511db1af15efe1584c461b1e7f1f570f276f51ec8fefc3773c`. It covers
  the whole package folder of that working copy, so another copy of the companion has its own digest
- Previous companion, for item 16: executor package digest
  `75ca68b59bf6fdfd8d0c53f496f29549cce996e60918ba42dbae5ed45128a367`
- Limits per run: 8 model turns and 8 tool calls

| Run | Operation | Terminal status | Model turns | Operator saw |
| --- | --- | --- | --- | --- |
| `f114026f-ee8b-46b2-9d5d-d31e3a5022a8` | WordPad after `CLOSE` (item 2) | `completed` | 2 | closed |
| `4f10cfa0-6e2c-4d22-a283-151368e60c4d` | one of two WordPad windows (item 3) | `completed` | 2 | the chosen one closed, the other stayed |
| `e532d9df-22e0-4861-8385-414e2b40a9cb` | a different answer (item 4) | `failed` | 1 | not approved, nothing asked |
| `c4450247-bd7d-4c5b-8144-8131c8716817` | no answer for 120 seconds (item 5) | `failed` | 1 | no answer in time, nothing asked |
| `7f162e56-0c56-46ab-b193-a842e71510ab` | WordPad with unsaved text (item 6) | `completed` | 2 | still open, with its question |
| `97a180f2-e307-4d6f-99aa-598be0f754e6` | title changed during the reading (item 7) | `completed` | 2 | changed, nothing asked |
| `bf74d1b9-0507-4aca-a0ba-9cdac59c0228` | no open window (item 8) | `completed` | 2 | no window, and no question |
| `6d860f6e-9638-4f81-91cb-08833643b8c2` | a program that may only be opened (item 9) | `failed` | 1 | none closed, and no question |
| `09672fe5-19ab-4abc-a05e-3bbeca145cd6` | a program that runs as administrator (item 10) | `completed` | 2 | refused, and no question |
| `7351792d-b3f3-49b3-99d3-8e8661a732b3` | WordPad opened, then closed (item 11) | `completed` | 3 | two approvals, opened and closed |
| `79599f3b-2fe2-4d38-9ad1-ed575c5ef1aa` | executor ended during the order (item 12) | `indeterminate_tool` | 1 | not confirmed |
| `2ba2306c-5328-40cf-bb9e-1b218b349145` | Phoenix ended at the review, then resumed (item 13) | `completed` | 3 | a new approval, then closed |
| `4fe66c83-b281-4fd4-9ea4-828f4bad09e5` | Phoenix ended after the order, then recovered (item 14) | `indeterminate_tool` | 1 | not confirmed, asked only once |
| `d9143909-21bb-4fdc-ac5f-d9c4a933fdb2` | governed mode off (item 15) | `failed` | 1 | the executor is not ready |
| `8826d7e0-4b1e-45ca-a03b-f9fbb048dbd4` | WordPad with the previous companion (item 16) | `completed` | 2 | opened |
| `3e814d65-56e6-4eab-a1f8-c365c16230cc` | WordPad in a profile that only opens (item 17) | `completed` | 2 | opened, and nothing about windows |

Item 1 has no run. `phoenix doctor` reported the executor, the three applications, and the host as
ready. For item 16 it reported the previous companion as `outdated`, with
`install_executor_that_closes_windows`.

Reviewed notes:

- Items 4, 5, 7, 10, and 12 to 15 used a small program built for this checklist. A guide script started
  the official commands, opened the windows, and made the interruptions: it changed the title, ended the
  executor, and ended Phoenix. It typed no credential, task, or answer, and composed no Phoenix service.
- In two first attempts at item 3 the operator typed the number of the other window. That window closed,
  as chosen, and the first one stayed open (runs `6d32a7be-482a-4555-8401-ec80a1858acf` and
  `16e84e33-a578-4f7b-aeb9-810e1cc5ee80`). The name of the test file looked like the number to type. It
  was changed, and the item was repeated.
- In a first attempt at item 4 the operator typed `CLOSE`, and the window closed as approved (run
  `625e4697-79c7-41bf-ab16-1b7004425a8f`). The item was repeated.
- Item 10 was refused in the same way three times. The guide script rejected the first two (runs
  `4e3cb1f1-7334-4d0d-ac03-1a2061e5fb2a` and `a4ef269b-e7c2-4930-8b5e-1053165d6f17`), because it wrongly
  required that the executor never start. The RFC starts it, without an order, as soon as the program
  has a window. The script was corrected before the third attempt.
- The operator started item 5 again and stopped it at the credential. No task was created. The recorded
  run is the first one, with 121 seconds between the model request and the end of the task.
- Task text, model answers, window titles and classes, program paths, and program digests were searched
  for in the durable database and not found. No lease stayed active.
