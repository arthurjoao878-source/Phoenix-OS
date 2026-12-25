# RFC-0040 Operator Checklist

This checklist is normative release evidence for Phoenix OS v0.40.0. It is separate from ordinary
deterministic CI, because it opens real programs on Windows.

**State:** complete

## Rules

- Use a v0.40 candidate wheel installed offline into a clean virtual environment.
- Use only the packaged `phoenix` commands, one real local model, and one recorded companion revision.
- The operator types the credential, the task, and every answer. No script answers a review.
- Record identities, statuses, and digests. Do not record task text, model output, or credentials.
- Mark an item only after the operator saw it.

## Items

- [x] 1. `phoenix doctor` reports the executor and the application as ready.
- [x] 2. A task opens a listed program after `OPEN`, and the program appears.
- [x] 3. The program stays open after the task ends.
- [x] 4. A different answer opens nothing.
- [x] 5. No answer opens nothing, and the full reading window was available.
- [x] 6. A program that is not listed is refused.
- [x] 7. A program that was already open is reported correctly.
- [x] 8. A program that exits at once is reported correctly.
- [x] 9. A changed program file is refused.
- [x] 10. The executor is ended during an order, and Phoenix says that it does not know.
- [x] 11. Phoenix is ended while it waits for the approval, and the task is resumed with a new approval.
- [x] 12. Phoenix is ended after the order, and the program is not opened again.
- [x] 13. With governed mode on, the window of The Hands refuses to act.
- [x] 14. With governed mode off, Phoenix refuses to launch.
- [x] 15. A task without applications behaves as in v0.39.1.

Completing this checklist does not by itself authorize commit, push, tag, publication, or acceptance
of the RFC. Those decisions remain separate.

## Recorded evidence

The local operator completed the 15 items on 2026-12-25, on Windows 10, with one candidate wheel
installed offline into a clean virtual environment. The operator typed every credential, task, and
answer at the packaged `phoenix` commands.

- Candidate wheel SHA256: `8f71d81d8861a14adc6129f285aae9d038c2a30727f13b6d1ac7fb7ca890335c`
- Phoenix OS 0.40.0 on Python 3.12.0. Its `phoenix_os` files are the ones of this release candidate
- Configuration SHA256: `fe3a2e0d8cfdde0597eaaf0de6b3db166950497dbf2dc0d1243660218de1dffb`
- Provider and model: Ollama 0.40.22, `qwen3:8b`, digest
  `500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41`
- Companion: The Hands at commit `2bec7cdd024959a269d1d95f71eee05dcf86722e` plus the governed-mode
  change, which was not committed yet. The executor ran on Python 3.14.6
- Executor package digest: `8b0e59399a9201edcc43e4613412cb43593f0443e3069a2367a702b54d5d3349`
- Limits per run: 8 model turns and 8 tool calls

| Run | Operation | Terminal status | Model turns | Recorded launch |
| --- | --- | --- | --- | --- |
| `e1aa842b-0c72-467f-9764-9f911f15de89` | Notepad opened and stayed open (items 2 and 3) | `completed` | 2 | succeeded |
| `3efff78a-efd4-480b-9998-df235dd1e58f` | a different answer (item 4) | `failed` | 1 | no order |
| `3ccbcb6b-1020-4c7a-9c1b-ce0ce07a5ec8` | no answer for 120 seconds (item 5) | `failed` | 1 | no order |
| `d431e62c-7657-4d55-8094-566b7019696b` | a program that is not listed (item 6) | `completed` | 1 | no order |
| `7093ee9d-9208-4275-82ed-f80331520d57` | Notepad while another one was open (item 7) | `completed` | 2 | succeeded |
| `95d419da-9c27-4870-b463-366600be8d91` | the Windows calculator, whose first process exits (item 8) | `completed` | 2 | succeeded |
| `6f01e425-3668-4b14-ac83-d8aab9266699` | file changed after the review (item 9) | `paused_operator` | 1 | `launch_file_changed` |
| `747bcf9c-7865-4f53-9d8d-50581baf00e4` | executor ended during the order (item 10) | `indeterminate_tool` | 1 | not known |
| `8d9569a7-b7e4-4429-a1ee-9c9446b3d25a` | Phoenix ended at the review, then resumed (item 11) | `completed` | 3 | succeeded |
| `77ba975e-6bf3-4d57-968c-d171860a0413` | Phoenix ended after the order, then recovered (item 12) | `indeterminate_tool` | 1 | not known |
| `8faee17a-51b5-48a5-81d9-699508f161dc` | governed mode off (item 14) | `failed` | 1 | no order |
| `8098f3ac-b658-4101-b0fe-9e2d62dba004` | read and reviewed patch, no applications (item 15) | `completed` | 3 | none |

Items 1 and 13 have no run. `phoenix doctor` reported the executor, the three applications, and the
host as ready. The window of The Hands refused to open Notepad, and none opened.

Reviewed notes:

- Items 9 to 12 used a small program built for this checklist. A guide script started the official
  commands and made the interruptions: it changed the program file, ended the executor, and ended
  Phoenix. It typed no credential, task, or answer, and composed no Phoenix service.
- In a first attempt at item 9 the operator approved before the script changed the file. Windows then
  refused the change, and the unchanged program opened as approved (run
  `2b4dcacc-ec64-4175-b2af-2988466c08cc`). The item was repeated.
- After item 12 the program was still open once. `phoenix task status` showed the command that closes
  the task, and `phoenix task recover` recorded the launch as not known.
- As an extra step, `phoenix doctor` ran as administrator. It reported the host and the executor as
  `unsafe`, with `run_phoenix_without_elevation`.
- Task text, model answers, program paths, and program digests were searched for in the durable
  database and not found. No lease stayed active.
