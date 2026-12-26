# RFC-0041 Approved Window Close Threat-Model and Invariant Review

## Review method

This review maps the 26 security invariants of RFC-0041 to executable evidence, and adds direct
attacks against the complete `phoenix task` command. It was prepared together with the implementation.
It is not an independent review, and it does not accept the RFC.

Evidence written as `companion::name` is a test in the repository of The Hands. Phoenix ships no
companion code and does not run those tests.

## Trust boundaries

Trusted inputs are the operator configuration, the local operator credential, current policy, the
pinned executor digest, the window list that Windows gives to Phoenix, and what the operator types: the
number of a window, `CLOSE`, and `GRANT`.

Task text, file text, model output, window titles, executor answers, and durable checkpoints are
untrusted data. None of them can add a program, choose a window, approve a request, or turn a doubt
into a success. A title is written by the program that owns the window, so it may imitate anything.

The executor is trusted only to act as its reviewed files say. Its digest is the control. It checks the
target again by itself, and Phoenix looks at the window by itself after the order.

## Invariant map

- Invariant 1: No window is asked to close without an approval given for that request.
  - `tests/test_rfc0041_governed_close.py::test_anything_but_the_exact_word_closes_nothing`
  - `tests/test_rfc0041_task_command.py::test_nothing_is_asked_to_close`
- Invariant 2: An approval is bound to one target, application, program path, executor, and run, and
  is used once.
  - `tests/test_rfc0041_governed_close.py::test_approval_is_bound_to_everything_that_was_reviewed`
  - `tests/test_rfc0041_governed_close.py::test_approval_that_was_already_used_closes_nothing`
- Invariant 3: The model can name only an application that its profile lists for closing.
  - `tests/test_rfc0041_task_composition.py::test_model_is_offered_only_the_names_of_the_closing_list`
  - `tests/test_rfc0041_task_command.py::test_name_outside_the_list_reads_no_window`
- Invariant 4: Permission to open a program is never permission to close it.
  - `tests/test_rfc0041_task_composition.py::test_opening_and_closing_are_separate_permissions_for_each_program`
  - `tests/test_rfc0041_governed_close.py::test_permission_to_open_is_not_permission_to_close`
  - `tests/test_rfc0041_window_close_service.py::test_no_other_permission_closes_a_window`
- Invariant 5: Model text, file text, titles, and executor text never count as approval, choice, or
  policy.
  - `tests/test_rfc0041_task_command.py::test_word_for_one_review_never_answers_the_other`
  - `tests/test_rfc0041_governed_close.py::test_executor_that_only_says_it_asked_is_not_believed`
  - `tests/test_rfc0041_window_close_review.py::test_no_configured_text_can_hide_or_add_anything`
- Invariant 6: When a program has more than one window, only the person chooses, and a choice is not
  an approval.
  - `tests/test_rfc0041_governed_close.py::test_only_the_person_chooses_between_windows`
  - `tests/test_rfc0041_governed_close.py::test_choosing_is_not_approving`
  - `tests/test_rfc0041_task_command.py::test_person_chooses_and_the_model_does_not_learn_it`
- Invariant 7: The approver is an authenticated person bound to the task, under the rules of
  RFC-0040.
  - `tests/test_rfc0041_governed_close.py::test_terminal_asks_only_for_the_closing_tool_and_a_bound_person`
  - `tests/test_rfc0041_governed_close.py::test_an_approver_needs_the_permission_to_close`
  - `tests/test_rfc0041_window_close_service.py::test_only_an_authenticated_caller_with_the_right_request_is_checked`
- Invariant 8: Policy and permission are checked again after the approval and before the order.
  - `tests/test_rfc0041_governed_close.py::test_policy_that_changes_refuses_before_the_order`
  - `tests/test_rfc0041_governed_close.py::test_final_admission_refuses_before_the_order`
- Invariant 9: Neither the choice nor the reading reduces the time to act.
  - `tests/test_rfc0041_governed_close.py::test_choice_does_not_reduce_the_time_to_read`
  - `tests/test_rfc0041_governed_close.py::test_answer_in_the_last_moment_still_has_the_whole_order_time`
  - `tests/test_rfc0041_task_composition.py::test_person_has_the_whole_choosing_and_reading_time_inside_one_task`
- Invariant 10: A target that changed in any value after the review is not asked to close.
  - `tests/test_rfc0041_governed_close.py::test_no_order_leaves_when_the_window_changed_during_the_reading`
  - `companion::test_any_other_value_is_another_window`
- Invariant 11: A window that is already asking something, or does not respond, is not asked to
  close.
  - `tests/test_rfc0041_governed_close.py::test_window_that_cannot_be_asked_needs_no_review`
  - `tests/test_rfc0041_window_view.py::test_a_program_that_stopped_answering_is_read_without_waiting`
  - `companion::test_window_with_an_open_question_is_not_asked`
- Invariant 12: A window with more permission than Phoenix is not asked to close. A level that
  cannot be read counts as more.
  - `tests/test_rfc0041_window_view.py::test_more_permission_or_an_unknown_one_protects_a_window`
  - `companion::test_real_executor_with_less_permission_asks_nothing`
- Invariant 13: A console, a part of the Windows desktop, and the window that Phoenix runs in are
  not asked to close.
  - `tests/test_rfc0041_window_view.py::test_a_window_that_phoenix_runs_in_is_protected`
  - `tests/test_rfc0041_window_view.py::test_the_owner_of_the_console_is_protected`
  - `tests/test_rfc0041_configuration.py::test_the_program_that_draws_the_desktop_may_be_opened_but_not_closed`
  - `companion::test_console_and_parts_of_the_desktop_are_protected`
- Invariant 14: The executor checks the target by itself, and sends at most one close command for
  each order.
  - `companion::test_exactly_the_approved_window_is_asked_once`
  - `companion::test_window_that_changed_after_the_approval_is_not_asked`
- Invariant 15: Nothing is forced: no process is ended, no question is answered, and no other means
  is tried.
  - `companion::test_window_that_stays_open_is_not_asked_again`
  - `companion::test_command_that_windows_refuses_is_not_repeated`
- Invariant 16: A window is reported as closed only when Phoenix saw that the target no longer
  exists.
  - `tests/test_rfc0041_governed_close.py::test_result_is_what_phoenix_saw`
  - `tests/test_rfc0041_governed_close.py::test_executor_that_only_says_it_asked_is_not_believed`
- Invariant 17: A hidden window is never reported as closed.
  - `tests/test_rfc0041_window_view.py::test_phoenix_sees_what_became_of_one_window`
  - `tests/test_rfc0041_task_command.py::test_window_that_is_not_closed_is_an_answer_and_the_task_goes_on`
- Invariant 18: A doubt after the order is recorded as indeterminate, unless the target is gone.
  - `tests/test_rfc0041_governed_close.py::test_lost_answer_with_the_window_still_there_is_not_known`
  - `tests/test_rfc0041_governed_close.py::test_lost_answer_with_the_window_gone_is_closed`
  - `tests/test_rfc0041_task_command.py::test_doubt_is_said_and_recorded_as_doubt`
- Invariant 19: Phoenix does not repeat a close request, and recovery never sends one.
  - `tests/test_rfc0041_task_command.py::test_interrupted_request_is_closed_and_never_repeated`
  - `tests/test_rfc0041_governed_close.py::test_host_closes_only_what_was_allowed_and_only_once`
- Invariant 20: A title is read only for windows of the requested program.
  - `tests/test_rfc0041_window_view.py::test_a_title_of_another_program_is_never_read`
  - `companion::test_window_of_another_program_is_protected_and_its_title_is_not_read`
- Invariant 21: Titles, classes, and native identities stay out of routine records, the pipe, and
  model context.
  - `tests/test_rfc0041_task_command.py::test_title_is_shown_to_the_person_and_goes_nowhere_else`
  - `tests/test_rfc0041_governed_close.py::test_prepared_values_stay_out_of_records`
  - `tests/test_rfc0041_executor_session.py::test_a_close_order_carries_six_values_and_no_text_of_the_program`
- Invariant 22: A title is shown as text of the program, with hidden characters visible and every
  cut marked.
  - `tests/test_rfc0041_window_close_review.py::test_every_hidden_character_is_written_as_a_code`
  - `tests/test_rfc0041_window_close_review.py::test_title_cannot_end_its_own_quotation`
  - `tests/test_rfc0041_window_close_review.py::test_every_cut_is_marked_with_the_whole_length`
- Invariant 23: A task opens and closes at most three times in total, also after it is resumed.
  - `tests/test_rfc0041_task_command.py::test_opening_and_closing_share_one_limit`
  - `tests/test_rfc0041_task_command.py::test_resumed_task_does_not_start_the_limit_again`
- Invariant 24: A companion that speaks only version 1 is never asked to close a window, and keeps
  opening programs.
  - `tests/test_rfc0041_executor_session.py::test_a_companion_that_only_opens_is_refused_before_any_order`
  - `tests/test_rfc0041_application_readiness.py::test_a_companion_that_only_opens_is_named_as_outdated`
  - `companion::test_version_1_does_not_know_how_to_close`
- Invariant 25: Without a closable application, no window is read, no closing tool exists, and an
  executor receives the same messages as in v0.40.
  - `tests/test_rfc0041_task_command.py::test_profile_that_only_opens_never_reads_a_window`
  - `tests/test_rfc0041_executor_session.py::test_a_session_that_only_opens_sends_the_same_bytes_as_the_published_version`
- Invariant 26: While the companion is in governed mode, it closes a window only when Phoenix
  ordered it.
  - `companion::test_mode_off_is_reported_and_no_window_is_asked`
  - `companion::test_governed_mode_asks_nothing_and_looks_at_nothing`

## Direct attacks

These runs used the complete `phoenix task` command and The Hands as the executor, with real windows on
a separate Windows desktop. The model and the answers of the person were scripted. 27 cases passed.

- Nothing was asked to close with a word other than `CLOSE`, governed mode turned off during the
  reading, the executor ended during the reading, a title that changed during the reading, a window
  that already had an open question, a program that stopped answering, and no open window.
- One window of three closed, and the others stayed open. One window of a program with two closed, and
  the program went on.
- Notepad with text that was not saved kept its question on the screen, and the file did not change. A
  program that hides its window was not reported as closed.
- With the answer of the executor lost, Phoenix reported what it saw: closed when the window was gone,
  and not known otherwise. It did not ask again.
- The previous companion was refused before any question, and `phoenix doctor` named it as outdated.

Other attacks ran in the tests with a simulated desktop: a number outside the list, a closed input, a
program that may only be opened, and titles with hidden characters or a false end of the quotation.

Every new protection was removed, one at a time: 113 in Phoenix and 42 in the companion. A test noticed
each one.

## Findings corrected by this review

1. Five protections had no test that noticed their removal, although every test passed. One of them is
   the check for a window on another virtual desktop. Each one has a test now.
2. The short request "fecha a calculadora" made the measured model ask to open the calculator. Nothing
   would open without `OPEN`, but the request was wrong. The description of the closing tool now has the
   words that people use.

## Open points

- A program that runs as administrator was simulated in the tests. The operator checklist started a real
  one, and its window was not asked.
- Another virtual desktop was simulated. Windows 11 and a 32-bit Python were not tested.
- Power loss during a request was not reproduced. Process loss was.

## Residual risks

An operator can approve the wrong window: two windows of a program may have the same title, and the
review then differs only in the order and the time of the program. Closing a window may lose what was
not saved, when the program does not ask. Between the last check and the command, a window can still
change, for less time than a person can notice. A window that closed by itself at the same moment is
reported as closed. Software of the same Windows user can close windows without Phoenix.

## Review conclusion

The invariant map is complete, and no known finding of this review allows an unapproved or repeated
request. The operator checklist is recorded in `docs/rfcs/RFC-0041-operator-checklist.md`, and the
acceptance decision in the RFC.
