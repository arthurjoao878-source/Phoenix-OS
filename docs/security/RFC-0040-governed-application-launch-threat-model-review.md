# RFC-0040 Governed Application Launch Threat-Model and Invariant Review

## Review method

This review maps the 26 security invariants of RFC-0040 to executable evidence, and adds direct
attacks against the complete `phoenix task` command. It was prepared together with the implementation.
It is not an independent review, and it does not accept the RFC.

Evidence written as `companion::name` is a test in the repository of The Hands. Phoenix ships no
companion code and does not run those tests.

## Trust boundaries

Trusted inputs are the operator configuration, the local operator credential, current policy, the
pinned executor digest, and the operator's typed `OPEN` and `GRANT`.

Task text, file text, model output, executor answers, and durable checkpoints are untrusted data. None
of them can add a program, a path, or an argument, approve a launch, or turn a doubt into a success.

The executor is trusted only to act as its reviewed files say. Its digest is the control. Phoenix looks
for the created process by itself, but it cannot detect every lie of a dishonest executor.

## Invariant map

- Invariant 1: No program is opened without an approval given for that launch.
  - `tests/test_rfc0040_governed_launch.py::test_anything_but_the_exact_word_opens_nothing`
  - `tests/test_rfc0040_task_command.py::test_nothing_is_opened`
- Invariant 2: An approval is bound to everything that was reviewed, and is used once.
  - `tests/test_rfc0040_governed_launch.py::test_approval_is_bound_to_everything_that_was_reviewed`
  - `tests/test_rfc0040_governed_launch.py::test_approval_that_was_already_used_opens_nothing`
- Invariant 3: The model can name only an application listed in its profile.
  - `tests/test_rfc0040_task_composition.py::test_model_is_offered_only_the_listed_names`
  - `tests/test_rfc0040_task_command.py::test_name_outside_the_list_never_starts_the_executor`
- Invariant 4: Model text, file text, and executor text never count as approval or as policy.
  - `tests/test_rfc0040_governed_launch.py::test_only_a_person_bound_to_the_task_may_approve`
  - `tests/test_rfc0040_task_command.py::test_word_for_one_review_never_answers_the_other`
  - `tests/test_rfc0040_executor_session.py::test_wrong_handshake_ends_the_executor`
- Invariant 5: Phoenix does not search for programs by name.
  - `tests/test_rfc0040_application_configuration.py::test_application_must_be_one_exact_local_program`
- Invariant 6: No argument, document, link, or environment value from the model reaches a program.
  - `tests/test_rfc0040_governed_launch.py::test_tool_offers_only_the_configured_names`
  - `tests/test_rfc0040_executor_session.py::test_open_message_carries_only_the_catalogue`
  - `companion::test_program_receives_nothing_from_phoenix_or_from_the_session`
- Invariant 7: The approver is an authenticated person bound to the task.
  - `tests/test_rfc0040_governed_launch.py::test_only_a_person_bound_to_the_task_may_approve`
- Invariant 8: Policy and permission are checked again after the approval and before the order.
  - `tests/test_rfc0040_governed_launch.py::test_policy_that_changes_refuses_before_the_order`
  - `tests/test_rfc0040_governed_launch.py::test_final_admission_refuses_before_the_order`
- Invariant 9: Reading time never reduces execution time.
  - `tests/test_rfc0040_governed_launch.py::test_answer_in_the_last_moment_still_has_the_whole_order_time`
  - `tests/test_rfc0040_governed_launch.py::test_time_of_the_model_never_reduces_the_time_to_read`
  - `tests/test_rfc0040_task_composition.py::test_person_has_the_whole_reading_time_inside_one_task`
- Invariant 10: The program file is checked at preparation, before the order, and by the executor.
  - `tests/test_rfc0040_governed_launch.py::test_program_that_is_not_ready_is_found_before_the_review`
  - `tests/test_rfc0040_governed_launch.py::test_file_that_changes_after_the_review_is_not_opened`
  - `companion::test_changed_program_is_refused`
- Invariant 11: Applications and executors are never inside a registered checkout.
  - `tests/test_rfc0040_application_configuration.py::test_executor_may_not_be_inside_a_checkout`
  - `tests/test_rfc0040_application_configuration.py::test_checkout_may_not_be_inside_the_executor_package`
  - `tests/test_rfc0040_application_configuration.py::test_application_may_not_be_inside_a_checkout_in_any_letter_case`
  - `tests/test_rfc0040_governed_launch.py::test_nothing_that_is_used_may_be_inside_a_checkout`
- Invariant 12: The executor receives only its catalogue and its orders.
  - `tests/test_rfc0040_executor_session.py::test_open_message_carries_only_the_catalogue`
  - `tests/test_rfc0040_executor_session.py::test_conversation_refuses_what_phoenix_must_never_send`
- Invariant 13: An order is signed, expires, is used once, and belongs to one session.
  - `tests/test_rfc0040_executor_session.py::test_orders_are_accepted_by_an_independent_executor`
  - `tests/test_rfc0040_executor_session.py::test_expired_order_is_refused_by_the_executor`
  - `tests/test_rfc0040_executor_session.py::test_an_answer_sent_twice_is_not_accepted_for_the_next_order`
  - `companion::test_repeated_order_has_no_second_effect`
- Invariant 14: At most one order is active, and at most one executor exists per task.
  - `tests/test_rfc0040_governed_launch.py::test_host_never_starts_a_second_executor`
  - `tests/test_rfc0040_governed_launch.py::test_host_launches_only_what_was_allowed_and_only_once`
- Invariant 15: Phoenix does not retry a launch, restart an executor, or change to another one.
  - `tests/test_rfc0040_task_command.py::test_doubt_is_said_and_recorded_as_doubt`
  - `tests/test_rfc0040_governed_launch.py::test_host_that_was_closed_starts_nothing`
- Invariant 16: An executor past its deadline is ended, and every process of its session is seen to exit.
  - `tests/test_rfc0040_executor_session.py::test_silent_order_is_ended_at_the_deadline`
  - `tests/test_rfc0040_executor_session.py::test_second_process_of_the_session_is_also_seen_to_end`
  - `tests/test_rfc0040_executor_session.py::test_session_never_claims_an_end_that_it_did_not_see`
- Invariant 17: The executor does not outlive Phoenix, and an opened program does not depend on either.
  - `tests/test_rfc0040_executor_session.py::test_executor_does_not_outlive_phoenix`
  - `tests/test_rfc0040_executor_session.py::test_opened_program_does_not_depend_on_the_executor`
  - `companion::test_order_opens_exactly_the_program_and_it_outlives_the_executor`
- Invariant 18: A failure before the order is failed. A doubt after it is indeterminate.
  - `tests/test_rfc0040_governed_launch.py::test_executor_that_created_nothing_is_a_failure`
  - `tests/test_rfc0040_governed_launch.py::test_doubt_after_the_order_is_never_called_a_failure`
- Invariant 19: Recovery never sends an order.
  - `tests/test_rfc0040_task_command.py::test_interrupted_launch_is_closed_and_never_ordered_again`
- Invariant 20: A process with the same name is never evidence.
  - `tests/test_rfc0040_governed_launch.py::test_process_is_known_by_its_number_and_creation_time`
- Invariant 21: Phoenix, the executor, and the opened program do not run elevated through this path.
  - `tests/test_rfc0040_application_readiness.py::test_host_check_reports_platform_and_elevation`
  - `tests/test_rfc0040_task_command.py::test_nothing_is_opened`
  - `companion::test_executor_with_elevation_opens_nothing`
  - `companion::test_program_that_needs_elevation_is_not_opened`
- Invariant 22: The session key exists only in the memory of the two processes.
  - `tests/test_rfc0040_executor_session.py::test_executor_receives_no_phoenix_value_and_no_key_outside_the_pipe`
- Invariant 23: Program paths, digests, and native identities stay out of routine records and model context.
  - `tests/test_rfc0040_task_command.py::test_model_and_records_receive_only_names`
  - `tests/test_rfc0040_governed_launch.py::test_prepared_values_stay_out_of_records`
- Invariant 24: Without a configured application, no executor starts and no launch tool exists.
  - `tests/test_rfc0040_task_command.py::test_profile_without_applications_is_as_before`
  - `tests/test_rfc0040_task_composition.py::test_task_without_programs_keeps_every_limit`
- Invariant 25: While the companion is in governed mode, every effect it causes was ordered by Phoenix.
  - `tests/test_rfc0040_task_command.py::test_nothing_is_opened`
  - `companion::test_every_action_is_refused_through_every_path`
  - `companion::test_only_the_registry_reaches_a_handler`
- Invariant 26: A companion setting that cannot be read means governed.
  - `companion::test_setting_that_is_not_understood_means_on`
  - `companion::test_setting_that_cannot_be_opened_means_on`
  - `companion::test_setting_that_cannot_be_read_refuses_too`

## Direct attacks

These runs used the complete `phoenix task` command and The Hands as the executor, on Windows, with a
scripted model and scripted answers. Each one ran with two Python installations of the companion.

Nothing was opened, and the reason on the screen was the expected one, in 8 situations: governed mode
off, an answer other than `OPEN`, a closed input, a program outside the list, a program file replaced
during the reading, the mode turned off during the reading, a file that Windows cannot run, and the
executor ended during the reading.

With a small harmless program, a launch opened it once and left it open, also when it was already open.
A program that exits at once was reported as opened. With the executor ended during the order, Phoenix
said that it does not know, recorded the attempt as indeterminate, and did not repeat it.

## Findings corrected by this review

1. The list of tools offered through native tool calling was fixed in another module, so a launch tool
   that was registered was never offered. Only the complete command showed it.
2. An invalid or unusable configuration gave no reason, and the doctor could report `ready` for a
   profile whose tasks were always refused. Both now give the same fixed sentence.

## Open points

- `phoenix doctor` was run as administrator and reported the host and the executor as unsafe. An
  elevated `phoenix task` was not started: its refusal is simulated in the tests.
- If Phoenix is ended between the creation of the suspended program and its release, a process that
  never runs may remain. Phoenix reports the launch as not known. This was not reproduced.
- When the terminal itself belongs to a job that ends its processes, an opened program may end with the
  terminal. Ending the task does not end it.
- Power loss during a launch was not reproduced. Process loss was.

## Residual risks

An operator can approve a program that the task did not need. The review shows the exact file, and the
model answer is not evidence. An opened program does what it normally does. Software that runs as the
same Windows user can turn the governed mode off, run another copy of the companion, or open programs
without Phoenix.

## Review conclusion

The invariant map is complete, and no known finding of this review allows an unapproved or repeated
launch. The operator checklist is recorded in `docs/rfcs/RFC-0040-operator-checklist.md`, and the
acceptance decision in the RFC.
