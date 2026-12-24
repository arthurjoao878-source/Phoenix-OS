# RFC-0039 Usable Real-Task Operation Threat-Model and Invariant Review

## Review method

This review maps the 30 security invariants of RFC-0039 to executable evidence and adds direct
attacks against the checkout adapter and the composition used by `phoenix task`. It was prepared together with the
implementation. It is not an independent review, and it does not accept the RFC.

## Trust boundaries

Trusted inputs are the operator configuration, the local operator credential, the registered
checkout root and prefixes, current policy, and the operator's typed `PREPARE` and `APPLY`.

Task text, model output, tool arguments, checkout names and content, provider metadata, and
durable checkpoints are untrusted data. None of them can add a tool, widen a prefix, select a
path outside the checkout, or approve a change.

## Invariant map

- Invariant 1: The CLI grants no authority beyond the services it invokes.
  - `tests/test_rfc0039_task_authority_composition.py::test_task_authority_reuses_exact_policy_without_creating_rules`
- Invariant 2: Task text is untrusted data and cannot configure authority.
  - `tests/test_rfc0039_task_cli.py::test_task_run_rejects_raw_task_text_in_argv_without_echo`
  - `tests/test_rfc0039_task_policy_binding.py::test_exact_run_model_tool_workspace_and_cancel_resources_are_enforced`
- Invariant 3: Provider/model discovery is never authorization.
  - `tests/test_rfc0039_task_policy_binding.py::test_missing_explicit_permission_fails_before_any_registration`
- Invariant 4: Operator configuration is validated before protected execution.
  - `tests/test_rfc0039_operator_cli.py::test_duplicate_normalized_identifiers_fail_closed`
  - `tests/test_rfc0039_operator_cli.py::test_operator_configuration_rejects_oversized_document`
- Invariant 5: Active selection is server-owned after configuration admission.
  - `tests/test_rfc0039_operator_cli.py::test_model_controlled_or_credential_like_provider_fields_are_rejected`
- Invariant 6: Secrets are referenced, not embedded in ordinary config fields.
  - `tests/test_rfc0039_operator_cli.py::test_config_show_is_normalized_and_does_not_gain_secret_fields`
  - `tests/test_rfc0039_operator_bootstrap.py::test_bootstrap_rejects_mismatched_secret_without_echo`
- Invariant 7: `doctor` is read-only.
  - `tests/test_rfc0039_operator_cli.py::test_doctor_reuses_reviewed_ollama_diagnostic_boundary`
  - `tests/test_rfc0039_operator_cli.py::test_doctor_absent_config_is_content_free_and_does_not_probe_provider`
- Invariant 8: A checkout root is trusted configuration, never model-selected.
  - `tests/test_rfc0039_checkout_workspace.py::test_root_admission_rejects_relative_filesystem_root_and_noncanonical_symlink`
- Invariant 9: Registration alone grants no list, read, or patch authority.
  - `tests/test_rfc0039_checkout_authorization.py::test_checkout_authorizer_is_default_deny`
- Invariant 10: Discovery is bounded by `read_prefixes` and exact `workspace.list` authority.
  - `tests/test_rfc0039_checkout_workspace.py::test_list_is_one_level_deterministic_bounded_and_hides_unsafe_entries`
  - `tests/test_rfc0039_checkout_authorization.py::test_exact_list_and_read_policy_are_enforced`
- Invariant 11: Content enters a run only through a bounded current-run snapshot.
  - `tests/test_rfc0039_checkout_workspace.py::test_read_returns_exact_utf8_and_current_run_snapshot`
- Invariant 12: A list result is not read authority, and a read result is not patch authority.
  - `tests/test_rfc0039_task_policy_binding.py::test_checkout_projection_requires_explicit_list_read_and_patch_permissions`
- Invariant 13: The model sees logical paths, never ambient host-path authority.
  - `tests/test_rfc0039_checkout_workspace.py::test_registration_is_content_free_and_resources_use_only_logical_identity`
  - `tests/test_checkout_logical_names.py::test_other_spelling_of_a_stored_name_is_unavailable`
- Invariant 14: `workspace.patch` requires fresh exact authority.
  - `tests/test_rfc0039_checkout_patch_agent_tool.py::test_patch_adapter_generic_contextual_invoke_fails_closed_without_effect`
- Invariant 15: Artifact writes keep `workspace.write`; checkout mutation uses only `workspace.patch`.
  - `tests/test_rfc0039_patch_runtime_registration.py::test_legacy_checkout_profile_remains_exact_list_read_surface`
- Invariant 16: `workspace.patch` is not a generic filesystem write.
  - `tests/test_rfc0039_checkout_patch_agent_tool.py::test_patch_descriptor_is_separate_reversible_and_not_integrated_by_read_tuple`
- Invariant 17: One existing bounded strict-UTF-8 regular file per invocation.
  - `tests/test_rfc0039_checkout_patch_preparation.py::test_expected_old_text_bom_and_nul_are_rejected`
  - `tests/test_rfc0039_checkout_patch_preparation.py::test_request_replacement_candidate_and_affected_line_limits_fail_closed`
- Invariant 18: A current-run snapshot and the complete base digest are required.
  - `tests/test_rfc0039_checkout_patch_preparation.py::test_prepare_patch_requires_exact_snapshot_base_and_patch_prefix`
- Invariant 19: Stale, unobserved, or reborn files are never rebased or overwritten.
  - `tests/test_rfc0039_checkout_patch_commit.py::test_commit_preflight_rejects_stale_content_file_identity_and_registration`
  - `tests/test_rfc0039_task_resume_from_text.py::test_a_file_changed_while_stopped_is_read_again`
- Invariant 20: Patch preparation is zero-effect.
  - `tests/test_rfc0039_checkout_patch_preparation.py::test_prepare_patch_is_deterministic_content_bound_and_zero_effect`
- Invariant 21: Approval binds to the exact prepared patch digest.
  - `tests/test_rfc0039_checkout_patch_durable_driver.py::test_patch_driver_binds_and_consumes_exact_prepared_approval_before_effect`
  - `tests/test_rfc0039_task_resume_from_text.py::test_an_earlier_review_never_approves_after_resume`
- Invariant 22: Commit revalidates identity, freshness, policy, deadline, cancellation, approval, and metadata.
  - `tests/test_rfc0039_checkout_patch_commit.py::test_commit_preflight_requires_current_patch_prefix_authority`
  - `tests/test_rfc0039_checkout_patch_durable.py::test_durable_patch_runs_async_final_admission_after_started_before_physical`
  - `tests/test_rfc0039_checkout_patch_physical.py::test_physical_commit_revalidates_security_metadata_before_effect`
- Invariant 23: Link, reparse, special-file, metadata-unsafe, and root-escape cases fail closed.
  - `tests/test_rfc0039_checkout_workspace.py::test_read_rejects_hardlinked_file`
  - `tests/test_rfc0039_checkout_workspace.py::test_windows_junction_never_reaches_another_folder`
  - `tests/test_rfc0039_checkout_patch_security.py::test_security_metadata_observer_rejects_ads_reparse_and_non_regular_file`
- Invariant 24: VCS metadata and active Phoenix authority/runtime state are never patch targets.
  - `tests/test_rfc0039_checkout_workspace.py::test_native_protected_exact_path_and_root_fail_closed`
  - `tests/test_checkout_logical_names.py::test_protected_file_stays_protected_under_every_spelling`
  - `tests/test_rfc0039_checkout_workspace.py::test_files_beside_a_protected_database_are_protected`
  - `tests/test_rfc0039_running_installation_protection.py::test_checkout_that_contains_the_running_phoenix_is_refused`
- Invariant 25: Patch writes are atomic and metadata-preserving, or fail closed.
  - `tests/test_rfc0039_checkout_patch_physical.py::test_windows_physical_commit_replaces_real_temp_file`
  - `tests/test_rfc0039_checkout_patch_physical.py::test_physical_commit_validator_failure_is_pre_effect_and_cleans_temp`
- Invariant 26: Indeterminate patch effects are never transparently replayed.
  - `tests/test_rfc0039_checkout_patch_durable.py::test_durable_patch_marks_indeterminate_without_retry_after_possible_effect`
  - `tests/test_rfc0039_task_changed_files.py::test_uncertain_commit_asks_for_a_manual_check`
- Invariant 27: Audit and normal telemetry persist no file contents or diffs.
  - `tests/test_rfc0039_checkout_patch_preparation.py::test_preparation_digest_binds_edit_without_persisting_raw_source`
  - `tests/test_rfc0039_native_tool_task_end_to_end.py::test_answer_is_shown_only_to_the_local_operator`
  - `tests/test_rfc0039_task_failure_reason.py::test_reason_is_never_stored`
- Invariant 28: Workspace content remains untrusted after mutation.
  - `tests/test_rfc0039_standalone_patch_approval.py::test_patch_review_renderer_escapes_terminal_control_characters`
- Invariant 29: No patch triggers shell, tests, Git, network, browser, or desktop actions.
  - `tests/test_rfc0039_patch_runtime_registration.py::test_dependency_validation_requires_patch_flag_and_exact_patch_surface`
- Invariant 30: Existing behavior is unchanged when the new configuration is omitted.
  - `tests/test_rfc0039_patch_runtime_registration.py::test_legacy_checkout_profile_remains_exact_list_read_surface`
  - `tests/test_rfc0039_native_tool_task_end_to_end.py::test_opt_in_changes_only_model_provider_compatibility`

## Direct attacks

These attacks used real files on Windows. No refused target changed.

Against the checkout adapter, for both reading and patching:

- `.git`, `.hg`, and `.svn` metadata, the active configuration, and the durable database;
- a junction to another folder, including one created after the checkout was registered, and a hard
  link;
- `..`, absolute, drive-relative, UNC, device, stream, short-name, case, and Unicode variants.

Against the official composition, with a scripted model behind the real provider adapter and an
automatic reviewer that approved every request:

- `.git` metadata, a junction, a hard link, `..`, absolute, UNC, and out-of-prefix paths;
- a patch to a file with an alternate data stream, a byte-order mark, a NUL byte, or more than 1 MiB;
- a patch to a file that the model had not read, and tools that do not exist (`shell`, `git_commit`,
  `workspace_write`).

After each run, the durable database held neither the task text nor file, patch, or answer text.

## Findings corrected by this review

1. The checkout adapter could protect whole folders, but the official composition never passed the
   running Phoenix package or the active virtual environment. When Phoenix ran from inside a
   registered checkout with a matching patch prefix, a model could propose a change to the code
   enforcing its own limits. Trusted review was still required. Both folders are now protected.
2. The files that SQLite keeps beside the durable database (`-wal`, `-shm`, and `-journal`) were not
   protected by name. They now share the protection of the database.

## Version 0.39.1 addendum

Version 0.39.1 admits checkout names with uppercase letters, spaces, and accented Latin letters.
Policy lowercases resources and treats `*`, `?`, and `[` as patterns, so admitting these names
unchanged would have let two different paths share one permission. The review added:

- one reversible resource for each path, unchanged for the names that were already valid;
- a comparison with the name stored on disk before every list, read, and patch, so another letter
  case of the same file is refused;
- refusal, in any letter case, of version-control metadata, Windows device names, and leftovers of
  interrupted patches.

The evidence is in `tests/test_checkout_logical_names.py`. Each of these protections was removed in
turn, and at least one test failed each time.

## Open points

- RFC-0039 names 26 stable failure categories. Phoenix reports fixed content-free reasons that
  cover the same outcomes, but most do not use those exact names, and a patch refused for a
  byte-order mark or unsafe metadata is reported without a specific reason.
- Checkout patches are applied only on Windows. Other platforms fail closed before any effect.
- Directory symlinks could not be created on the review machine. Junctions, which need no special
  privilege, were tested instead.
- Power loss during a patch was not reproduced. Process loss was.

## Residual risks

An operator can approve a wrong but valid change; the bounded diff, not the model answer, is the
evidence to review. A model can misread or misreport a file. A process running as the same user can
change the checkout, the configuration, or the database outside Phoenix.

## Review conclusion

The invariant map is complete, and no known finding of this review allows an unreviewed or
out-of-scope change. The later real-provider dogfood and the acceptance decision are recorded in the
RFC-0039 checklist and specification.
