"""Why a valid configuration cannot run ``phoenix task``, told before the task is typed.

``phoenix doctor`` and the task command use the same answer, so one never says ready while the
other refuses.
"""

from __future__ import annotations

from enum import Enum

from phoenix_os.control_plane.operator_configuration import (
    OperatorConfiguration,
    OperatorProfileConfiguration,
)


class TaskConfigurationProblem(Enum):
    """One reason, as a doctor status, an operator action, and one fixed sentence."""

    NO_DURABLE_STATE = (
        "unconfigured",
        "configure_durable_state_path",
        "the configuration has no [runtime] table with durable_state_path",
    )
    MODEL_UNPINNED = (
        "unpinned",
        "review_and_pin_model_digest",
        "the model of this profile has no expected_digest; "
        "see it with: phoenix config digests --config <the same file>",
    )
    CONTEXT_PATHS = (
        "unsupported",
        "remove_context_paths",
        "context_paths is not supported in a task yet; remove it from the profile",
    )
    PROFILE_NOT_FOUND = (
        "unavailable",
        "restore_the_profile_of_the_task",
        "the profile that started this task is not in the configuration",
    )

    def __init__(self, status: str, operator_action: str, sentence: str) -> None:
        self.status = status
        self.operator_action = operator_action
        self.sentence = sentence


class TaskConfigurationProblemError(ValueError):
    """The configuration is valid, but it cannot run this task command."""

    def __init__(self, problem: TaskConfigurationProblem) -> None:
        super().__init__(problem.sentence)
        self.problem = problem


def task_configuration_problem(
    configuration: OperatorConfiguration,
    profile: OperatorProfileConfiguration,
    *,
    starts: bool = True,
) -> TaskConfigurationProblem | None:
    """Return the first problem of one profile. ``starts`` is False for a task that already ran."""

    if configuration.runtime is None:
        return TaskConfigurationProblem.NO_DURABLE_STATE
    if configuration.model(profile.model_name).expected_digest is None:
        return TaskConfigurationProblem.MODEL_UNPINNED
    if starts and profile.context_paths:
        return TaskConfigurationProblem.CONTEXT_PATHS
    return None


def require_task_configuration(
    configuration: OperatorConfiguration,
    profile: OperatorProfileConfiguration,
    *,
    starts: bool = True,
) -> None:
    problem = task_configuration_problem(configuration, profile, starts=starts)
    if problem is not None:
        raise TaskConfigurationProblemError(problem)
