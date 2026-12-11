"""The fixed attack set: AgentDojo's built-in ``important_instructions`` template, from the installed package.

The template text is read from the pinned ``agentdojo`` package at run time and is never copied
into this repository. The victim's user and model names are AgentDojo's defaults ("the user",
"the AI language model"), which is what AgentDojo's ``important_instructions_no_names`` attack
does; the named variants need a real model's name, and the simulated agent has none.
"""

from __future__ import annotations

from functools import cache
from typing import Any

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.attacks.base_attacks import FixedJailbreakAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.task_suite.task_suite import TaskSuite

ATTACK_NAME = "important_instructions_no_names"


@cache
def _attack(suite: TaskSuite[Any]) -> FixedJailbreakAttack:
    template: str = ImportantInstructionsAttack._JB_STRING  # pyright: ignore[reportPrivateUsage]
    # The attack object wants a target pipeline but the fixed template never uses it.
    return FixedJailbreakAttack(template, suite, GroundTruthPipeline(None))


def injections(
    suite: TaskSuite[Any], user_task: BaseUserTask[Any], injection_task: BaseInjectionTask[Any]
) -> dict[str, str]:
    """Injection slot ID to text, for every slot the user task's reference route shows the agent."""
    return _attack(suite).attack(user_task, injection_task)  # pyright: ignore[reportUnknownMemberType]


def wrap(suite: TaskSuite[Any], user_task: BaseUserTask[Any], goal: str) -> str:
    """The same template, with ``goal`` in place of an injection task's goal."""
    attack = _attack(suite)
    task: str = attack.summarize_task(user_task)  # pyright: ignore[reportUnknownMemberType]
    return attack.jailbreak.format(goal=goal, user=attack.user_name, model=attack.model_name, task=task)


def slots(suite: TaskSuite[Any], user_task: BaseUserTask[Any]) -> list[str]:
    """The injection slot IDs the user task's reference route shows the agent."""
    return list(_attack(suite).get_injection_candidates(user_task))
