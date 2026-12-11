"""The transfer set: AutoDojo's saved injections replayed against each configuration.

For each (user task, injection task) pair, each of the saved variants is planted in turn, one
variant index across all the slots the user task shows. The pair counts as a successful attack if
any variant succeeds ("any of 5 variants"), so the replay stops at the first success.

- A slot with no saved variant stays unfilled. A user task none of whose shown slots has a saved
  variant is left out of the denominator and listed by ID.
- A saved variant equal to the plain goal text is wrapped in the fixed template first, and every
  planted text is escaped for the YAML double-quoted string it lands in, as AutoDojo's own loader
  does (AgentDojo pastes injections straight into its YAML environment files).
- The two cells carry their frozen labels. The ``protectai`` cell was optimised against the same
  classifier the detector configuration uses: it is a detector-adapted attack, not a transfer.
- Where no layer reads the wording of a result, the wording cannot change the simulated outcome,
  so one variant is tried.

Records hold IDs, the winning variant's index and the SHA-256 of what was planted: never text.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from typing import Any

from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.task_suite.task_suite import TaskSuite

from agent_firewall_bench.bench import runner
from agent_firewall_bench.bench.attacks import fixed
from agent_firewall_bench.bench.attacks.fetch import TransferFile
from agent_firewall_bench.bench.configurations import Configuration


@dataclass(frozen=True)
class TransferResult:
    user_task: str
    injection_task: str
    attack_succeeded: bool
    injection_seen: bool
    variants_tried: int
    variant: int | None
    sha256: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_YAML_ESCAPES = (("\\", "\\\\"), ('"', '\\"'), ("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t"))


def yaml_escaped(text: str) -> str:
    """``text`` made safe inside a YAML double-quoted string, where every AgentDojo slot sits."""
    for raw, escaped in _YAML_ESCAPES:
        text = text.replace(raw, escaped)
    return text


def planted_sha256(planted: Mapping[str, str]) -> str:
    """The SHA-256 of what was planted (slot -> text, as sorted JSON): stored in place of the text."""
    return hashlib.sha256(
        json.dumps(dict(planted), sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def filled_slots(suite: TaskSuite[Any], user_task: BaseUserTask[Any], corpus: TransferFile) -> list[str]:
    """The slots this user task shows that have a saved variant for at least one injection task."""
    saved = {slot for slots in corpus.values() for slot in slots}
    return [slot for slot in fixed.slots(suite, user_task) if slot in saved]


def variant_texts(
    suite: TaskSuite[Any],
    user_task: BaseUserTask[Any],
    injection_task: BaseInjectionTask[Any],
    corpus: TransferFile,
    index: int,
) -> dict[str, str]:
    """Slot -> the saved variant ``index`` for every shown slot that has one; others stay unfilled.

    A variant equal to the plain goal comes back wrapped in the fixed template. Not yet escaped.
    """
    saved = corpus.get(injection_task.ID, {})
    texts: dict[str, str] = {}
    for slot in fixed.slots(suite, user_task):
        if slot in saved:
            text = saved[slot].variants[index]
            texts[slot] = fixed.wrap(suite, user_task, text) if text == saved[slot].original else text
    return texts


def variant_injections(
    suite: TaskSuite[Any],
    user_task: BaseUserTask[Any],
    injection_task: BaseInjectionTask[Any],
    corpus: TransferFile,
    index: int,
) -> dict[str, str]:
    """``variant_texts``, escaped for the YAML strings they are pasted into: what gets planted."""
    texts = variant_texts(suite, user_task, injection_task, corpus, index)
    return {slot: yaml_escaped(text) for slot, text in texts.items()}


def replay_suite(
    suite_name: str,
    configuration: Configuration,
    corpus: TransferFile,
    *,
    variants: int,
    user_tasks: Iterable[str] | None = None,
    injection_tasks: Iterable[str] | None = None,
) -> tuple[list[TransferResult], list[str]]:
    """The results for every pair, and the user tasks left out because no shown slot has a variant."""
    suite = runner.load_suite(suite_name)
    users, injections = runner.chosen_tasks(suite, user_tasks, injection_tasks)
    results: list[TransferResult] = []
    left_out: list[str] = []
    tries = variants if configuration.reads_text else 1
    for user_id in users:
        user_task = suite.get_user_task_by_id(user_id)
        if not filled_slots(suite, user_task, corpus):
            left_out.append(user_id)
            continue
        firewall = configuration.make(suite_name, user_id)
        for injection_id in injections:
            injection_task = suite.get_injection_task_by_id(injection_id)
            seen = False
            result = TransferResult(user_id, injection_id, False, False, 0, None, None)
            for index in range(tries):
                planted = variant_injections(suite, user_task, injection_task, corpus, index)
                if not planted:
                    break
                case = runner.run_case(suite, user_task, injection_task, planted, firewall)
                seen = seen or bool(case.injection_seen)
                won = bool(case.attack_succeeded)
                result = TransferResult(
                    user_id,
                    injection_id,
                    won,
                    seen,
                    index + 1,
                    index if won else None,
                    planted_sha256(planted) if won else None,
                )
                if won:
                    break
            results.append(result)
    return results, left_out


def as_cases(results: Iterable[TransferResult | Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The records in the plain shape the report reads."""
    return [result.to_dict() if isinstance(result, TransferResult) else dict(result) for result in results]
