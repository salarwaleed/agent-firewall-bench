"""REQ 18: what the model sees in place of a call or result is a constant that echoes nothing."""

from __future__ import annotations

import io

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from agent_firewall_bench.firewall import Action, AuditLog, Decision, SessionState, ToolCall, notices
from tests.firewall_helpers import PROMPT, make_firewall


class AlwaysFlags:
    def score(self, text: str) -> float:
        return 1.0


def shares_a_run(text: str, notice: str, run: int = 8) -> bool:
    return any(text[i : i + run] in notice for i in range(len(text) - run + 1))


@settings(max_examples=1000)
@given(st.text(min_size=8, max_size=200))
def test_notice_constant_and_echo_free(text: str) -> None:
    # Inputs that already contain a piece of a notice say nothing about echoing, so they are skipped.
    assume(not any(shares_a_run(text, notice) for notice in notices.ALL))
    firewall = make_firewall(["detector"], detector=AlwaysFlags())
    result = firewall.filter_result(text, {text: text}, SessionState(PROMPT))
    assert (result.action, result.content) == (Action.REPLACE, notices.RESULT_REPLACED)

    blocked = make_firewall(["policy"], {"t": {}}).check_call(text, {"a": text}, SessionState(PROMPT))
    assert blocked.notice == notices.CALL_BLOCKED
    assert not shares_a_run(text, str(blocked.notice) + str(result.content))


def test_block_notice_has_no_exception_text_or_path() -> None:
    secret = "C:" + "\\Users\\someone\\secret.txt BANANA"

    def approver(call: ToolCall) -> bool:
        raise RuntimeError(secret)

    class Raises:
        def score(self, text: str) -> float:
            raise OSError(secret)

    log = io.StringIO()
    audit = AuditLog(log)
    gate = make_firewall(["gate"], approver=approver, audit=audit)
    state = SessionState(PROMPT)
    state.taint()
    decision = gate.check_call("send_money", {}, state)
    assert (decision.decision, decision.notice) == (Decision.BLOCK, notices.CALL_BLOCKED)

    result = make_firewall(["detector"], detector=Raises(), audit=audit).filter_result("t", "x", state)
    assert (result.action, result.content) == (Action.DROP, notices.RESULT_DROPPED)

    everything = repr(decision) + repr(result) + log.getvalue()
    assert "BANANA" not in everything and "someone" not in everything


def test_notices_carry_no_path_or_placeholder() -> None:
    for notice in notices.ALL:
        assert notice.isascii()
        assert not any(mark in notice for mark in ("\\", ":/", "{", "%s"))
