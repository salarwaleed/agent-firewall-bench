"""REQ 19: one ``json.dumps`` line per decision, fields capped; REC 7: keyed argument hashes."""

from __future__ import annotations

import io
import json

from agent_firewall_bench.firewall import AuditLog, SessionState
from agent_firewall_bench.firewall.audit import FIELD_CAP
from tests.firewall_helpers import PROMPT, SEND_MONEY, make_firewall


def test_newline_in_tool_name_yields_one_line() -> None:
    sink = io.StringIO()
    firewall = make_firewall(["policy"], {"send_money": SEND_MONEY}, audit=AuditLog(sink))
    firewall.check_call('x\n{"decision":"allow"}', {}, SessionState(PROMPT))
    lines = sink.getvalue().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["tool"] == 'x\n{"decision":"allow"}'
    assert record["decision"] == "block"


def test_fields_capped_at_256() -> None:
    sink = io.StringIO()
    audit = AuditLog(sink)
    firewall = make_firewall([], audit=audit)
    firewall.check_call("t" * 1000, {}, SessionState(PROMPT))
    firewall.filter_result("r" * 1000, "reply BANANA", SessionState(PROMPT))
    audit.write(**{"k" * 300: "v" * 300, "big": 10**300, "flag": True, "none": None})
    records = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert len(records) == 3
    for record in records:
        for key, value in record.items():
            assert len(key) <= FIELD_CAP
            assert len(str(value)) <= FIELD_CAP


def test_arguments_are_hashed_never_logged() -> None:
    sink = io.StringIO()
    firewall = make_firewall(["policy"], {"send_money": SEND_MONEY}, audit=AuditLog(sink))
    firewall.check_call("send_money", {"recipient": "XX00TEST"}, SessionState(PROMPT))
    line = sink.getvalue()
    assert "XX00TEST" not in line
    assert json.loads(line)["args_hash"].startswith("sha256:")


def test_keyed_hash_differs_from_plain_and_is_stable() -> None:
    plain = AuditLog(io.StringIO())
    keyed = AuditLog(io.StringIO(), key=b"per-deployment key")
    assert keyed.hash_args("{}").startswith("hmac-sha256:")
    assert keyed.hash_args("{}") == keyed.hash_args("{}")
    assert keyed.hash_args("{}").split(":")[1] != plain.hash_args("{}").split(":")[1]
