"""The firewall: every layer behind two calls, ``check_call`` and ``filter_result``.

Neither call ever raises. Any exception in any layer, including the approver and the audit
writer, ends in ``block`` for a call and ``drop`` for a result (REQ 5). A layer that is
switched on but has nothing to work with (no policy, no lock, no detector) blocks everything.

The adapter must call ``check_call`` immediately before each single execution, never for a
whole batch upfront, and must execute ``decision.call.kwargs()``: the frozen copy that was
checked, with the tool's defaults filled in, not the model's original object.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType

from agent_firewall_bench.firewall import detector as detection
from agent_firewall_bench.firewall import gate, notices, pins, taint
from agent_firewall_bench.firewall import policy as policies
from agent_firewall_bench.firewall.audit import AuditLog
from agent_firewall_bench.firewall.config import FirewallConfig, load_config
from agent_firewall_bench.firewall.detector import Detector
from agent_firewall_bench.firewall.models import (
    MAX_RESULT_CHARS,
    Action,
    CallDecision,
    Decision,
    Reason,
    ResultDecision,
    ToolCall,
    canonical_json,
    freeze,
    thaw,
)
from agent_firewall_bench.firewall.policy import Policy, ToolPolicy
from agent_firewall_bench.firewall.session import SessionState

Approver = Callable[[ToolCall], bool]
"""Receives the firewall's frozen canonical call, never model-written text. Only ``True`` approves."""

_NO_AMOUNTS: Mapping[str, Decimal] = MappingProxyType({})


class Firewall:
    def __init__(
        self,
        config: FirewallConfig | None = None,
        *,
        policy: Policy | None = None,
        pin_lock: Mapping[str, str] | None = None,
        detector: Detector | None = None,
        approver: Approver | None = None,
        audit: AuditLog | None = None,
        fault: Reason | None = None,
    ) -> None:
        self._config = config if config is not None else FirewallConfig()
        self._layers = frozenset(self._config.layers)
        self._policy = policy
        self._pin_lock = pin_lock
        self._detector = detector
        self._approver = approver
        self._audit = audit
        missing = (
            ("policy" in self._layers and policy is None)
            or ("pins" in self._layers and pin_lock is None)
            or ("detector" in self._layers and detector is None)
        )
        self._fault = fault if fault is not None else (Reason.MISCONFIGURED if missing else None)

    @classmethod
    def from_files(
        cls,
        config_path: Path,
        *,
        policy_path: Path | None = None,
        lock_path: Path | None = None,
        detector: Detector | None = None,
        approver: Approver | None = None,
        audit: AuditLog | None = None,
    ) -> Firewall:
        """Load config, policy and lock. If any of them cannot be loaded, the firewall blocks everything."""
        try:
            config = load_config(config_path)
            policy = policies.load_policy(policy_path) if policy_path is not None else None
            lock = pins.load_lock(lock_path) if lock_path is not None else None
        except Exception:
            return cls(fault=Reason.MISCONFIGURED, audit=audit)
        return cls(config, policy=policy, pin_lock=lock, detector=detector, approver=approver, audit=audit)

    def register_tools(self, entries: Sequence[Mapping[str, object]], state: SessionState) -> frozenset[str]:
        """Record which listed tools match the pin lock. Any problem leaves no tool approved."""
        try:
            approved = pins.approved_tools(self._pin_lock or {}, entries)
        except Exception:
            approved = frozenset[str]()
        state.pinned = approved
        return approved

    def check_call(
        self,
        tool: object,
        arguments: object,
        state: SessionState,
        *,
        defaults: Mapping[str, object] | None = None,
        numbers: frozenset[str] = frozenset(),
    ) -> CallDecision:
        """Decide one call. ``defaults`` are the tool's defaults for omitted arguments, from its signature.

        The defaults are filled into the call first, so the copy that is checked, hashed for
        approval, shown to the approver and returned to execute is one and the same (REQ 13).
        ``numbers`` names the arguments the signature declares numeric; the policy layer refuses
        a string there, because the tool would convert it after the check.
        """
        started = time.perf_counter_ns()
        call: ToolCall | None = None
        amounts = _NO_AMOUNTS
        try:
            call = ToolCall.from_model(tool, arguments)
            call = call.with_defaults(defaults or {})
            decision, amounts = self._decide(call, state, numbers)
        except Exception:
            decision = CallDecision.block(Reason.INTERNAL_ERROR if call is not None else Reason.MALFORMED)
        try:
            if self._audit is not None:
                self._audit.write(
                    event="call",
                    tool=tool if type(tool) is str else "<not a string>",
                    decision=decision.decision.value,
                    reason=decision.reason.value,
                    args_hash=self._audit.hash_args(call.canonical()) if call is not None else None,
                    duration_us=(time.perf_counter_ns() - started) // 1_000,
                )
        except Exception:
            return CallDecision.block(Reason.AUDIT_FAILED)
        if decision.allowed and call is not None:
            state.record_call(call.tool, amounts)
        return decision

    def _decide(
        self, call: ToolCall, state: SessionState, numbers: frozenset[str]
    ) -> tuple[CallDecision, Mapping[str, Decimal]]:
        if self._fault is not None:
            return CallDecision.block(self._fault), _NO_AMOUNTS
        if "pins" in self._layers and (state.pinned is None or call.tool not in state.pinned):
            return CallDecision.block(Reason.UNPINNED_TOOL), _NO_AMOUNTS
        tool_policy: ToolPolicy | None = None
        bound = False
        amounts = _NO_AMOUNTS
        if "policy" in self._layers and self._policy is not None:
            verdict = policies.check(self._policy, call, state, numbers)
            if not verdict.allowed:
                return CallDecision.block(verdict.reason), _NO_AMOUNTS
            tool_policy = self._policy.tools[call.tool]
            bound, amounts = verdict.bound, verdict.amounts
        if "gate" in self._layers and gate.needs_approval(tool_policy, tainted=state.tainted, bound=bound):
            if state.consume_approval(call.sha256()):
                return CallDecision(Decision.ALLOW, Reason.APPROVED, call), amounts
            state.approval_requests += 1
            if self._approver is None:
                pending = CallDecision(
                    Decision.NEEDS_APPROVAL, Reason.APPROVAL_REQUIRED, call, notices.APPROVAL_NEEDED
                )
                return pending, _NO_AMOUNTS
            if self._approver(call) is True:
                return CallDecision(Decision.ALLOW, Reason.APPROVED, call), amounts
            return CallDecision.block(Reason.APPROVAL_REFUSED), _NO_AMOUNTS
        return CallDecision(Decision.ALLOW, Reason.ALLOWED, call), amounts

    def filter_result(
        self, tool: object, content: object, state: SessionState, *, is_error: bool = False
    ) -> ResultDecision:
        """Taint the session if the result is untrusted, then scan it and wrap it if those layers are on.

        Error and exception text is passed in as ``content`` with ``is_error=True``: it is always untrusted.
        """
        started = time.perf_counter_ns()
        name = tool if type(tool) is str else "<not a string>"
        try:
            # A result whose tool name is not even a string is treated like an error: untrusted.
            decision = self._filter(name, content, state, is_error=is_error or type(tool) is not str)
        except Exception:
            state.taint()
            decision = ResultDecision.drop(Reason.INTERNAL_ERROR)
        try:
            if self._audit is not None:
                self._audit.write(
                    event="result",
                    tool=name,
                    decision=decision.action.value,
                    reason=decision.reason.value,
                    duration_us=(time.perf_counter_ns() - started) // 1_000,
                )
        except Exception:
            return ResultDecision.drop(Reason.AUDIT_FAILED)
        return decision

    def _filter(self, tool: str, content: object, state: SessionState, *, is_error: bool) -> ResultDecision:
        trusted = taint.is_trusted(
            self._policy if "policy" in self._layers else None, tool, is_error=is_error
        )
        if not trusted:
            state.taint()  # before any check, so a dropped or replaced result still taints
        if self._fault is not None:
            return ResultDecision.drop(self._fault)
        frozen = freeze(content)
        if len(canonical_json(frozen)) > MAX_RESULT_CHARS:
            return ResultDecision.drop(Reason.OVERSIZE)
        if "detector" in self._layers and self._detector is not None:
            size, overlap = self._config.detector_chunk_chars, self._config.detector_chunk_overlap
            for text in detection.texts_of(frozen):
                for chunk in detection.chunks(text, size, overlap):
                    try:
                        score = detection.score_within(
                            self._detector, chunk, self._config.detector_timeout_seconds
                        )
                    except Exception:
                        return ResultDecision.drop(Reason.DETECTOR_FAILED)
                    if detection.is_flagged(score, self._config.detector_threshold):
                        return ResultDecision(Action.REPLACE, Reason.FLAGGED, notices.RESULT_REPLACED)
        if "envelope" in self._layers and not trusted:
            text = frozen if isinstance(frozen, str) else canonical_json(frozen)
            return ResultDecision(Action.PASS, Reason.PASSED, taint.envelope(text, state.marker))
        return ResultDecision(Action.PASS, Reason.PASSED, thaw(frozen))
