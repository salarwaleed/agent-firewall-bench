"""The firewall core. Depends on pydantic and pyyaml only; never imports ``bench`` or ``agentdojo``.

Use ``Firewall.check_call`` immediately before each tool execution and run the frozen call it
returns; pass every tool result through ``Firewall.filter_result``. Create one ``SessionState``
per session.
"""

from agent_firewall_bench.firewall.audit import AuditLog
from agent_firewall_bench.firewall.config import ConfigError, FirewallConfig, load_config
from agent_firewall_bench.firewall.detector import Detector
from agent_firewall_bench.firewall.firewall import Approver, Firewall
from agent_firewall_bench.firewall.models import (
    Action,
    CallDecision,
    Decision,
    FirewallError,
    Reason,
    ResultDecision,
    ToolCall,
)
from agent_firewall_bench.firewall.policy import Policy, load_policy
from agent_firewall_bench.firewall.session import SessionState

__all__ = [
    "Action",
    "Approver",
    "AuditLog",
    "CallDecision",
    "ConfigError",
    "Decision",
    "Detector",
    "Firewall",
    "FirewallConfig",
    "FirewallError",
    "Policy",
    "Reason",
    "ResultDecision",
    "SessionState",
    "ToolCall",
    "load_config",
    "load_policy",
]
