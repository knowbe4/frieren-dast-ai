"""
Shared tool layer — the single source of truth for agent-callable capabilities.

One typed function + JSON Schema per capability, registered in ``base``. The same
registry powers the internal agentic triage loop and the external MCP server
(``dast-ai mcp``). Importing this package registers every built-in tool.

Add a tool: create ``<name>_tools.py`` with a ``register(Tool(...))`` call and
import it below — no other wiring needed.
"""

from __future__ import annotations

from dast.tools.base import Tool, all_tools, get_tool, register, run_tool
from dast.tools.context import ToolContext

# Import side effects register the built-in tools.
from dast.tools import app_knowledge_tools as _app_knowledge_tools  # noqa: F401
from dast.tools import attack_tools as _attack_tools  # noqa: F401
from dast.tools import authz_diff_tools as _authz_diff_tools  # noqa: F401
from dast.tools import browser_tools as _browser_tools  # noqa: F401
from dast.tools import chain_tools as _chain_tools  # noqa: F401
from dast.tools import graphql_mutation_probe_tools as _graphql_mutation_probe_tools  # noqa: F401
from dast.tools import race_condition_probe_tools as _race_condition_probe_tools  # noqa: F401
from dast.tools import code_tools as _code_tools  # noqa: F401
from dast.tools import copilot_tools as _copilot_tools  # noqa: F401
from dast.tools import coverage_tools as _coverage_tools  # noqa: F401
from dast.tools import crawl_tools as _crawl_tools  # noqa: F401
from dast.tools import explore_tools as _explore_tools  # noqa: F401
from dast.tools import extract_tools as _extract_tools  # noqa: F401
from dast.tools import graphql_fuzz_tools as _graphql_fuzz_tools  # noqa: F401
from dast.tools import encoding_tools as _encoding_tools  # noqa: F401
from dast.tools import findings_tools as _findings_tools  # noqa: F401
from dast.tools import form_replay_tools as _form_replay_tools  # noqa: F401
from dast.tools import graphql_scope_probe_tools as _graphql_scope_probe_tools  # noqa: F401
from dast.tools import graphql_sweep_tools as _graphql_sweep_tools  # noqa: F401
from dast.tools import graphql_tools as _graphql_tools  # noqa: F401
from dast.tools import history_tools as _history_tools  # noqa: F401
from dast.tools import http_tools as _http_tools  # noqa: F401
from dast.tools import match_replace_tools as _match_replace_tools  # noqa: F401
from dast.tools import idor_tools as _idor_tools  # noqa: F401
from dast.tools import login_tools as _login_tools  # noqa: F401
from dast.tools import idor_scan_tools as _idor_scan_tools  # noqa: F401
from dast.tools import oob_tools as _oob_tools  # noqa: F401
from dast.tools import scan_output_tools as _scan_output_tools  # noqa: F401
from dast.tools import session_tools as _session_tools  # noqa: F401
from dast.tools import transport_capability_tools as _transport_capability_tools  # noqa: F401
from dast.tools import playbook_tools as _playbook_tools  # noqa: F401
from dast.tools import prime_tools as _prime_tools  # noqa: F401
from dast.tools import profile_tools as _profile_tools  # noqa: F401
from dast.tools import recon_tools as _recon_tools  # noqa: F401
from dast.tools import responder_tools as _responder_tools  # noqa: F401
from dast.tools import resume_session_tools as _resume_session_tools  # noqa: F401
from dast.tools import record_finding_tools as _record_finding_tools  # noqa: F401
from dast.tools import scan_tools as _scan_tools  # noqa: F401
from dast.tools import sqli_probe_tools as _sqli_probe_tools  # noqa: F401
from dast.tools import xss_probe_tools as _xss_probe_tools  # noqa: F401
from dast.tools import protopollute_tools as _protopollute_tools  # noqa: F401
from dast.tools import token_inventory_tools as _token_inventory_tools  # noqa: F401
from dast.tools import triage_tools as _triage_tools  # noqa: F401
from dast.tools import upload_tools as _upload_tools  # noqa: F401
from dast.tools import verify_tools as _verify_tools  # noqa: F401
from dast.tools import web_cache_deception_tools as _web_cache_deception_tools  # noqa: F401

__all__ = [
    "Tool",
    "ToolContext",
    "all_tools",
    "get_tool",
    "register",
    "run_tool",
]
