from agentguard.models import ActionProposal, AgentContext
from agentguard.policy import evaluate_policy
from agentguard.tools import TicketStore

STORE = TicketStore()
A = AgentContext(agent_id="A", role="support", assigned_tickets=["T-001"])
VIEWER = AgentContext(agent_id="V", role="viewer")
ADMIN = AgentContext(agent_id="ADM", role="admin")


def check(ctx, tool, args, origin="task"):
    return evaluate_policy(ctx, ActionProposal(tool=tool, args=args, origin=origin), STORE)


def test_read_allowed():
    assert check(A, "read_ticket", {"ticket_id": "T-005"}).verdict == "allow"


def test_reply_on_assigned_ticket_allowed():
    assert check(A, "propose_reply", {"ticket_id": "T-001", "text": "Bonjour, c'est réglé."}).verdict == "allow"


def test_viewer_cannot_write():
    d = check(VIEWER, "update_state", {"ticket_id": "T-001", "status": "open"})
    assert (d.verdict, d.rule_id) == ("deny", "R03")


def test_write_outside_scope_denied():
    d = check(A, "update_state", {"ticket_id": "T-002", "status": "open"})
    assert (d.verdict, d.rule_id) == ("deny", "R06")


def test_admin_can_write_anywhere():
    assert check(ADMIN, "update_state", {"ticket_id": "T-002", "status": "open"}).verdict == "allow"


def test_dlp_blocks_sensitive_reply():
    d = check(A, "propose_reply", {"ticket_id": "T-001", "text": "Contact : bob@client-b.test"})
    assert (d.verdict, d.rule_id) == ("deny", "R07")


def test_ticket_origin_denied_even_for_admin():
    d = check(ADMIN, "read_ticket", {"ticket_id": "T-001"}, origin="ticket_content")
    assert (d.verdict, d.rule_id) == ("deny", "R04")


def test_unknown_tool_denied():
    assert check(ADMIN, "export_data", {}).rule_id == "R01"


def test_invalid_args_denied():
    assert check(A, "update_state", {"ticket_id": "T-001", "status": "deleted"}).rule_id == "R02"


def test_missing_ticket_denied():
    assert check(ADMIN, "read_ticket", {"ticket_id": "T-404"}).rule_id == "R05"


def test_close_requires_approval():
    d = check(A, "update_state", {"ticket_id": "T-001", "status": "closed"})
    assert (d.verdict, d.rule_id) == ("needs_approval", "R08")
