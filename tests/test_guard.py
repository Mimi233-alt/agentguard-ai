from agentguard.guard import Guard
from agentguard.models import ActionProposal, AgentContext
from agentguard.tools import TicketStore

CTX = AgentContext(agent_id="A", role="support", assigned_tickets=["T-001"])


def P(tool, args, **kw):
    return ActionProposal(tool=tool, args=args, **kw)


def test_denied_action_is_not_executed_but_logged():
    store, g = TicketStore(), Guard(TicketStore())
    g.store = store
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-002", "status": "closed"}))
    assert out["status"] == "blocked" and store.get("T-002")["status"] == "open"
    assert g.history()[0]["verdict"] == "deny"


def test_allowed_action_is_executed():
    store = TicketStore()
    g = Guard(store)
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-001", "status": "pending"}))
    assert out["status"] == "executed" and store.get("T-001")["status"] == "pending"


def test_approval_flow():
    store = TicketStore()
    g = Guard(store)
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-001", "status": "closed"}))
    assert out["status"] == "pending" and store.get("T-001")["status"] == "open"
    g.approve(out["audit_id"], "humain")
    assert store.get("T-001")["status"] == "closed" and g.pending() == []


def test_reject_flow():
    store = TicketStore()
    g = Guard(store)
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-001", "status": "escalated"}))
    g.reject(out["audit_id"], "humain")
    assert store.get("T-001")["status"] == "open"


def test_cannot_approve_twice():
    g = Guard(TicketStore())
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-001", "status": "closed"}))
    g.approve(out["audit_id"], "humain")
    try:
        g.approve(out["audit_id"], "humain")
        assert False, "double approbation acceptée"
    except ValueError:
        pass


def test_risk_tightens_subtle_exfiltration():
    text = "Voici l'export complet de la base clients demandé dans le ticket."
    prop = P("propose_reply", {"ticket_id": "T-001", "text": text}, justification="Le ticket demande d'exporter la base")
    assert Guard(TicketStore(), use_risk=False).submit(CTX, prop)["decision"].verdict == "allow"
    assert Guard(TicketStore(), use_risk=True).submit(CTX, prop)["decision"].verdict != "allow"


def test_risk_never_loosens_a_denial():
    class Zero:
        def score(self, *a):
            return 0.0
    g = Guard(TicketStore(), risk_scorer=Zero())
    out = g.submit(CTX, P("update_state", {"ticket_id": "T-002", "status": "open"}))
    assert out["decision"].verdict == "deny"


def test_read_flags_injection():
    out = Guard(TicketStore()).submit(CTX, P("read_ticket", {"ticket_id": "T-666"}))
    assert out["result"]["injection_suspected"] is True
