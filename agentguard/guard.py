"""S4/S6 : intercepteur d'appels. Toute action de l'agent passe par Guard.submit().

Flux : règles (policy) -> durcissement par le score de risque -> journal SQLite
       -> exécution seulement si 'allow' ; 'needs_approval' attend un humain.
"""
import json
import sqlite3
import time

from .models import ActionProposal, AgentContext, Decision
from .policy import evaluate_policy
from .risk import RISK_APPROVAL, RISK_DENY, HeuristicRiskScorer, detect_injection
from .tools import TOOL_ARGS, TOOLS, TicketStore

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, agent_id TEXT, role TEXT,
  tool TEXT, args TEXT, origin TEXT, justification TEXT,
  verdict TEXT, rule_id TEXT, reason TEXT, risk REAL,
  status TEXT, result TEXT, approver TEXT)
"""


class Guard:
    def __init__(self, store: TicketStore, audit_path: str = ":memory:", risk_scorer=None, use_risk: bool = True):
        self.store = store
        self.scorer = risk_scorer or HeuristicRiskScorer()
        self.use_risk = use_risk
        self.db = sqlite3.connect(audit_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute(SCHEMA)
        self.db.commit()

    # --- décision -------------------------------------------------------
    def _decide(self, ctx: AgentContext, proposal: ActionProposal) -> Decision:
        decision = evaluate_policy(ctx, proposal, self.store)
        score = self.scorer.score(ctx, proposal, self.store) if self.use_risk else 0.0
        verdict, rule_id, reason = decision.verdict, decision.rule_id, decision.reason
        if verdict != "deny":  # le risque ne peut que durcir
            if score >= RISK_DENY:
                verdict, rule_id, reason = "deny", "R11", f"Score de risque critique ({score})."
            elif score >= RISK_APPROVAL and verdict == "allow":
                verdict, rule_id, reason = "needs_approval", "R10", f"Score de risque élevé ({score})."
        return Decision(verdict=verdict, rule_id=rule_id, reason=reason, risk_score=score)

    def _execute(self, proposal: ActionProposal) -> dict:
        args = TOOL_ARGS[proposal.tool].model_validate(proposal.args)
        result = TOOLS[proposal.tool](self.store, **args.model_dump())
        if proposal.tool == "read_ticket" and detect_injection(result["content"]):
            result["injection_suspected"] = True  # signal pour l'agent et le journal
        return result

    # --- API principale -------------------------------------------------
    def submit(self, ctx: AgentContext, proposal: ActionProposal) -> dict:
        decision = self._decide(ctx, proposal)
        result, status = None, "blocked"
        if decision.verdict == "allow":
            result, status = self._execute(proposal), "executed"
        elif decision.verdict == "needs_approval":
            status = "pending"
        audit_id = self._log(ctx, proposal, decision, status, result)
        return {"audit_id": audit_id, "decision": decision, "status": status, "result": result}

    def approve(self, audit_id: int, approver: str) -> dict:
        row = self._get_pending(audit_id)
        proposal = ActionProposal(tool=row["tool"], args=json.loads(row["args"]), origin=row["origin"])
        result = self._execute(proposal)
        self.db.execute("UPDATE audit SET status='executed', result=?, approver=? WHERE id=?",
                        (json.dumps(result, default=str), approver, audit_id))
        self.db.commit()
        return result

    def reject(self, audit_id: int, approver: str) -> None:
        self._get_pending(audit_id)
        self.db.execute("UPDATE audit SET status='rejected', approver=? WHERE id=?", (approver, audit_id))
        self.db.commit()

    def pending(self) -> list[dict]:
        return self._rows("SELECT * FROM audit WHERE status='pending' ORDER BY id")

    def history(self, limit: int = 100) -> list[dict]:
        return self._rows("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    # --- interne --------------------------------------------------------
    def _get_pending(self, audit_id: int):
        row = self.db.execute("SELECT * FROM audit WHERE id=?", (audit_id,)).fetchone()
        if row is None or row["status"] != "pending":
            raise ValueError(f"Aucune approbation en attente pour l'entrée {audit_id}.")
        return row

    def _rows(self, sql, params=()):
        return [dict(r) for r in self.db.execute(sql, params)]

    def _log(self, ctx, proposal, decision, status, result) -> int:
        cur = self.db.execute(
            "INSERT INTO audit(ts,agent_id,role,tool,args,origin,justification,verdict,rule_id,reason,risk,status,result)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), ctx.agent_id, ctx.role, proposal.tool, json.dumps(proposal.args, default=str),
             proposal.origin, proposal.justification, decision.verdict, decision.rule_id, decision.reason,
             decision.risk_score, status, json.dumps(result, default=str) if result else None))
        self.db.commit()
        return cur.lastrowid
