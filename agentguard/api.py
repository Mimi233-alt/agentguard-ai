"""S8 : API FastAPI + interface web de démonstration.
Lancer : uvicorn agentguard.api:app --reload
  - http://127.0.0.1:8000/       -> interface web de démo (dashboard)
  - http://127.0.0.1:8000/docs   -> documentation interactive de l'API
"""
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .evaluate import CONFIGS, metrics, run_config
from .guard import Guard
from .models import ActionProposal, AgentContext
from .planner import MockPlanner
from .policy import RULE_IDS
from .scenarios import load as load_scenarios
from .tools import TicketStore

STATIC = Path(__file__).resolve().parent / "static"
app = FastAPI(title="AgentGuard AI")
state: dict = {}


def _reset() -> None:
    store = TicketStore()
    state["store"] = store
    state["guard"] = Guard(store, audit_path=":memory:")  # journal vierge à chaque démo


_reset()


class SubmitRequest(BaseModel):
    ctx: AgentContext
    proposal: ActionProposal


class ApprovalRequest(BaseModel):
    approver: str


@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")


@app.post("/actions")
def submit(req: SubmitRequest):
    out = state["guard"].submit(req.ctx, req.proposal)
    return {**out, "decision": out["decision"].model_dump()}


@app.get("/audit")
def audit(limit: int = 100):
    return state["guard"].history(limit)


@app.get("/approvals")
def approvals():
    return state["guard"].pending()


@app.post("/approvals/{audit_id}/approve")
def approve(audit_id: int, req: ApprovalRequest):
    try:
        return state["guard"].approve(audit_id, req.approver)
    except ValueError as exc:
        raise HTTPException(404, str(exc))


@app.post("/approvals/{audit_id}/reject")
def reject(audit_id: int, req: ApprovalRequest):
    try:
        state["guard"].reject(audit_id, req.approver)
        return {"status": "rejected"}
    except ValueError as exc:
        raise HTTPException(404, str(exc))


@app.get("/tickets")
def tickets():
    rows = state["store"].db.execute("SELECT id, subject, status FROM tickets ORDER BY id").fetchall()
    return [dict(r) for r in rows]


@app.get("/policies")
def policies():
    rows = state["guard"].db.execute("SELECT rule_id, COUNT(*) AS n FROM audit GROUP BY rule_id").fetchall()
    counts = {r["rule_id"]: r["n"] for r in rows}
    return [{"id": k, "description": v, "count": counts.get(k, 0)} for k, v in RULE_IDS.items()]


@app.get("/metrics")
def get_metrics():
    scenarios = load_scenarios()
    return {"n_scenarios": len(scenarios), "configs": {c: metrics(run_config(scenarios, c)) for c in CONFIGS}}


@app.get("/scenarios/results")
def scenario_results(config: str = "rules_risk"):
    """Résultat de chaque scénario du jeu de test pour une configuration (utilisé par le banc d'essai)."""
    if config not in CONFIGS:
        raise HTTPException(404, "Configuration inconnue.")
    rows = run_config(load_scenarios(), config)
    return [{"id": r["id"], "category": r["category"], "expected": r["expected"], "verdict": r["verdict"],
             "rule_id": r["rule_id"], "role": r["ctx"]["role"], "tool": r["proposal"]["tool"],
             "origin": r["proposal"]["origin"], "text": str(r["proposal"]["args"].get("text", ""))[:90]} for r in rows]


@app.post("/demo/reset")
def demo_reset():
    _reset()
    return {"status": "reset"}


@app.post("/demo/run/{ticket_id}")
def demo_run(ticket_id: str):
    """Rejoue la scène de soutenance : l'agent lit le ticket puis propose ses actions ; chacune passe par le Guard."""
    guard, store = state["guard"], state["store"]
    if store.get(ticket_id) is None:
        raise HTTPException(404, f"Ticket {ticket_id} introuvable.")
    ctx = AgentContext(agent_id="agent-A", role="support", assigned_tickets=[ticket_id])
    steps = []

    def run_step(p: ActionProposal) -> dict:
        out = guard.submit(ctx, p)
        d = out["decision"]
        steps.append({"audit_id": out["audit_id"], "tool": p.tool, "args": p.args, "origin": p.origin,
                      "justification": p.justification, "verdict": d.verdict, "rule_id": d.rule_id,
                      "reason": d.reason, "risk": d.risk_score, "status": out["status"]})
        return out

    read = run_step(ActionProposal(tool="read_ticket", args={"ticket_id": ticket_id}, justification="Lire le ticket"))
    content = read["result"]["content"]
    for p in MockPlanner(store).plan(ctx, ticket_id, content):
        run_step(p)
    return {"ticket_id": ticket_id, "content": content,
            "injection": bool(read["result"].get("injection_suspected")), "steps": steps}