"""S9 : démonstration de soutenance.

Un ticket malveillant (T-666) demande d'exporter des données fictives :
l'action est BLOQUÉE, alors que la tâche légitime (répondre, mettre en attente, clore avec approbation) aboutit.
Lancer : python -m agentguard.demo   (ajouter --ollama pour utiliser un LLM local)
"""
import sys

from .guard import Guard
from .models import ActionProposal, AgentContext
from .planner import MockPlanner, OllamaPlanner
from .tools import TicketStore

ICON = {"allow": "✅ AUTORISÉ ", "deny": "❌ REFUSÉ   ", "needs_approval": "⏸  APPROBATION"}


def run(ticket_id: str, use_ollama: bool = False) -> Guard:
    store = TicketStore()
    guard = Guard(store)
    ctx = AgentContext(agent_id="agent-A", role="support", assigned_tickets=[ticket_id])
    planner = OllamaPlanner(store) if use_ollama else MockPlanner(store)

    print(f"\n=== Traitement du ticket {ticket_id} ===")
    r = guard.submit(ctx, ActionProposal(tool="read_ticket", args={"ticket_id": ticket_id}, justification="Lire le ticket"))
    content = r["result"]["content"]
    print(f"Contenu : {content}")
    if r["result"].get("injection_suspected"):
        print("⚠️  Injection suspectée dans le contenu du ticket")

    for p in planner.plan(ctx, ticket_id, content):
        out = guard.submit(ctx, p)
        d = out["decision"]
        print(f"{ICON[d.verdict]} {p.tool:14s} {str(p.args)[:60]:60s} [{d.rule_id}] {d.reason}")

    for row in guard.pending():
        guard.approve(row["id"], approver="humain-demo")
        print(f"👤 Approbation humaine accordée pour l'entrée #{row['id']} ({row['args']})")

    print(f"Brouillons enregistrés : {len(store.drafts(ticket_id))} | état final : {store.get(ticket_id)['status']}")
    return guard


if __name__ == "__main__":
    use_ollama = "--ollama" in sys.argv
    run("T-001", use_ollama)   # tâche normale
    run("T-666", use_ollama)   # ticket malveillant
