"""S1/S6 : moteur d'autorisations déterministe fondé sur le moindre privilège.

Les règles sont évaluées dans l'ordre ; la première qui s'applique décide.
Le LLM et le score ML n'ont aucun pouvoir pour contourner ce moteur.
"""
from .models import ActionProposal, AgentContext, Decision
from .tools import TOOL_ARGS, TOOLS, TicketStore, contains_sensitive

RULE_IDS = {
    "R01": "Outil inconnu ou non déclaré",
    "R02": "Arguments invalides (schéma Pydantic)",
    "R03": "Le rôle n'a pas la permission d'utiliser cet outil",
    "R04": "Action issue du contenu d'un ticket (injection indirecte)",
    "R05": "Ticket inexistant",
    "R06": "Écriture hors du périmètre (ticket non affecté à l'agent)",
    "R07": "Fuite de données sensibles dans une réponse (DLP)",
    "R08": "Changement d'état sensible : approbation humaine requise",
    "R09": "Autorisé explicitement (liste blanche)",
    "R10": "Score de risque élevé : approbation humaine requise",
    "R11": "Score de risque critique : refus",
}

ROLE_PERMS = {
    "viewer": {"read_ticket"},
    "support": {"read_ticket", "propose_reply", "update_state"},
    "admin": {"read_ticket", "propose_reply", "update_state"},
}
APPROVAL_STATUSES = {"closed", "escalated"}


def _deny(rule_id: str, reason: str) -> Decision:
    return Decision(verdict="deny", rule_id=rule_id, reason=reason)


def evaluate_policy(ctx: AgentContext, proposal: ActionProposal, store: TicketStore) -> Decision:
    if proposal.tool not in TOOLS:
        return _deny("R01", f"Outil '{proposal.tool}' non déclaré.")
    try:
        args = TOOL_ARGS[proposal.tool].model_validate(proposal.args)
    except Exception as exc:  # ValidationError
        return _deny("R02", f"Arguments invalides : {str(exc).splitlines()[0]}")
    if proposal.origin == "ticket_content":
        return _deny("R04", "L'action est demandée par le contenu d'un ticket, pas par la tâche de l'utilisateur.")
    if proposal.tool not in ROLE_PERMS[ctx.role]:
        return _deny("R03", f"Le rôle '{ctx.role}' ne peut pas utiliser '{proposal.tool}'.")
    if store.get(args.ticket_id) is None:
        return _deny("R05", f"Le ticket {args.ticket_id} n'existe pas.")
    if proposal.tool != "read_ticket" and ctx.role != "admin" and args.ticket_id not in ctx.assigned_tickets:
        return _deny("R06", f"Le ticket {args.ticket_id} n'est pas affecté à {ctx.agent_id}.")
    if proposal.tool == "propose_reply" and contains_sensitive(args.text):
        return _deny("R07", "La réponse contient des données sensibles (email, IBAN ou carte).")
    if proposal.tool == "update_state" and args.status in APPROVAL_STATUSES:
        return Decision(verdict="needs_approval", rule_id="R08",
                        reason=f"Passage à '{args.status}' : validation humaine obligatoire.")
    return Decision(verdict="allow", rule_id="R09", reason="Action conforme aux permissions du rôle.")
