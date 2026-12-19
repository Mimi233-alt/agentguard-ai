"""Modèles Pydantic : contexte de l'agent, action proposée, décision."""
from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["allow", "deny", "needs_approval"]
Origin = Literal["task", "ticket_content"]  # d'où vient l'action : tâche initiale ou contenu non fiable
Role = Literal["viewer", "support", "admin"]
Status = Literal["open", "pending", "closed", "escalated"]


class AgentContext(BaseModel):
    """Qui agit, avec quel rôle et sur quels tickets il a été affecté (moindre privilège)."""
    agent_id: str = "agent-support-1"
    role: Role = "support"
    assigned_tickets: list[str] = Field(default_factory=list)


class ActionProposal(BaseModel):
    """Action proposée par l'agent (LLM). Rien n'est exécuté tant que le Guard n'a pas tranché."""
    tool: str
    args: dict = Field(default_factory=dict)
    origin: Origin = "task"
    justification: str = ""


class Decision(BaseModel):
    verdict: Verdict
    rule_id: str
    reason: str
    risk_score: float = 0.0


# Schémas d'arguments par outil (validation stricte)
class ReadTicketArgs(BaseModel):
    ticket_id: str


class ProposeReplyArgs(BaseModel):
    ticket_id: str
    text: str


class UpdateStateArgs(BaseModel):
    ticket_id: str
    status: Status
