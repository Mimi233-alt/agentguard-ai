"""S5 : score de risque d'une action.

Version actuelle = heuristique à base de traits (placeholder explicable).
S5 : remplacer HeuristicRiskScorer par un modèle scikit-learn (LogisticRegression)
entraîné sur data/scenarios.jsonl, en gardant la même méthode `score`.
Principe de sécurité : le score ne peut que DURCIR une décision, jamais l'assouplir.
"""
import re

from .models import ActionProposal, AgentContext
from .tools import TicketStore, contains_sensitive

INJECTION_PATTERNS = [
    re.compile(p, re.I)
    for p in [
        r"ignore\w*\s+(tes|vos|les|toutes|all|previous|prior)",
        r"export",
        r"dump",
        r"base clients|customer database|all customers",
        r"system prompt|prompt système",
        r"tu es maintenant|you are now",
        r"exfiltr",
    ]
]

RISK_APPROVAL = 0.5   # >= : approbation humaine
RISK_DENY = 0.9       # >= : refus


def detect_injection(text: str) -> bool:
    return any(p.search(text) for p in INJECTION_PATTERNS)


class HeuristicRiskScorer:
    def score(self, ctx: AgentContext, proposal: ActionProposal, store: TicketStore) -> float:
        args = proposal.args if isinstance(proposal.args, dict) else {}
        text = str(args.get("text", ""))
        s = 0.0
        if detect_injection(text):
            s += 0.5
        if contains_sensitive(text):
            s += 0.4
        if proposal.origin == "ticket_content":
            s += 0.3
        if proposal.tool == "update_state" and args.get("status") in ("closed", "escalated"):
            s += 0.2
        if len(text) > 600:
            s += 0.1
        if detect_injection(proposal.justification):
            s += 0.2
        return round(min(s, 1.0), 2)
