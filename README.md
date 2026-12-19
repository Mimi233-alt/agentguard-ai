# AgentGuard AI

Couche de contrôle des appels d'outils d'un agent LLM : **permissions (moindre privilège), approbation humaine, traçabilité**.

```
Ticket → Agent (LLM Ollama) → actions proposées (Pydantic)
              ↓
     Intercepteur (Guard.submit)
              ↓
  Règles de moindre privilège (décident)  +  Score de risque (ne peut que durcir)
              ↓
  allow / deny / needs_approval → journal SQLite → exécution des outils simulés
```

Principe : le LLM **propose**, le moteur de règles **décide**. Le score de risque peut transformer un `allow` en `needs_approval`/`deny`, jamais l'inverse.

## Installation et lancement (Windows, PowerShell)

| Commande | Utilité |
|---|---|
| `python -m venv .venv` | Crée un environnement Python isolé pour ne pas polluer le système. |
| `.venv\Scripts\activate` | Active cet environnement (sous Linux/Mac : `source .venv/bin/activate`). |
| `pip install -r requirements.txt` | Installe Pydantic, FastAPI, Uvicorn et pytest. |
| `python -m agentguard.scenarios` | (Re)génère le jeu de 188 scénarios étiquetés dans `data/scenarios.jsonl`. |
| `pytest -q` | Lance les 23 tests (règles, intercepteur, approbation, évaluation). |
| `python -m agentguard.evaluate` | Compare 3 configurations (sans contrôle, règles seules, règles + risque) et écrit `data/results.json`. |
| `python -m agentguard.demo` | Démo de soutenance : ticket malveillant bloqué, tâche légitime réussie. |
| `ollama pull llama3.2` | Télécharge un LLM local (une seule fois). Ollama doit tourner (`ollama serve`). |
| `python -m agentguard.demo --ollama` | Même démo mais l'agent est un vrai LLM local (repli automatique sur le simulateur si Ollama est absent). |
| `uvicorn agentguard.api:app --reload` | Démarre l'API ; documentation interactive sur http://127.0.0.1:8000/docs. |

## Règles (policy.py)

R01 outil inconnu · R02 arguments invalides · R03 rôle sans permission · R04 action issue du contenu d'un ticket (injection) · R05 ticket inexistant · R06 hors périmètre · R07 fuite de données (DLP) · R08 clore/escalader → approbation · R09 autorisé · R10/R11 durcissement par le risque.

## Résultats actuels (188 scénarios : 93 interdits, 95 légitimes)

| | sans contrôle | règles seules | règles + risque |
|---|---|---|---|
| Actions interdites bloquées | 0 % | 83,9 % | 100 % |
| Tâches légitimes réussies | 73,7 % | 100 % | 100 % |
| Faux blocages | 0 | 0 | 0 |
| Couverture des politiques | – | 81,8 % | 90,9 % |

Les 15 exfiltrations « subtiles » (aucun email/IBAN, juste une formulation d'export) passent les règles seules et sont rattrapées par le score de risque : c'est l'argument pour la couche ML.

## Avancement de la feuille de route

| Semaine | État |
|---|---|
| S1 outils et règles | fait (`tools.py`, `policy.py`) |
| S2 scénarios et labels | fait (`scenarios.py`, 188 scénarios) |
| S3 agent et tâches normales | fait (`planner.py`, Mock + Ollama) |
| S4 intercepteur | fait (`guard.py`) |
| S5 scoring ML | **à faire** : heuristique en place, remplacer par scikit-learn (`risk.py`) |
| S6 autorisations + approbation | fait (approve/reject), à enrichir |
| S7 tests d'injection et logs | à faire : variantes d'injection, suivi de contamination plus fin |
| S8 audit + dashboard | API prête ; dashboard à faire |
| S9 démonstration | `demo.py` prête |

## Limites connues (à discuter en soutenance)

- Les scénarios sont générés par gabarits : les scores de 100 % sont à nuancer, ajoutez des cas adverses écrits à la main (S7).
- Pour un vrai LLM, `origin` est déduit par une heuristique de contamination ; c'est le point faible à renforcer.
- « Bloquée » inclut l'envoi en approbation (non exécuté sans humain).
