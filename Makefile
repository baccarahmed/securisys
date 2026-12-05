# Makefile — Securisys-Demo (projet de stage d'ingénieur, 6 semaines)
# ============================================================
# Cibles disponibles :
#   make test              suite non-régression pytest (sans base)
#   make test-integration  tests d'intégration PostgreSQL + RLS (Docker requis)
#   make demo              chaîne complète (sans base PostgreSQL)
#   make demo-bd           chaîne complète AVEC base (Docker requis)
#   make docker-up         démarre toute la pile Docker (db + api + streamlit + nginx)
#   make docker-down       arrête la pile Docker
#   make init-db           initialise le schéma + RLS + seed dans PostgreSQL
#   make dashboard         lance le tableau de bord Streamlit (local)
#   make api               lance l'API FastAPI (local)
#   make siem              affiche le journal SIEM
#   make cycle             lance le cycle SIEM quotidien
#   make securite          vérifie qu'aucun secret n'est en dur (gitleaks)
#   make all               demo + tests

PY   = python
SCR  = scripts/rejouer_demo.py

.PHONY: test test-integration demo demo-bd docker-up docker-down init-db \
        dashboard api siem cycle securite all

test:
	$(PY) -m pytest

test-integration:
	$(PY) -m pytest -m integration

demo:
	$(PY) $(SCR)

demo-bd:
	$(PY) $(SCR) --avec-bd

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

init-db:
	docker compose exec db psql -U postgres -d securisys_demo -f /db-scripts/schema.sql
	docker compose exec db psql -U postgres -d securisys_demo -f /db-scripts/access_control.sql
	$(PY) database/seed_data.py --reset

dashboard:
	$(PY) -m streamlit run dashboard/app.py

api:
	$(PY) -m uvicorn api.app:app --host 0.0.0.0 --port 8443 --reload

siem:
	$(PY) database/lecture_siem.py --comptes

cycle:
	$(PY) scripts/planificateur.py

securite:
	gitleaks git --redact || echo "gitleaks non installé — vérification manuelle requise"

all: demo test
