# Makefile — rejeu complet de la démonstration Securisys-Demo
# ============================================================
# Équivalent Make des targets de « scripts/rejouer_demo.py » (qui marche
# Y COMPRIS sans GNU make, sous Windows). Les deux chemins donnent le
# même résultat : si `make` manque, utilisez le script Python.
#
#   make test            suite non-régression pytest
#   make demo            chaîne complète (sans base PostgreSQL)
#   make demo-bd         chaîne complète AVEC base (require Docker up)
#   make dashboard       lance le tableau de bord Streamlit
#   make all             demo + tests

PY   = python
SCR  = scripts/rejouer_demo.py

.PHONY: test demo demo-bd dashboard api siem cycle all

test:
	$(PY) -m pytest

demo:
	$(PY) $(SCR)

demo-bd:
	$(PY) $(SCR) --avec-bd

dashboard:
	$(PY) -m streamlit run dashboard/app.py

siem:
	$(PY) database/lecture_siem.py --comptes

cycle:
	$(PY) scripts/planificateur.py

api:
	$(PY) -m uvicorn api.app:app --host 0.0.0.0 --port 8443 --reload

all: demo test