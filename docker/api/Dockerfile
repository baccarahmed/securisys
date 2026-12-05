# API FastAPI — Securisys-Demo
FROM python:3.13-slim

WORKDIR /app

# Dépendances système minimales
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Dépendances Python
COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

# Code de l'application
COPY api ./api
COPY securisys ./securisys
COPY email_security ./email_security
COPY ai_modules ./ai_modules
COPY database ./database
COPY auth ./auth
COPY extractors.py ./
COPY safe_browsing_v5.py ./
COPY virustotal_checker.py ./
COPY reputation.py ./
COPY agrégateur.py ./
COPY config_secrets.py ./
COPY .env.example ./

# L'API n'est pas exposée directement : Nginx fait le reverse proxy
EXPOSE 8000

ENV PYTHONUNBUFFERED=1
ENV SECURISYS_ENV=production

CMD ["uvicorn", "api.app:app", "--host", "0.0.0.0", "--port", "8000"]
