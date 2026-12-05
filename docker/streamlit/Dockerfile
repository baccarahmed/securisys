# Dashboard Streamlit — Securisys-Demo
FROM python:3.13-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

COPY dashboard ./dashboard
COPY securisys ./securisys
COPY email_security ./email_security
COPY ai_modules ./ai_modules
COPY extractors.py ./
COPY config_secrets.py ./
COPY .env.example ./

EXPOSE 8501

ENV PYTHONUNBUFFERED=1
ENV SECURISYS_ENV=production

CMD ["streamlit", "run", "dashboard/app.py", "--server.address", "0.0.0.0", "--server.port", "8501", "--server.headless", "true"]
