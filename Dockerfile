FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY touchstone ./touchstone
COPY experiment_results.json ./experiment_results.json
COPY pyproject.toml ./pyproject.toml

EXPOSE 8000

CMD ["sh", "-c", "uvicorn touchstone.app:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
