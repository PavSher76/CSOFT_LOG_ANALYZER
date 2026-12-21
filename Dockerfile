FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY analyzer ./analyzer
COPY pyproject.toml README.md ./

ENV PYTHONUNBUFFERED=1
EXPOSE 8765

CMD ["python", "-m", "analyzer", "serve", "--host", "0.0.0.0", "--port", "8765", "--no-ingest"]
