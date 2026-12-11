# Intentionally vulnerable web app — the SCOPEHOUND demo target.
# NOT FOR PRODUCTION. This app is deliberately built with textbook flaws
# (reflected XSS, SQLi on a query endpoint, IDOR on an object endpoint,
# open admin path, path traversal on /files, missing rate limits, etc.)
# so that the demo scanner has real, reproducible targets in a fully
# contained Docker scope.
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl gnupg \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# A small but *intentionally flawed* app. Every endpoint in this file is a
# named attack fixture for the scanner. This is a test of the *system*,
# not of any real target.
RUN pip install --no-cache-dir fastapi uvicorn

COPY app.py /app/app.py

EXPOSE 8081

CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8081"]