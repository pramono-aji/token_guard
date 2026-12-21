FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY route.py oidc.py dpop.py rate_limit.py migration.py oauth_clients.py ./
COPY resource_servers ./resource_servers
COPY scripts/register_resource_server.py ./register_resource_server.py
COPY scripts/register_oauth_client.py ./register_oauth_client.py
COPY migrations ./migrations
COPY templates ./templates
COPY static ./static

EXPOSE 3000
CMD ["uvicorn", "route:app", "--host", "0.0.0.0", "--port", "3000"]
