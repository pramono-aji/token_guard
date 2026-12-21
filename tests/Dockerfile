ARG PLAYWRIGHT_VERSION=1.66.0
FROM mcr.microsoft.com/playwright/python:v${PLAYWRIGHT_VERSION}-noble
ARG PLAYWRIGHT_VERSION

WORKDIR /integration
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt 'pytest>=8,<10' "playwright==${PLAYWRIGHT_VERSION}"
COPY dpop.py ./
COPY oidc.py ./
COPY rate_limit.py ./
COPY scripts/register_resource_server.py ./register_resource_server.py
COPY tests/test_integration.py tests/test_browser.py tests/test_dpop.py tests/test_rate_limit.py ./
CMD ["python", "-m", "pytest", "-q"]
