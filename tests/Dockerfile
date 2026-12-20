FROM python:3.13-slim

WORKDIR /integration
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt 'pytest>=8,<10'
COPY tests/test_integration.py ./
CMD ["python", "-m", "pytest", "-q"]
