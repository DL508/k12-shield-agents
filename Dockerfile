FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
# Core runs on stdlib; install extras for the MCP server / API layers.
RUN pip install --no-cache-dir -r requirements.txt || true

COPY . .
ENV PYTHONPATH=/app/src
CMD ["python", "demo.py"]
