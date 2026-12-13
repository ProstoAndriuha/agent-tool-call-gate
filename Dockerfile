FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt mcp_server/requirements-mcp.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-mcp.txt

COPY agentgate ./agentgate
COPY mcp_server ./mcp_server
COPY policies ./policies

CMD ["python", "mcp_server/server.py"]
