# GATEKEEP dashboard — Railway deploy.
# Recreated in the VM on 5 Dec 2026: the Opus audit patch that added these two
# files was lost (never committed or pushed), so this restores the same fix.
# Without it Railway fails with "No module named gatekeep".
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
COPY traces ./traces
RUN pip install --no-cache-dir -e .
EXPOSE 8765
CMD ["sh", "-c", "python -m gatekeep serve --host 0.0.0.0 --port ${PORT:-8765}"]
