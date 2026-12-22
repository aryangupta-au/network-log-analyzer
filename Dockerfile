# Network Log Analyser -- REST API image.
#
# Standard library only, so there is no dependency-install layer and
# the image stays small.  Runs as a non-root user; the SQLite database
# lives on the /data volume so findings survive container replacement.
#
#   docker build -t network-log-analyser .
#   docker run --rm -p 127.0.0.1:8000:8000 -v analyser-data:/data \
#       network-log-analyser
#   curl http://127.0.0.1:8000/health
#
# The API has no authentication: publish it on localhost only, or put
# a reverse proxy with auth/TLS in front of it (see README).

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ANALYZER_DB=/data/network-log-analyser.db \
    ANALYZER_HOST=0.0.0.0 \
    ANALYZER_PORT=8000

WORKDIR /app

# Application code and the labelled synthetic samples (for demos/tests).
COPY analyzer/ ./analyzer/
COPY main.py config.example.toml config.example.json ./
COPY sample_logs/ ./sample_logs/

# Non-root runtime user that owns the data volume mount point.
RUN useradd --create-home --uid 10001 analyser \
    && mkdir -p /data \
    && chown -R analyser:analyser /app /data
USER analyser

VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["python", "-m", "analyzer.api"]
