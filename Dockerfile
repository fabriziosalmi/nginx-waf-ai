FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Unprivileged runtime user with a fixed UID
RUN groupadd --gid 10001 wafai \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin wafai

# Copy application code
COPY --chown=wafai:wafai src/ src/
COPY --chown=wafai:wafai cli.py .
COPY --chown=wafai:wafai run_server.py .

# Create directories for models, logs, and config
RUN mkdir -p models logs config data && chown -R wafai:wafai /app

# Set environment variables
ENV PYTHONPATH=/app
ENV WAF_AI_LOG_LEVEL=INFO
ENV WAF_AI_HOST=0.0.0.0
ENV WAF_AI_PORT=8000

# Expose the API port
EXPOSE 8000

USER wafai

# Default command (the one docker-compose.yml runs too)
CMD ["python", "run_server.py"]
