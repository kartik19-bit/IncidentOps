# Single production-grade Dockerfile for IncidentOps
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Prevent Python from writing .pyc and buffer stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy source code and demo scripts
COPY . .

# Generate initial demo database & logs during image build
RUN python -m demo_data.seed_database && \
    python -m demo_data.generate_logs

# Expose default MCP port and FastAPI port
EXPOSE 8000 8080

# Default command runs the CLI
CMD ["python", "-m", "src.cli.app"]
