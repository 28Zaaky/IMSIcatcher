FROM python:3.11-slim

WORKDIR /app

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code
COPY src/ ./src/
COPY config/ ./config/
COPY main.py cli.py quick_start.py ./

# Initialize database directory
RUN mkdir -p /app/data /app/logs

# Environment
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV IMSI_DB_PATH=/app/data/imsi_catcher.db

# Expose ports
EXPOSE 5000 5001

# Default command
CMD ["python", "main.py", "api", "--host", "0.0.0.0", "--port", "5000"]
