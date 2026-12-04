
# Stage 1: Python base image
FROM python:3.11-slim

# Prevent Python from writing bytecode and buffering logs
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Set application directory
WORKDIR /app

# Stage 2: Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Stage 3: Install Python dependencies separately
COPY requirements.txt .

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Stage 4: Install the spaCy model required by Presidio
RUN python -m spacy download en_core_web_sm
ENV DLP_SPACY_MODEL=en_core_web_sm

# Stage 5: Copy application code
COPY dlp/ ./dlp/
COPY scripts/ ./scripts/
COPY mock_integration/ ./mock_integration/

# Stage 6: Expose application port
EXPOSE 6001 6002

# Stage 7: Start the DLP mock proxy
CMD ["python", "-m", "mock_integration.mock_proxy_server"]
