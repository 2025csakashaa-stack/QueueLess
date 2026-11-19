
# Python environment for QueueLess
FROM python:3.14-slim

# Prevent unnecessary Python cache files
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Set the working directory
WORKDIR /app

# Install Python dependencies
COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

# Copy QueueLess application files
COPY app.py .
COPY templates/ ./templates/
COPY static/ ./static/

# Create database directory
RUN mkdir -p /app/database

# Run the application as a non-root user
RUN useradd --create-home --uid 10001 queueless \
    && chown -R queueless:queueless /app

USER queueless

# Container application port
EXPOSE 5000

# Start QueueLess using Waitress
CMD ["waitress-serve", "--listen=0.0.0.0:5000", "app:app"]
