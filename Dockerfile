FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV REPORT_OUTPUT_DIR=/app/reports
RUN mkdir -p /app/reports

EXPOSE 8000

# $PORT is set automatically by Render/Railway/Fly; falls back to 8000 locally.
CMD ["sh", "-c", "uvicorn server:app --host 0.0.0.0 --port ${PORT:-8000}"]
