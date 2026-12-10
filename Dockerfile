FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create a non-root least-privilege user for container execution
RUN groupadd --gid 10001 triage && \
    useradd --uid 10001 --gid triage --shell /usr/sbin/nologin --create-home triage

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY src/ ./src/

USER triage

ENTRYPOINT ["python", "-m", "src.main"]
