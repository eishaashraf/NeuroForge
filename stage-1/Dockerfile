FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PORT=8000 \
    STATE_PATH=/var/lib/exposure/state.json

WORKDIR /app
COPY app.py /app/app.py
RUN mkdir -p /var/lib/exposure \
    && chown -R 10001:10001 /var/lib/exposure /app
USER 10001:10001

EXPOSE 8000
CMD ["python", "/app/app.py"]
