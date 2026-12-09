# EK3, D-04: многоэтапная сборка, в итоговом образе нет pip-кеша, тестов и исходников вне пакета app.
# Базовый образ задан тегом; его фактический digest фиксируется в evidence/candidate.txt при сборке в CI.
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY app ./app
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_URL=sqlite:////data/campus_events.db
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir /data && chown app /data
COPY --from=build /install /usr/local
# Секреты (JWT_SECRET, SEED_PASSWORD) в образ не попадают: только через окружение при запуске.
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
