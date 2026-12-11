# Воспроизведение кандидата и проверок (ЕК3)

## 1. Какой образ проверяли

- Ветка с комплектом ЕК3 — `ek3-gitleaks-cleanup`.
- Коммит, из которого собран образ — `ac6b17bfbcc8f19fca45632925453fd37e0ff90b`.
- ID образа — `sha256:fda45c8f0a5b26efe418586650216f4a7b862183de328c40215dda3a185115fe`.
- SHA-256 распакованного архива — `dfc7190532ed94f589ded8d47e49d3748d41f4f0211ea09046944581854ed29e`.
- Сохранённый файл `campus-events-candidate.tar.gz` доступен в [артефакте сборки][image-archive]. Происхождение образа и условия выпуска зафиксированы в [решении](RELEASE-DECISION.md).

## 2. Необходимые условия

- Git, Python 3.12+, Docker с поддержкой Linux-контейнеров, `openssl` и `curl`.
- Команды ниже рассчитаны на Bash или Zsh. В Windows можно использовать Git Bash с запущенным Docker Desktop.
- Стенд использует вымышленные аккаунты, отдельную SQLite-базу и адрес `127.0.0.1:8000`.

## 3. Проверка на GitHub

Все три прогона связаны с образом из раздела 1.

| Прогон | Что проверили | Результаты |
| --- | --- | --- |
| Сборка и проверки состава | pytest, запуск Docker, `/health`, Semgrep, Gitleaks, pip-audit, Trivy и SBOM. pip-audit использует список пакетов из образа, сформированный через `importlib.metadata`. | [Прогон][build-run] · [Отчёты][build-reports] · [Образ][image-archive] |
| Функциональный проход и X‑01 | Загрузили архив, сверили SHA-256 и ID образа, проверили `/health` и пользователя контейнера. Выполнили демо и X‑01, сохранили заголовки успешного входа и список загруженных библиотек. Повтор дал `26/26` для демо и `9/9` для X‑01. | [Прогон, попытка 2][owner-run] · [Отчёты][owner-reports] |
| Пассивный ZAP | Записали ответы на 17 штатных запросов к 15 операциям API. Отдельно прошли сценарии без входа, под организатором и под участником. Роль каждого вошедшего проверили через `/users/me`. | [Прогон][passive-run] · [Три отчёта и покрытие][passive-reports] |

Перед передачей трафика в ZAP значения паролей и токенов удалили из записи.
Приложение остановили, а ZAP 2.17.1 импортировал запись в контейнере без сети
с параметром `sendRequests: false`. Отчёт содержит одно информационное сообщение
о распознанном запросе входа (`10111`).
[Сценарий и конфигурация][passive-code] · [Разбор результатов](EVIDENCE-INDEX.md#пассивная-проверка-api).

## 4. Локальный повтор

### 4.1. Тесты без Docker

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
```

Ожидается `41 passed` и 100% покрытия строк и ветвей приложения.
В Windows путь к активации из Git Bash — `. .venv/Scripts/activate`.

### 4.2. Сборка и запуск образа

Для запуска зафиксированного кандидата используется файл
`campus-events-candidate.tar.gz` из [артефакта сборки][image-archive].
ZIP-артефакт распаковывается в корень репозитория. Команда `docker load`
загружает сжатый файл `tar.gz` напрямую. ID загруженного образа сверяется со
значением из раздела 1.

Сборка из исходников выполняется на коммите из раздела 1 командой
`docker build -t campus-events:local-build .`.

Команды разделов 4.2 и 4.3 выполняются из корня репозитория в одной сессии
оболочки.

```bash
docker load -i campus-events-candidate.tar.gz
CANDIDATE_IMAGE='sha256:fda45c8f0a5b26efe418586650216f4a7b862183de328c40215dda3a185115fe'
test "$(docker image inspect --format '{{.Id}}' campus-events:candidate)" = "$CANDIDATE_IMAGE"
```

После сверки ID контейнер запускается в фоновом режиме и публикует порт только
на `127.0.0.1:8000`. Ключ подписи JWT и пароль учебных аккаунтов генерируются
один раз на запуск и передаются контейнеру через переменные окружения.

```bash
export JWT_SECRET="$(openssl rand -hex 32)"
export SEED_PASSWORD="$(openssl rand -hex 12)"
export BASE_URL=http://127.0.0.1:8000

docker run --detach --rm --name campus-events-local \
  --publish 127.0.0.1:8000:8000 \
  --read-only --tmpfs /data:uid=10001,mode=0700 --cap-drop ALL \
  --security-opt no-new-privileges -e JWT_SECRET -e SEED_PASSWORD \
  "$CANDIDATE_IMAGE"
```

Готовность приложения подтверждается ответом HTTP `200` с телом
`{"status":"ok"}` на `GET /health`. ID образа, заголовки и тело ответа
сохраняются в `evidence-out/local-check/`.

```bash
mkdir -p evidence-out/local-check
docker image inspect --format '{{.Id}}' "$CANDIDATE_IMAGE" > evidence-out/local-check/image-id.txt
curl --silent --show-error --fail --retry 15 --retry-connrefused --retry-delay 1 --max-time 5 \
  --dump-header evidence-out/local-check/health-headers.txt \
  --output evidence-out/local-check/health.json "$BASE_URL/health"
head -n 1 evidence-out/local-check/health-headers.txt
cat evidence-out/local-check/health.json
```

### 4.3. Функциональный проход и X-01

Сценарий `scripts/demo.py` проверяет основные операции API.
Сценарий `scripts/check_access.py` проверяет доступ к мероприятиям и спискам
участников. Адрес API задаётся переменной `BASE_URL`. Для входа используется
пароль `SEED_PASSWORD`, переданный контейнеру при запуске.

```bash
python3 scripts/demo.py > evidence-out/local-check/demo.txt
python3 scripts/check_access.py evidence-out/local-check/access-check.json \
  > evidence-out/local-check/access-check.txt
tail -n 1 evidence-out/local-check/demo.txt evidence-out/local-check/access-check.txt
```

Функциональный проход считается успешным при результате `26/26 checks passed`,
проверка X‑01 — при `9/9 access checks passed`. Вывод сценариев и отчёт
`access-check.json` сохраняются в `evidence-out/local-check/`.

При повторном запуске на втором компьютере в G-08 фиксируются дата, платформа,
ID образа, статус `/health` и итог X‑01. [Решение о выпуске](RELEASE-DECISION.md#условия-допуска).

Завершение проверки включает остановку контейнера и очистку переменных сессии.

```bash
docker stop campus-events-local
unset JWT_SECRET SEED_PASSWORD BASE_URL CANDIDATE_IMAGE
```

## 5. Какие результаты сохраняем

| Файл | Что подтверждает |
| --- | --- |
| `candidate.txt`, `health-status.txt`, `health.json`, `runtime-user.txt` | Коммит, ID образа, ответ приложения и пользователь контейнера |
| `junit.xml`, `coverage.xml` | Фактический результат тестов и покрытие |
| `semgrep.json`, `gitleaks.json` | Анализ кода и поиск секретов |
| `pip-audit.json`, `trivy-image.json`, `sbom.cdx.json` | Анализ библиотек, образа и список его компонентов |
| `requirements-runtime-full.txt`, `runtime-packages.txt` | Установленные Python-пакеты и пакеты ОС с загруженными библиотеками |
| `demo.txt`, `login-headers.txt` | Функциональный проход и заголовки успешного входа |
| `access-check.json`, `access-check.txt` | Результаты X‑01 на сохранённом образе |
| `coverage.json`, `container.log`, `zap/{anonymous,organizer,participant}.{json,html,log}`, `zap/*-plan.yml`, `zap/image.txt` | Маршруты, роли и коды ответа, отчёты и конфигурация пассивного ZAP |

[build-run]: https://github.com/SignumGusik/rbpo-double-bug-team/actions/runs/48656505796
[build-reports]: https://github.com/SignumGusik/rbpo-double-bug-team/actions/runs/48656505796/artifacts/16460832597
[image-archive]: https://github.com/SignumGusik/rbpo-double-bug-team/actions/runs/48656505796/artifacts/16460667682
[owner-run]: https://github.com/SignumGusik/rbpo-double-bug-team/actions/runs/48659975274/attempts/2
[owner-reports]: https://github.com/SignumGusik/rbpo-double-bug-team/actions/runs/48659975274/artifacts/16466736444
[passive-run]: https://github.com/SignumGusik/rbpo-double-bug-team/actions/runs/48663456002
[passive-reports]: https://github.com/SignumGusik/rbpo-double-bug-team/actions/runs/48663456002/artifacts/16464398124
[passive-code]: https://github.com/SignumGusik/rbpo-double-bug-team/tree/0b177d3f21e718d569e1430a07311144e9199a9a
