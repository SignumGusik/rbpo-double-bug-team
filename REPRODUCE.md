# Воспроизведение кандидата и проверок (EK3)

Документ описывает, как повторить сборку, запуск и все ключевые проверки кандидата и какие признаки результата
ожидаются. Фактические значения конкретного прогона (commit, `image_id`, числа находок) — в
[RELEASE-DECISION.md](RELEASE-DECISION.md) и в связанных результатах GitHub Actions после прогона.

## 1. Что считается кандидатом

| Поле | Где взять | Значение кандидата |
| --- | --- | --- |
| Commit | `git rev-parse HEAD`, строка `commit=` в `evidence-out/candidate.txt` | см. [RELEASE-DECISION.md](RELEASE-DECISION.md#кандидат-и-область-решения) |
| Образ | `docker image inspect --format '{{.Id}}' campus-events:candidate`, строка `image_id=` | там же |
| Базовый образ | строка `base_image=` (digest `python:3.12-slim`, фактически использованный при сборке) | там же |
| Прогон CI | Ссылка на запуск в GitHub Actions | там же |
| Сам образ | файл `campus-events-candidate.tar.gz` в артефакте прогона | `docker load -i campus-events-candidate.tar.gz` |

Если код, образ или настройки изменились после прогона, укажите, какие результаты остаются применимы, и повторите проверки затронутых свойств.

## 2. Необходимые условия

- Python 3.12+, Git и Docker для запуска Linux-контейнера.
- Учебные аккаунты и данные создаются в отдельной SQLite-базе.

## 3. Проверка на GitHub

[Campus Events CI](.github/workflows/ci.yml) запускается при отправке коммита в
`main` и любую ветку `ek3-*`, для pull request в `main`, а также вручную (Run workflow). Он устанавливает Python 3.12,
запускает pytest, собирает Docker-образ и проверяет `/health` и пользователя контейнера.
Semgrep проверяет каталог `app`, а Gitleaks — историю, полученную полным клонированием.
pip-audit работает со списком установленных пакетов из контейнера. Внутренний
пакет `campus-events` виден в полном списке, а его код проверяется отдельно.
Trivy и Syft получают один архив проверенного образа. Его SHA-256 записан в `candidate.txt`.
pip в итоговом образе отсутствует, поэтому состав для pip-audit читается через `importlib.metadata`,
а шаг падает, если pip снова появится в образе.
Затем на образе выполняются функциональный проход `demo.py`, [проверка доступа владельца](scripts/check_access.py)
и снимается список пакетов ОС, библиотеки которых загружены работающим приложением.
DAST выполняет OWASP ZAP API scan по `openapi.json` в отдельной Docker-сети: анонимный проход и проходы
под `organizer1` и `participant1`. Для каждого прохода поднимается новый контейнер с пустой базой,
токен передаётся заголовком `Authorization`, идентичность проверяется через `/users/me` до и после прохода.
Журнал доступа приложения показывает, какие маршруты получили ответ в каждом проходе.
Сохранённые результаты поиска секретов содержат тип находки и её расположение.
Сданный образ и файлы проверки доступны в артефакте `campus-events-ci-<commit>-<attempt>`
на странице запуска в GitHub Actions.

## 4. Локальный повтор

### 4.1. Тесты без Docker

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m pytest
```

Ожидается: `41 passed` (29 тестов EK1 + 3 теста заголовков F-01 + 9 тестов идентификаторов F-02),
`Required test coverage of 100% reached`.

### 4.2. Сборка и запуск образа

```bash
docker build -t campus-events:candidate .
docker run --rm -p 127.0.0.1:8000:8000 \
  --read-only --tmpfs /data:uid=10001,mode=0700 --cap-drop ALL --security-opt no-new-privileges \
  -e JWT_SECRET="$(openssl rand -hex 32)" -e SEED_PASSWORD="$(openssl rand -hex 12)" \
  campus-events:candidate
```

Из другого терминала проверьте ответ приложения.

```bash
curl -i http://127.0.0.1:8000/health      # 200 {"status":"ok"} + заголовки X-Content-Type-Options, Cache-Control
```

Конфигурация стенда: SQLite в `tmpfs` (пустая БД на каждый запуск), корневая ФС только для чтения, без capabilities,
пользователь `10001`, секреты генерируются на запуск и не сохраняются, `ACCESS_TOKEN_MINUTES=120` только для DAST,
чтобы токен не истёк во время прохода.

### 4.3. Функциональный проход

Когда приложение запущено, выполните `python scripts/demo.py` в другом терминале.
Перед запуском установите для текущего процесса тот же учебный `SEED_PASSWORD`,
который передали приложению. Ожидается `26/26 checks passed`.

## 5. Какие результаты сохраняем

| Файл или ссылка | Что подтверждает |
| --- | --- |
| `candidate.txt`, `health-status.txt`, `health.json`, `runtime-user.txt` | Коммит, ID образа, ответ приложения и пользователь контейнера |
| `junit.xml`, `coverage.xml` | Фактический результат тестов и покрытие |
| `semgrep.json`, `gitleaks.json` | Анализ кода и поиск секретов |
| `pip-audit.json`, `trivy-image.json`, `sbom.cdx.json` | Анализ библиотек, образа и список его компонентов |
| `requirements-runtime-full.txt` | Состав Python-пакетов образа, в нём нет pip |
| `runtime-libraries.txt`, `runtime-packages.txt` | Библиотеки и пакеты ОС, загруженные работающим приложением, для триажа Trivy |
| `demo.txt`, `login-headers.txt` | Функциональный проход на образе, заголовки успешного входа без тела ответа |
| `access-check.json`, `access-check.txt` | Проверка X-01: владение объектом для G-03 |
| `zap/{anonymous,organizer,participant}.{json,html,log}`, `zap/*-identity-*.json`, `zap/zap-version.txt` | Отчёты DAST, подтверждение роли прохода, digest образа ZAP |
| `logs/*.log` | Журнал доступа приложения: маршруты и коды ответов по проходам |
| `SUMMARY.md` | Сводка для реестра и решения, не заменяет первичные файлы |
