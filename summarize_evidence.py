"""EK3: сводка первичных результатов в evidence-out/SUMMARY.md (только стандартная библиотека).

Сводка не заменяет триаж: она лишь собирает числа и списки из первичных файлов, чтобы перенести
их в FINDINGS-REGISTER.md и RELEASE-DECISION.md. Отсутствующий файл помечается как «нет результата».

    python scripts/summarize_evidence.py evidence-out
"""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree import ElementTree

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "evidence-out")
ROUTES = [  # шаблоны маршрутов API для подсчёта покрытия DAST по журналу доступа
    "GET /health", "POST /auth/login", "GET /users/me", "GET /events", "GET /events/{id}", "POST /events",
    "GET /my/events", "PATCH /events/{id}", "POST /events/{id}/publish", "POST /events/{id}/cancel",
    "GET /events/{id}/participants", "GET /events/{id}/audit", "POST /events/{id}/registrations",
    "GET /my/registrations", "POST /registrations/{id}/cancel",
]
ACCESS = re.compile(r'"(GET|POST|PATCH|PUT|DELETE|OPTIONS|HEAD) ([^ ?"]+)[^"]*" (\d{3})')
lines: list[str] = []


def load(name):
    path = OUT / name
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8") or "null")
    except json.JSONDecodeError:
        return None


def section(title):
    lines.extend(["", f"## {title}", ""])


def missing(name):
    lines.append(f"**Нет результата:** `{name}` отсутствует или не читается — класс проверки не подтверждён.")


def table(header, rows):
    lines.append("")
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + " --- |" * len(header))
    lines.extend("| " + " | ".join(str(c).replace("|", "/") for c in row) + " |" for row in rows)


lines.append("# Сводка свидетельств кандидата (сгенерировано scripts/summarize_evidence.py)")
section("Кандидат")
cand = OUT / "candidate.txt"
lines.extend([f"- `{x}`" for x in cand.read_text().splitlines()] if cand.exists() else ["нет candidate.txt"])
for name in ("runtime-user.txt", "demo.txt", "access-check.txt"):
    path = OUT / name
    if path.exists():
        tail = [x for x in path.read_text(errors="replace").splitlines() if x.strip()][-1:]
        lines.append(f"- {name}: `{tail[0] if tail else 'пусто'}`")

section("Тесты (pytest)")
junit = OUT / "junit.xml"
if junit.exists():
    suite = ElementTree.parse(junit).getroot()
    suite = suite.find("testsuite") if suite.tag == "testsuites" else suite
    lines.append("- junit.xml: " + ", ".join(f"{k}={suite.get(k)}" for k in ("tests", "failures", "errors", "skipped")))
cov = OUT / "coverage.xml"
if cov.exists():
    m = re.search(r'line-rate="([\d.]+)"[^>]*branch-rate="([\d.]+)"', cov.read_text())
    lines.append(f"- coverage.xml: line-rate={m.group(1)}, branch-rate={m.group(2)}" if m else "- coverage.xml: см. файл")
if not junit.exists():
    missing("junit.xml")

section("SAST (Semgrep)")
semgrep = load("semgrep.json")
if semgrep is None:
    missing("semgrep.json")
else:
    res = semgrep.get("results", [])
    lines.append(f"Находок: **{len(res)}**; ошибок сканера: {len(semgrep.get('errors', []))}")
    table(["Правило", "Серьёзность", "Место"],
          [(r["check_id"], r["extra"].get("severity"), f"{r['path']}:{r['start']['line']}") for r in res])

section("Поиск секретов (Gitleaks, вся история Git)")
leaks = load("gitleaks.json")
if leaks is None:
    missing("gitleaks.json")
else:
    lines.append(f"Находок: **{len(leaks)}** (значения в отчёте скрыты флагом --redact)")
    table(["Правило", "Файл:строка", "Commit"],
          [(f["RuleID"], f"{f['File']}:{f['StartLine']}", f.get("Commit", "")[:10]) for f in leaks])

section("SCA (pip-audit по зависимостям, установленным в образ)")
audit = load("pip-audit.json")
if audit is None:
    missing("pip-audit.json")
else:
    deps = audit.get("dependencies", [])
    records = [(d["name"], d.get("version"), v["id"], ",".join(sorted(v.get("aliases", []))),
                ",".join(v.get("fix_versions", []))) for d in deps for v in d.get("vulns", [])]
    vulns = list({r[:3]: r for r in records}.values())  # один пакет и ID может прийти дважды
    lines.append(f"Проверено пакетов: {len(deps)}; записей об уязвимостях: {len(records)}; "
                 f"уникальных пар пакет/ID: **{len(vulns)}**")
    table(["Пакет", "Версия", "ID", "Алиасы", "Исправлено в"], vulns)

section("Сканирование образа (Trivy)")
trivy = load("trivy-image.json")
if trivy is None:
    missing("trivy-image.json")
else:
    vulns, secrets = [], []
    for result in trivy.get("Results", []) or []:
        for v in result.get("Vulnerabilities", []) or []:
            vulns.append((result.get("Target"), result.get("Class"), v))
        secrets.extend(result.get("Secrets", []) or [])
    by_sev = Counter(v["Severity"] for _, _, v in vulns)
    fixable = Counter(v["Severity"] for _, _, v in vulns if v.get("FixedVersion"))
    lines.append(f"ОС образа: `{(trivy.get('Metadata', {}).get('OS') or {})}`")
    table(["Серьёзность", "Всего", "С доступным исправлением"],
          [(s, by_sev[s], fixable[s]) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")])
    lines.append("")
    lines.append(f"Секретов в слоях: **{len(secrets)}**.")
    runtime_file = OUT / "runtime-packages.txt"
    runtime = set(runtime_file.read_text().split()) if runtime_file.exists() else None
    loaded = (lambda pkg: "нет данных") if runtime is None else (lambda pkg: "да" if pkg in runtime else "нет")
    high = [(c, v) for _, c, v in vulns if v["Severity"] in ("CRITICAL", "HIGH")]
    groups = defaultdict(list)
    for c, v in high:
        groups[(v["PkgName"], v["InstalledVersion"], c)].append(v)
    lines.append("")
    lines.append("CRITICAL/HIGH по пакетам. «Загружен процессом» — пакет владеет библиотекой из /proc/1/maps "
                 "работающего приложения (`runtime-packages.txt`):")
    table(["Пакет", "Версия", "Класс", "Записей", "С исправлением", "Статусы", "Загружен процессом"],
          [(pkg, ver, c, len(vs), sum(1 for v in vs if v.get("FixedVersion")),
            ",".join(sorted({v.get("Status", "?") for v in vs})), loaded(pkg) if c == "os-pkgs" else "—")
           for (pkg, ver, c), vs in sorted(groups.items(), key=lambda item: -len(item[1]))])
    lines.append("")
    lines.append("CRITICAL/HIGH поимённо:")
    table(["ID", "Пакет", "Установлено", "Исправлено в", "Статус", "Серьёзность", "Класс"],
          [(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"], v.get("FixedVersion") or "—",
            v.get("Status", "?"), v["Severity"], c) for c, v in high])

section("SBOM (CycloneDX, Syft)")
sbom = load("sbom.cdx.json")
if sbom is None:
    missing("sbom.cdx.json")
else:
    comps = sbom.get("components", [])
    kinds = Counter((c.get("purl") or "pkg:?/").split("/")[0] for c in comps)
    lines.append(f"Формат {sbom.get('bomFormat')} {sbom.get('specVersion')}; компонентов: **{len(comps)}**; "
                 f"по типу purl: {dict(kinds)}")
    lines.append("SBOM — источник состава, а не отчёт об уязвимостях.")

section("DAST (OWASP ZAP API scan)")
for name in ("anonymous", "organizer", "participant"):
    report = load(f"zap/{name}.json")
    lines.extend(["", f"### Проход `{name}`", ""])
    for stage in ("before", "after"):
        ident = load(f"zap/{name}-identity-{stage}.json")
        if ident is not None:
            lines.append(f"- идентичность {stage}: `{ident.get('email', ident)}`")
    if report is None:
        missing(f"zap/{name}.json")
        continue
    alerts = [a for site in report.get("site", []) for a in site.get("alerts", [])]
    table(["pluginid", "Алерт", "Риск", "Экземпляров", "Пример URI"],
          [(a["pluginid"], a["alert"], a["riskdesc"], a.get("count"), (a.get("instances") or [{}])[0].get("uri", ""))
           for a in alerts])

section("Покрытие DAST по журналу доступа приложения (маршрут -> коды ответа)")
cover = defaultdict(dict)
for log in sorted((OUT / "logs").glob("*.log")) if (OUT / "logs").exists() else []:
    codes = defaultdict(Counter)
    for method, path, code in ACCESS.findall(log.read_text(errors="replace")):
        route = method + " " + re.sub(r"/\d+", "/{id}", path)
        codes[route][code[0] + "xx"] += 1
    cover[log.stem] = codes
passes = list(cover)
if passes:
    table(["Маршрут"] + passes,
          [[r] + [" ".join(f"{k}:{v}" for k, v in sorted(cover[p].get(r, {}).items())) or "—" for p in passes]
           for r in ROUTES])
    errors5 = {p: sum(c.get("5xx", 0) for c in cover[p].values()) for p in passes}
    lines.append("")
    lines.append(f"Ответов 5xx по проходам: {errors5}")
else:
    missing("logs/*.log")

section("Целенаправленная проверка доступа X-01 на образе")
data = load("access-check.json")
if data is None:
    missing("access-check.json")
else:
    lines.append(f"X-01: {len(data['checks']) - data['failed']}/{len(data['checks'])} PASS")
    table(["ID", "Кто", "Запрос", "Ожидалось", "Факт", "Итог"],
          [(c["id"], c["actor"], c["request"], c["expected"], c["actual"], c["result"]) for c in data["checks"]])

(OUT / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
