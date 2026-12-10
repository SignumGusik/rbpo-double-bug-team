"""ЕК3, X-01: проверка доступа владельца на запущенном образе (SR-02, SR-03, D-01, условие G-03).

Положительный контроль: владелец получает список участников и меняет своё мероприятие.
Отказ: другой вошедший организатор, участник и аноним не получают данных участников и не меняют чужие объекты.
После каждой попытки изменения владелец сверяет, что состояние объекта сохранилось.

Запуск: BASE_URL=http://127.0.0.1:8000 SEED_PASSWORD=... python scripts/check_access.py [результат.json]
Код выхода 0 — все проверки прошли.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta

BASE_URL = os.getenv("BASE_URL", "http://127.0.0.1:8000")
PASSWORD = os.environ["SEED_PASSWORD"]
EMAIL_P1 = "participant1@campus.local"
checks: list[dict] = []


def call(method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(BASE_URL + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def login(email):
    status, body = call("POST", "/auth/login", body={"email": email, "password": PASSWORD})
    assert status == 200, f"login {email}: {status}"
    token = json.loads(body)["access_token"]
    status, body = call("GET", "/users/me", token)
    assert status == 200 and json.loads(body)["email"] == email, f"identity {email}: {status}"
    return token


def record(check_id, actor, request, expected, actual, ok):
    checks.append({"id": check_id, "actor": actor, "request": request,
                   "expected": expected, "actual": actual, "result": "PASS" if ok else "FAIL"})


def expect(check_id, actor, method, path, expected, token=None, body=None, email_allowed=False):
    status, text = call(method, path, token, body)
    leaked = EMAIL_P1 in text
    ok = status == expected and (email_allowed or not leaked)
    record(check_id, actor, f"{method} {path}", expected, status, ok)
    return text


def owner_view(owner, event_id):
    return {event["id"]: event for event in json.loads(call("GET", "/my/events", owner)[1])}[event_id]


def main():
    owner = login("organizer1@campus.local")
    other = login("organizer2@campus.local")
    p1 = login(EMAIL_P1)
    p2 = login("participant2@campus.local")

    starts_at = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    body = {"title": "Owner event", "description": "X-01", "location": "Room 1", "starts_at": starts_at, "capacity": 5}
    event_id = json.loads(call("POST", "/events", owner, body)[1])["id"]
    call("POST", f"/events/{event_id}/publish", owner)
    registration_id = json.loads(call("POST", f"/events/{event_id}/registrations", p1)[1])["id"]

    text = expect("AC-01", "organizer1 (владелец)", "GET", f"/events/{event_id}/participants", 200, owner,
                  email_allowed=True)
    checks[-1]["result"] = "PASS" if checks[-1]["result"] == "PASS" and EMAIL_P1 in text else "FAIL"
    expect("AC-02", "organizer2", "GET", f"/events/{event_id}/participants", 404, other)
    expect("AC-03", "participant1", "GET", f"/events/{event_id}/participants", 403, p1)
    expect("AC-04", "аноним", "GET", f"/events/{event_id}", 200)

    expect("AC-05", "organizer2", "PATCH", f"/events/{event_id}", 404, other, {"title": "Changed by other"})
    expect("AC-06", "organizer2", "POST", f"/events/{event_id}/cancel", 404, other)
    expect("AC-07", "participant2", "POST", f"/registrations/{registration_id}/cancel", 404, p2)
    event = owner_view(owner, event_id)
    record("AC-08", "organizer1 (владелец)", "состояние после чужих попыток", "published, Owner event, reserved=1",
           f"{event['status']}, {event['title']}, reserved={event['reserved']}",
           event["status"] == "published" and event["title"] == "Owner event" and event["reserved"] == 1)

    expect("AC-09", "organizer1 (владелец)", "PATCH", f"/events/{event_id}", 200, owner, {"title": "Changed by owner"})
    checks[-1]["result"] = "PASS" if owner_view(owner, event_id)["title"] == "Changed by owner" else "FAIL"

    failed = [check for check in checks if check["result"] != "PASS"]
    for check in checks:
        print(f"[{check['result']}] {check['id']} {check['actor']}: {check['request']} -> {check['actual']}")
    print(f"\n== {len(checks) - len(failed)}/{len(checks)} access checks passed against {BASE_URL}")
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as fh:
            json.dump({"base_url": BASE_URL, "checks": checks, "failed": len(failed)}, fh, ensure_ascii=False, indent=2)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
