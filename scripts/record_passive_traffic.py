"""Record ordinary Campus Events traffic for offline passive analysis."""
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import sys
from time import perf_counter

HOST = "127.0.0.1"
PORT = 8000
BASE_URL = f"http://{HOST}:{PORT}"
ROLES = ("anonymous", "organizer", "participant")
REDACT_HEADERS = {"authorization", "cookie", "proxy-authorization", "set-cookie"}


def scrub_headers(headers, body):
    result = []
    for name, value in headers:
        if name.lower() in REDACT_HEADERS:
            value = "Bearer REDACTED" if name.lower() == "authorization" else "REDACTED"
        elif name.lower() == "content-length":
            value = str(len(body.encode()))
        result.append({"name": name, "value": value})
    return result


class RecordedTraffic:
    def __init__(self):
        self.entries = {role: [] for role in ROLES}
        self.coverage = []

    def request(self, role, method, path, route, expected, token=None, data=None, record=True):
        headers = {"Host": f"{HOST}:{PORT}", "Accept": "application/json", "User-Agent": "Campus-Events-EK3"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        submitted = "" if data is None else json.dumps(data)
        if data is not None:
            headers["Content-Type"] = "application/json"
        connection = HTTPConnection(HOST, PORT, timeout=5)
        began = datetime.now(UTC)
        start = perf_counter()
        try:
            connection.request(method, path, submitted if data is not None else None, headers=headers)
            response = connection.getresponse()
            status, reason = response.status, response.reason
            response_headers = response.getheaders()
            body = response.read().decode()
        finally:
            connection.close()
        elapsed = (perf_counter() - start) * 1000
        assert status == expected, f"{role} {method} {route}: expected {expected}, got {status}"
        result = json.loads(body)
        if not record:
            return result
        if data is not None and "password" in data:
            submitted = json.dumps({**data, "password": "REDACTED"})
        if path == "/auth/login":
            body = json.dumps({**result, "access_token": "REDACTED"})
        recorded_request = {
            "method": method, "url": BASE_URL + path, "httpVersion": "HTTP/1.1",
            "headers": scrub_headers(headers.items(), submitted),
            "cookies": [], "queryString": [], "headersSize": -1, "bodySize": len(submitted.encode()),
        }
        if data is not None:
            recorded_request["postData"] = {"mimeType": "application/json", "text": submitted}
        self.entries[role].append({
            "startedDateTime": began.isoformat(), "time": elapsed,
            "request": recorded_request,
            "response": {
                "status": status, "statusText": reason, "httpVersion": "HTTP/1.1",
                "headers": scrub_headers(response_headers, body), "cookies": [], "redirectURL": "",
                "headersSize": -1, "bodySize": len(body.encode()),
                "content": {"size": len(body.encode()), "mimeType": "application/json", "text": body},
            },
            "cache": {}, "timings": {"send": 0, "wait": elapsed, "receive": 0},
        })
        self.coverage.append({"role": role, "method": method, "route": route, "status": status})
        return result

    def write(self, har_dir, report_dir, forbidden):
        for role, entries in self.entries.items():
            document = {"log": {"version": "1.2", "creator": {"name": "Campus Events fixture", "version": "1"}, "entries": entries}}
            content = json.dumps(document, ensure_ascii=False)
            assert all(value not in content for value in forbidden), "Sensitive values must be removed from captured traffic"
            (har_dir / f"{role}.har").write_text(content, encoding="utf-8")
        (report_dir / "coverage.json").write_text(
            json.dumps({"scope": BASE_URL, "requests": self.coverage}, indent=2) + "\n", encoding="utf-8"
        )


def run(har_dir, report_dir):
    traffic = RecordedTraffic()
    request = traffic.request
    password = os.environ["SEED_PASSWORD"]
    schema = request("anonymous", "GET", "/openapi.json", "/openapi.json", 200, record=False)
    request("anonymous", "GET", "/health", "/health", 200)
    tokens = {}
    for role, email in (("organizer", "organizer1@campus.local"), ("participant", "participant1@campus.local")):
        token = request("anonymous", "POST", "/auth/login", "/auth/login", 200,
                        data={"email": email, "password": password})["access_token"]
        identity = request(role, "GET", "/users/me", "/users/me", 200, token)
        assert identity["email"] == email and identity["role"] == role
        tokens[role] = token

    organizer, participant = (tokens[role] for role in ("organizer", "participant"))
    event = request("organizer", "POST", "/events", "/events", 201, organizer, data={
        "title": "EK3 passive check", "description": "Training event", "location": "Room 1",
        "starts_at": (datetime.now(UTC) + timedelta(days=7)).isoformat(), "capacity": 5,
    })
    event_path = f"/events/{event['id']}"
    event_route = "/events/{event_id}"
    request("organizer", "GET", "/my/events", "/my/events", 200, organizer)
    request("organizer", "PATCH", event_path, event_route, 200, organizer, {"title": "EK3 training event"})
    request("organizer", "POST", event_path + "/publish", event_route + "/publish", 200, organizer)
    request("anonymous", "GET", "/events", "/events", 200)
    request("anonymous", "GET", event_path, event_route, 200)
    registration = request("participant", "POST", event_path + "/registrations", event_route + "/registrations", 201, participant)
    request("participant", "GET", "/my/registrations", "/my/registrations", 200, participant)
    request("organizer", "GET", event_path + "/participants", event_route + "/participants", 200, organizer)
    request("organizer", "GET", event_path + "/audit", event_route + "/audit", 200, organizer)
    request("participant", "POST", f"/registrations/{registration['id']}/cancel",
            "/registrations/{registration_id}/cancel", 200, participant)
    request("organizer", "POST", event_path + "/cancel", event_route + "/cancel", 200, organizer)

    expected = {(method.upper(), route) for route, methods in schema["paths"].items()
                for method in methods if method in {"get", "post", "patch", "put", "delete"}}
    covered = {(entry["method"], entry["route"]) for entry in traffic.coverage}
    assert covered == expected, f"Missing API operations: {sorted(expected - covered)}"
    traffic.write(har_dir, report_dir, [password, *tokens.values()])
    print(f"Recorded {len(traffic.coverage)} successful requests across {len(covered)} API operations")


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
