"""EK3, F-02: регрессия — идентификатор вне диапазона SQLite INTEGER даёт 422, а не 500 (SR-06, T-06, T-09)."""
import pytest

from conftest import login

TOO_BIG = 2**63  # 9223372036854775808 — на единицу больше максимума SQLite INTEGER


# Проверяет, что идентификаторы вне допустимого диапазона возвращают код 422 без деталей внутренней ошибки.
@pytest.mark.parametrize(
    ("method", "path", "user"),
    [
        ("GET", f"/events/{TOO_BIG}", None),
        ("PATCH", f"/events/{TOO_BIG}", "organizer1@campus.local"),
        ("POST", f"/events/{TOO_BIG}/publish", "organizer1@campus.local"),
        ("GET", f"/events/{TOO_BIG}/participants", "organizer1@campus.local"),
        ("POST", f"/events/{TOO_BIG}/registrations", "participant1@campus.local"),
        ("POST", f"/registrations/{TOO_BIG}/cancel", "participant1@campus.local"),
        ("GET", "/events/0", None),
        ("GET", "/events/-1", None),
    ],
)
def test_out_of_range_object_id_is_rejected_without_server_error(client, method, path, user):
    headers = login(client, user) if user else {}
    response = client.request(method, path, headers=headers, json={} if method == "PATCH" else None)
    assert response.status_code == 422
    assert "Traceback" not in response.text and "SQLite" not in response.text


# Проверяет, что отсутствующее мероприятие с максимальным допустимым идентификатором получает обычный ответ 404.
def test_largest_valid_object_id_is_a_plain_not_found(client):
    response = client.get(f"/events/{2**63 - 1}")
    assert response.status_code == 404
    assert response.json() == {"detail": "Event not found"}
