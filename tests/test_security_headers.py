"""EK3, F-01: регрессионные проверки заголовков безопасности (SR-08, T-07)."""
from conftest import PASSWORD, login

P1 = "participant1@campus.local"


# Проверяет защитные заголовки в ответах проверки состояния, неудачного входа и запроса профиля.
def test_api_responses_carry_security_headers(client):
    for response in (
        client.get("/health"),
        client.post("/auth/login", json={"email": P1, "password": "wrong-password"}),
        client.get("/users/me", headers=login(client, P1)),
    ):
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["Content-Security-Policy"] == "default-src 'none'; frame-ancestors 'none'"


# Проверяет, что успешный вход возвращает токен и заголовок Cache-Control со значением no-store.
def test_token_response_is_not_cacheable(client):
    response = client.post("/auth/login", json={"email": P1, "password": PASSWORD})
    assert response.status_code == 200
    assert "access_token" in response.json()
    assert response.headers["Cache-Control"] == "no-store"


# Проверяет, что страница Swagger отвечает кодом 200, сохраняет заголовок nosniff и выдаётся без строгой политики CSP.
def test_swagger_ui_keeps_working_without_strict_csp(client):
    response = client.get("/docs")
    assert response.status_code == 200
    assert "Content-Security-Policy" not in response.headers
    assert response.headers["X-Content-Type-Options"] == "nosniff"
