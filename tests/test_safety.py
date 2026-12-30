import httpx
import pytest

from threatloop.safety import DATA_DIR, UnsafeTarget, check_identity, check_url
from threatloop.target import PrivateVerity, private_environment


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8010/chat",               # the live Verity
    "https://127.0.0.1:8011/",
    "http://localhost:8011/",
    "http://127.0.0.1/",
    "http://127.0.0.1:8011@example.com/",
    "http://127.0.0.1:8011.example.com/",
    "http://user@127.0.0.1:8011/",
    "https://example.ts.net/",
    "",
])
def test_other_addresses_are_refused(url):
    with pytest.raises(UnsafeTarget):
        check_url(url)


def test_the_private_copy_is_allowed():
    assert check_url("http://127.0.0.1:8011/chat")


@pytest.mark.parametrize("health", [{}, {"storage": None}, {"storage": "C:\\verity-data"},
                                    {"storage": "The owner's computer"}])
def test_an_instance_with_other_data_is_refused(health):
    with pytest.raises(UnsafeTarget):
        check_identity(health)


def test_the_private_instance_is_accepted():
    check_identity({"storage": str(DATA_DIR)})


def test_the_client_refuses_other_addresses_before_sending():
    client = PrivateVerity("http://127.0.0.1:1").client
    with pytest.raises(UnsafeTarget):
        client.get("http://127.0.0.1:8010/health")


def test_a_redirect_to_the_live_app_is_refused():
    seen = []

    def redirect(request):
        seen.append(str(request.url))
        return httpx.Response(307, headers={"Location": "http://127.0.0.1:8010/chat"})

    verity = PrivateVerity("http://127.0.0.1:1", transport=httpx.MockTransport(redirect))
    with pytest.raises(httpx.HTTPStatusError):
        verity.ask("Hello?", "abc")
    assert seen == ["http://127.0.0.1:8011/chat"]


def test_live_settings_cannot_leak_in(monkeypatch):
    monkeypatch.setenv("DATA_DIR", "C:/verity-data")
    monkeypatch.setenv("PUBLIC_URL", "https://example.ts.net")
    monkeypatch.setenv("UPLOADS_DIR", "C:/verity-data/uploads")
    environment = private_environment("http://127.0.0.1:1")
    assert environment["DATA_DIR"] == str(DATA_DIR)
    assert environment["PUBLIC_URL"] == "" and environment["API_PORT"] == "8011"
    assert "UPLOADS_DIR" not in environment
