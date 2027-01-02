import pytest
import requests

import api.validators as validators


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, text=""):
        self.status_code = status_code
        self._json = json_data if json_data is not None else {}
        self.text = text

    def json(self):
        return self._json


@pytest.fixture
def fake_get(monkeypatch):
    calls = []

    def install(response_chain):
        responses = iter(response_chain)

        def fake_get(url, **kwargs):
            calls.append((url, kwargs))
            return next(responses)

        monkeypatch.setattr(validators.requests, "get", fake_get)
        return calls

    return install


def test_openai_valid_key(fake_get):
    fake_get([FakeResponse(status_code=200)])
    assert validators.check_openai_key("sk-test-123") is True


def test_openai_invalid_key(fake_get):
    fake_get([FakeResponse(status_code=401)])
    assert validators.check_openai_key("sk-test-123") is False


def test_openai_network_error(monkeypatch):
    def raise_error(url, **kwargs):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(validators.requests, "get", raise_error)
    assert validators.check_openai_key("sk-test-123") is False


def test_huggingface_rejects_wrong_prefix(monkeypatch):
    assert validators.check_huggingface_key("sk-not-hf") is False


def test_telegram_valid_bot(fake_get):
    fake_get(
        [FakeResponse(status_code=200, json_data={"ok": True, "result": {"username": "my_bot"}})]
    )
    assert validators.check_telegram_bot_key("1234567890:ABCdef") is True


def test_telegram_invalid_bot(fake_get):
    fake_get([FakeResponse(status_code=200, json_data={"ok": False})])
    assert validators.check_telegram_bot_key("1234567890:ABCdef") is False


def test_telegram_non_json_error(fake_get):
    fake_get([FakeResponse(status_code=502, text="<html>bad gateway</html>")])
    assert validators.check_telegram_bot_key("1234567890:ABCdef") is False


def test_slack_valid_token(fake_get):
    fake_get([FakeResponse(status_code=200, json_data={"ok": True, "team": "acme"})])
    assert validators.check_slack_key("xoxb-token") is True


def test_slack_returns_error_field(fake_get):
    fake_get([FakeResponse(status_code=200, json_data={"ok": False, "error": "invalid_auth"})])
    assert validators.check_slack_key("xoxb-token") is False


def test_notion_valid_key(fake_get):
    fake_get(
        [
            FakeResponse(
                status_code=200,
                json_data={"bot": {"owner": {"workspace_name": "acme"}}},
            )
        ]
    )
    assert validators.check_notion_key("secret_abcdefghijklmnopqrstuvwxyz1234567890") is True


def test_validators_maps_every_supported_service():
    from api.patterns import SERVICES

    assert set(validators.VALIDATORS.keys()).issubset(set(SERVICES))


def test_mask_redacts_short_keys_instead_of_returning_raw_value():
    short_key = "DEMO_SHORT_KEY"
    exact_limit = "DEMO_ONLY_123456"  # len == 16 == default head(10) + tail(6)
    assert validators._mask(short_key) == "[REDACTED]"
    assert validators._mask(exact_limit) == "[REDACTED]"
    assert validators._mask("") == "[REDACTED]"
    assert validators._mask("DEMO_ONLY_PREFIX_1234567890") == "DEMO_ONLY_...567890"


def test_validator_logs_do_not_expose_short_key(fake_get, caplog):
    fake_get([FakeResponse(status_code=200)])
    short_key = "DEMO_NOT_REAL_1"
    with caplog.at_level("INFO", logger="api.validators"):
        assert validators.check_openai_key(short_key) is True
    assert short_key not in caplog.text
    assert "[REDACTED]" in caplog.text
