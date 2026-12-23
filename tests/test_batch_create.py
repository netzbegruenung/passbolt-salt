import json

import pytest
import requests

from salt_passbolt import batch_create as bc
from salt_passbolt.api import PassboltError, PassboltMfaRequired
from salt_passbolt.pgp_backend import SequoiaBackend

GROUP_ID = "27b9abd4-af9b-4c9e-9af1-cf8cb963680c"
TYPE = {"id": "type-1", "slug": "password-and-description"}


class FakeBackend:
    def __init__(self):
        self.calls = []

    def encrypt(self, plaintext, certs):
        self.calls.append((plaintext, list(certs)))
        return f"ENC[{certs[0]}]"


class FakeClient:
    """Records writes and replays canned answers keyed by URL prefix."""

    server_url = "https://passbolt.example.com"

    def __init__(self, answers=None, fail=None):
        self.answers = answers or {}
        self.fail = fail or ()
        self.calls = []

    def _answer(self, method, url, payload=None):
        self.calls.append((method, url, payload))
        for prefix in self.fail:
            if url.startswith(prefix):
                raise requests.exceptions.ConnectionError("boom")
        for prefix, body in self.answers.items():
            if url.startswith(prefix):
                return {"body": body}
        return {"body": {}}

    def get(self, url):
        return self._answer("GET", url)

    def post(self, url, payload):
        return self._answer("POST", url, payload)

    def put(self, url, payload):
        return self._answer("PUT", url, payload)


def user(uid, email, first="", last="", **extra):
    return {
        "id": uid, "username": email, "active": True, "deleted": False,
        "profile": {"first_name": first, "last_name": last},
        "gpgkey": {"armored_key": f"CERT-{uid}"},
        **extra,
    }


def test_generate_password_is_32_alphanumeric_and_random():
    first, second = bc.generate_password(), bc.generate_password()
    assert len(first) == 32 and first.isalnum() and first.isascii()
    assert first != second


@pytest.mark.parametrize("text,expected", [
    ("1,3,5-7", [0, 2, 4, 5, 6]),
    ("2 1", [0, 1]),
    ("all", [0, 1, 2, 3, 4, 5, 6]),
    ("", []),
])
def test_parse_selection(text, expected):
    assert bc.parse_selection(text, 7) == expected


@pytest.mark.parametrize("text", ["0", "8", "3-2", "x", "1-"])
def test_parse_selection_rejects_invalid(text):
    with pytest.raises(ValueError):
        bc.parse_selection(text, 7)


def test_list_active_users_skips_users_without_usable_key():
    client = FakeClient({"/users.json": [
        user("b", "zoe@example.com", "Zoe"),
        user("a", "adam@example.com", "Adam"),
        user("c", "pending@example.com", active=False),
        user("d", "gone@example.com", deleted=True),
        {**user("e", "nokey@example.com"), "gpgkey": None},
    ]})
    assert [u["id"] for u in bc.list_active_users(client)] == ["a", "b"]


def test_pick_resource_type_prefers_password_and_description():
    client = FakeClient({"/resource-types.json": [
        {"id": "1", "slug": "password-string"},
        {"id": "2", "slug": "password-and-description"},
        {"id": "3", "slug": "v5-default"},
    ]})
    assert bc.pick_resource_type(client)["id"] == "2"


def test_pick_resource_type_ignores_deleted_and_fails_without_v4_types():
    client = FakeClient({"/resource-types.json": [
        {"id": "2", "slug": "password-and-description", "deleted": "2026-01-01"},
        {"id": "3", "slug": "v5-default"},
    ]})
    with pytest.raises(PassboltError, match="encrypted"):
        bc.pick_resource_type(client)


def test_secret_plaintext_matches_resource_type():
    assert bc.secret_plaintext({"slug": "password-string"}, "pw") == "pw"
    assert json.loads(bc.secret_plaintext(TYPE, "pw")) == {"password": "pw", "description": ""}


def test_create_group_marks_managers():
    client = FakeClient({"/groups.json": {"id": GROUP_ID, "name": "ops"}})
    group = bc.create_group(client, "ops", ["a", "b"], ["b"])
    assert group["id"] == GROUP_ID
    assert client.calls[0][2] == {"name": "ops", "groups_users": [
        {"user_id": "a", "is_admin": False},
        {"user_id": "b", "is_admin": True},
    ]}


def test_create_group_requires_a_manager_among_members():
    with pytest.raises(PassboltError, match="manager"):
        bc.create_group(FakeClient(), "ops", ["a"], ["z"])


def test_create_resource_encrypts_for_operator_only():
    client = FakeClient({"/resources.json": {"id": "res-1"}})
    backend = FakeBackend()
    rid = bc.create_resource(client, backend, TYPE, "CERT-me", "db", "root", "https://db", "pw")
    assert rid == "res-1"
    payload = client.calls[0][2]
    assert payload["resource_type_id"] == "type-1"
    assert (payload["name"], payload["username"], payload["uri"]) == ("db", "root", "https://db")
    assert payload["secrets"] == [{"data": "ENC[CERT-me]"}]
    assert "pw" not in json.dumps({k: v for k, v in payload.items() if k != "secrets"})


def test_share_encrypts_once_per_user_gaining_access():
    client = FakeClient({"/share/simulate/resource/res-1.json": {
        "changes": {"added": [{"User": {"id": "a"}}, {"User": {"id": "b"}}], "removed": []},
    }})
    backend = FakeBackend()
    count = bc.share_with_group(
        client, backend, TYPE, "res-1", GROUP_ID, 7, "pw", {"a": "CERT-a", "b": "CERT-b"}
    )
    assert count == 2
    method, url, payload = client.calls[-1]
    assert method == "PUT" and url.startswith("/share/resource/res-1.json")
    assert payload["permissions"][0]["aro_foreign_key"] == GROUP_ID
    assert payload["permissions"][0]["type"] == 7
    assert payload["secrets"] == [
        {"resource_id": "res-1", "user_id": "a", "data": "ENC[CERT-a]"},
        {"resource_id": "res-1", "user_id": "b", "data": "ENC[CERT-b]"},
    ]


def test_share_refuses_when_a_new_user_has_no_key():
    client = FakeClient({"/share/simulate/": {"changes": {"added": [{"User": {"id": "x"}}]}}})
    with pytest.raises(PassboltError, match="public key"):
        bc.share_with_group(client, FakeBackend(), TYPE, "res-1", GROUP_ID, 1, "pw", {})
    assert not [c for c in client.calls if c[0] == "PUT"]


def test_format_summary_lists_identifiers_and_quotes_strings():
    text = bc.format_summary(
        "https://passbolt.example.com",
        {"id": GROUP_ID, "name": 'ops: "prod"'},
        [{"id": "res-1", "name": "db", "username": "root", "uri": "https://db", "shared": True},
         {"id": "res-2", "name": "x", "username": "", "uri": "", "shared": False}],
    )
    assert GROUP_ID in text and "res-1" in text
    assert r'name: "ops: \"prod\""' in text
    assert text.count("NOT shared") == 1


def test_login_asks_for_totp_only_when_required():
    class Client:
        def __init__(self, error=None):
            self.error, self.codes = error, []

        def login(self):
            if self.error:
                raise self.error

        def verify_totp(self, code):
            self.codes.append(code)

    plain = Client()
    bc.login(plain, lambda: pytest.fail("must not ask"))

    mfa = Client(PassboltMfaRequired("mfa", providers=["totp"]))
    bc.login(mfa, lambda: "123456")
    assert mfa.codes == ["123456"]

    yubi = Client(PassboltMfaRequired("mfa", providers=["yubikey"]))
    with pytest.raises(PassboltError, match="TOTP"):
        bc.login(yubi, lambda: "123456")


def _inputs(monkeypatch, answers, passwords):
    answers, passwords = iter(answers), iter(passwords)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(bc.getpass, "getpass", lambda prompt="": next(passwords))


def test_password_loop_generates_password_and_records_result(monkeypatch, capsys):
    _inputs(monkeypatch, ["db", "https://db", "root", ""], [""])
    client = FakeClient({
        "/resources.json": {"id": "res-1"},
        "/share/simulate/": {"changes": {"added": [{"User": {"id": "a"}}]}},
    })
    backend = FakeBackend()
    created = []
    bc.password_loop(client, backend, TYPE, "CERT-me", {"a": "CERT-a"},
                     {"id": GROUP_ID, "name": "ops"}, 7, created)
    assert created == [
        {"id": "res-1", "name": "db", "username": "root", "uri": "https://db", "shared": True}
    ]
    password = json.loads(backend.calls[0][0])["password"]
    assert len(password) == 32 and password.isalnum()
    # Same password for the operator and the group member, and never echoed.
    assert backend.calls[1][0] == backend.calls[0][0]
    assert password not in capsys.readouterr().out


def test_password_loop_keeps_given_password_and_flags_failed_share(monkeypatch, capsys):
    _inputs(monkeypatch, ["db", "", "", ""], ["s3cret"])
    client = FakeClient({"/resources.json": {"id": "res-1"}}, fail=["/share/simulate/"])
    backend = FakeBackend()
    created = []
    bc.password_loop(client, backend, TYPE, "CERT-me", {}, {"id": GROUP_ID, "name": "ops"},
                     7, created)
    assert json.loads(backend.calls[0][0])["password"] == "s3cret"
    assert created[0]["shared"] is False
    assert "FAILED" in capsys.readouterr().out


def test_choose_group_accepts_existing_uuid(monkeypatch):
    _inputs(monkeypatch, [GROUP_ID], [])
    client = FakeClient({f"/groups/{GROUP_ID}.json": {
        "id": GROUP_ID, "name": "ops", "groups_users": [{"user_id": "a"}],
    }})
    group = bc.choose_group(client, [user("a", "a@example.com")], "a")
    assert group["name"] == "ops"
    assert not [c for c in client.calls if c[0] != "GET"]


def test_choose_group_creates_group_from_selection(monkeypatch):
    # Not a TTY under pytest, so multi_select uses the numbered fallback:
    # members 1 and 3, then manager 2 of those (= user "c").
    _inputs(monkeypatch, ["ops", "1,3", "2"], [])
    client = FakeClient({"/groups.json": {"id": GROUP_ID, "name": "ops"}})
    users = [user("a", "a@example.com"), user("b", "b@example.com"), user("c", "c@example.com")]
    bc.choose_group(client, users, "a")
    assert client.calls[-1][2]["groups_users"] == [
        {"user_id": "a", "is_admin": False},
        {"user_id": "c", "is_admin": True},
    ]


def test_encrypt_roundtrip_with_real_sq(keypair_no_pass, keypair_with_pass):
    backend = SequoiaBackend(key_file=str(keypair_no_pass))
    certs = [keypair_no_pass.read_text(), keypair_with_pass[0].read_text()]
    armored = backend.encrypt("hunter2", certs)
    assert armored.startswith("-----BEGIN PGP MESSAGE-----")
    assert backend.decrypt(armored) == "hunter2"
    other = SequoiaBackend(key_file=str(keypair_with_pass[0]), passphrase=keypair_with_pass[1])
    assert other.decrypt(armored) == "hunter2"


def test_encrypt_requires_recipients(keypair_no_pass):
    with pytest.raises(ValueError):
        SequoiaBackend(key_file=str(keypair_no_pass)).encrypt("x", [])
