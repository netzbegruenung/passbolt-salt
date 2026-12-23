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
        self.stored = {}

    def encrypt(self, plaintext, certs):
        self.calls.append((plaintext, list(certs)))
        return f"ENC[{certs[0]}]"

    def decrypt(self, armored):
        return self.stored[armored]


def http_error(status):
    response = requests.Response()
    response.status_code = status
    response._content = b"nope"
    return requests.exceptions.HTTPError(f"HTTP {status}", response=response)


class FakeClient:
    """
    Records writes and replays canned answers keyed by URL prefix.

    `fail` is a list of prefixes that raise a ConnectionError, or a dict of
    prefix -> list of exceptions raised one per call (then the call succeeds).
    `raw` answers are returned as they are, without the {"body": ...} wrapper.
    """

    server_url = "https://passbolt.example.com"

    def __init__(self, answers=None, fail=None, raw=None):
        self.answers = answers or {}
        self.fail = fail or ()
        self.raw = raw or {}
        self.calls = []

    def _answer(self, method, url, payload=None):
        self.calls.append((method, url, payload))
        for prefix in self.fail:
            if url.startswith(prefix):
                if not isinstance(self.fail, dict):
                    raise requests.exceptions.ConnectionError("boom")
                if self.fail[prefix]:
                    raise self.fail[prefix].pop(0)
        for prefix, answer in self.raw.items():
            if url.startswith(prefix):
                return answer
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
    # A mistyped repetition is asked for again instead of being stored.
    _inputs(monkeypatch, ["db", "", "", ""], ["s3cret", "s3crte", "s3cret", "s3cret"])
    client = FakeClient({"/resources.json": {"id": "res-1"}}, fail=["/share/simulate/"])
    backend = FakeBackend()
    created = []
    failed = bc.password_loop(client, backend, TYPE, "CERT-me", {},
                              {"id": GROUP_ID, "name": "ops"}, 7, created)
    assert failed == 0
    assert len([c for c in client.calls if c[1].startswith("/resources.json")]) == 1
    assert json.loads(backend.calls[0][0])["password"] == "s3cret"
    assert created[0]["shared"] is False
    assert "FAILED" in capsys.readouterr().out


@pytest.mark.parametrize("simulation", [
    ["not", "a", "dict"],
    {"changes": {"added": ["not-a-dict"]}},
    {"changes": {"added": [{"User": "not-a-dict"}]}},
    {"changes": ["not", "a", "dict"]},
])
def test_password_loop_survives_unexpected_share_answer(monkeypatch, capsys, simulation):
    _inputs(monkeypatch, ["db", "", "", ""], [""])
    client = FakeClient({"/resources.json": {"id": "res-1"}, "/share/simulate/": simulation})
    created = []
    failed = bc.password_loop(client, FakeBackend(), TYPE, "CERT-me", {},
                              {"id": GROUP_ID, "name": "ops"}, 7, created)
    assert failed == 0 and created[0]["shared"] is False
    assert "sharing with the group FAILED" in capsys.readouterr().out
    assert not [c for c in client.calls if c[0] == "PUT"]


def test_create_resource_rejects_answer_without_id():
    for raw in ({"body": {}}, {"body": []}, [], {"header": {}}):
        client = FakeClient(raw={"/resources.json": raw})
        with pytest.raises(PassboltError):
            bc.create_resource(client, FakeBackend(), TYPE, "CERT-me", "db", "", "", "pw")


def _timed_out_create(backend, existing):
    """A client whose create request times out, with `existing` owned resources."""
    for resource_id, plaintext in existing.items():
        backend.stored[f"SECRET-{resource_id}"] = plaintext
    answers = {
        "/resources.json?api-version=v2&filter[is-owned-by-me]": [
            {"id": resource_id, "name": "db"} for resource_id in existing
        ],
        "/share/simulate/": {"changes": {"added": []}},
    }
    answers.update({
        f"/secrets/resource/{resource_id}.json": {"data": f"SECRET-{resource_id}"}
        for resource_id in existing
    })
    return FakeClient(
        answers, fail={"/resources.json?api-version=v2": [requests.exceptions.ReadTimeout("slow")]}
    )


def test_password_loop_adopts_resource_created_despite_timeout(monkeypatch, capsys):
    _inputs(monkeypatch, ["db", "", "", ""], ["s3cret", "s3cret"])
    backend = FakeBackend()
    ours = bc.secret_plaintext(TYPE, "s3cret")
    # "old" has the same name but another secret: it must not be adopted.
    client = _timed_out_create(backend, {"old": bc.secret_plaintext(TYPE, "other"), "new": ours})
    created = []
    failed = bc.password_loop(client, backend, TYPE, "CERT-me", {},
                              {"id": GROUP_ID, "name": "ops"}, 7, created)
    assert failed == 0
    assert [(r["id"], r["shared"]) for r in created] == [("new", True)]
    assert "created after all" in capsys.readouterr().out


def test_password_loop_counts_create_that_did_not_happen(monkeypatch, capsys):
    _inputs(monkeypatch, ["db", "", "", ""], [""])
    backend = FakeBackend()
    client = _timed_out_create(backend, {"old": bc.secret_plaintext(TYPE, "other")})
    created = []
    failed = bc.password_loop(client, backend, TYPE, "CERT-me", {},
                              {"id": GROUP_ID, "name": "ops"}, 7, created)
    assert (failed, created) == (1, [])
    assert "was not created" in capsys.readouterr().out


def test_password_loop_does_not_look_up_after_refused_create(monkeypatch):
    _inputs(monkeypatch, ["db", "", "", ""], [""])
    client = FakeClient(fail={"/resources.json": [http_error(400)]})
    created = []
    failed = bc.password_loop(client, FakeBackend(), TYPE, "CERT-me", {},
                              {"id": GROUP_ID, "name": "ops"}, 7, created)
    assert (failed, created) == (1, [])
    assert [c[0] for c in client.calls] == ["POST"]


@pytest.mark.parametrize("value,expected", [
    (GROUP_ID, True),
    (GROUP_ID.upper(), True),
    ("deadbeefdeadbeefdeadbeefdeadbeef", False),
    ("{" + GROUP_ID + "}", False),
    ("urn:uuid:" + GROUP_ID, False),
    ("ops", False),
])
def test_is_uuid_accepts_canonical_form_only(value, expected):
    assert bc.is_uuid(value) is expected


def test_login_asks_again_after_wrong_totp_code(capsys):
    from salt_passbolt.api import PassboltAuthError

    class Client:
        def __init__(self, outcomes):
            self.outcomes, self.codes = list(outcomes), []

        def login(self):
            raise PassboltMfaRequired("mfa", providers=["totp"])

        def verify_totp(self, code):
            self.codes.append(code)
            outcome = self.outcomes.pop(0)
            if outcome:
                raise outcome

    codes = iter(["111111", "222222", "333333"])
    retry = Client([PassboltAuthError("TOTP code was rejected"), None])
    bc.login(retry, lambda: next(codes))
    assert retry.codes == ["111111", "222222"]
    assert "rejected" in capsys.readouterr().out

    always_wrong = Client([PassboltAuthError("TOTP code was rejected")] * 3)
    with pytest.raises(PassboltAuthError, match="rejected"):
        bc.login(always_wrong, lambda: "000000")
    assert len(always_wrong.codes) == 3

    # Code accepted, session still blocked: no point in asking again, and the
    # advice must not be the pillar's "disable MFA for the Salt master".
    blocked = Client([PassboltMfaRequired("Passbolt requires MFA for this account.")])
    with pytest.raises(PassboltAuthError, match="cookie") as excinfo:
        bc.login(blocked, lambda: "123456")
    assert len(blocked.codes) == 1 and "Salt master" not in str(excinfo.value)


def test_choose_group_asks_again_for_unknown_uuid(monkeypatch, capsys):
    other = "11111111-2222-3333-4444-555555555555"
    _inputs(monkeypatch, [other, GROUP_ID], [])
    client = FakeClient(
        {f"/groups/{GROUP_ID}.json": {"id": GROUP_ID, "name": "ops"}},
        fail={f"/groups/{other}.json": [http_error(404)]},
    )
    assert bc.choose_group(client, [user("a", "a@example.com")], "a")["id"] == GROUP_ID
    assert "No usable group" in capsys.readouterr().out


def test_choose_group_keeps_selection_when_name_is_refused(monkeypatch, capsys):
    _inputs(monkeypatch, ["ops", "1,2", "1", "", "ops2"], [])
    client = FakeClient(
        {"/groups.json": {"id": GROUP_ID, "name": "ops2"}},
        fail={"/groups.json": [http_error(400)]},
    )
    users = [user("a", "a@example.com"), user("b", "b@example.com")]
    bc.choose_group(client, users, "a")
    posts = [c[2] for c in client.calls if c[0] == "POST"]
    assert [p["name"] for p in posts] == ["ops", "ops2"]
    assert posts[0]["groups_users"] == posts[1]["groups_users"]
    assert "refused" in capsys.readouterr().out


class _Args:
    key_file = "key.asc"
    server = "https://passbolt.example.com"


def _run(monkeypatch, client, answers, passwords):
    _inputs(monkeypatch, answers, ["passphrase"] + passwords)
    client.login = lambda: None
    client.close = lambda: None
    monkeypatch.setattr(bc, "SequoiaBackend", lambda **kwargs: FakeBackend())
    monkeypatch.setattr(bc, "PassboltClient", lambda config, backend: client)
    return bc.run(_Args())


def _run_answers(**extra):
    return {
        "/users/me.json": user("a", "a@example.com"),
        "/users.json": [user("a", "a@example.com")],
        "/resource-types.json": [TYPE],
        f"/groups/{GROUP_ID}.json": {"id": GROUP_ID, "name": "ops"},
        "/resources.json": {"id": "res-1"},
        "/share/simulate/": {"changes": {"added": []}},
        **extra,
    }


def test_run_exit_status_reflects_failures(monkeypatch, capsys):
    answers = [GROUP_ID, "", "db", "", "", ""]
    assert _run(monkeypatch, FakeClient(_run_answers()), answers, [""]) == 0

    unshared = FakeClient(_run_answers(), fail=["/share/simulate/"])
    assert _run(monkeypatch, unshared, answers, [""]) == 1

    not_created = FakeClient(_run_answers(), fail={"/resources.json": [http_error(400)]})
    assert _run(monkeypatch, not_created, answers, [""]) == 1
    assert "1 password(s) not created" in capsys.readouterr().err


def test_main_reports_unexpected_answer_as_error(monkeypatch, capsys):
    client = FakeClient(raw={"/users/me.json": {"body": ["html?"]}})
    _inputs(monkeypatch, [], ["passphrase"])
    client.login = lambda: None
    client.close = lambda: None
    monkeypatch.setattr(bc, "SequoiaBackend", lambda **kwargs: FakeBackend())
    monkeypatch.setattr(bc, "PassboltClient", lambda config, backend: client)
    assert bc.main(["key.asc", "--server", "https://passbolt.example.com"]) == 1
    assert "Unexpected answer" in capsys.readouterr().err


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
