"""
Interactive helper: create a Passbolt group (or reuse one) and batch-create
passwords shared with it.

    passbolt-salt-batch /path/to/private.asc --server https://passbolt.example.com

The private key passphrase (and a TOTP code, if the account uses MFA) is asked
for interactively. At the end, the group and resource UUIDs are printed in a
form that can be pasted into a pillar/state, or handed to an LLM to write one.
Passwords themselves are never printed.
"""

import argparse
import getpass
import json
import re
import secrets
import string
import sys
from typing import Callable, Iterable, Optional, Sequence

import requests

from .api import (
    PassboltAuthError, PassboltClient, PassboltError, PassboltMfaRequired, _describe,
)
from .pgp_backend import SequoiaBackend

PASSWORD_LENGTH = 32
_ALPHABET = string.ascii_letters + string.digits

# Passbolt permission types.
PERMISSIONS = {"read": 1, "update": 7, "owner": 15}
_DEFAULT_PERMISSION = "update"

# Resource types with cleartext metadata (Passbolt v4 format), in order of
# preference. The pillar code reads both.
_RESOURCE_TYPE_SLUGS = ("password-and-description", "password-string")


_TOTP_ATTEMPTS = 3
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def generate_password(length: int = PASSWORD_LENGTH) -> str:
    """A random alphanumeric password from the OS CSPRNG."""
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


def is_uuid(value: str) -> bool:
    """
    True for the canonical 8-4-4-4-12 form only. `uuid.UUID()` would also take
    32 bare hex digits, braces and `urn:uuid:`, which may be meant as a group
    name and are not what the server expects in a URL.
    """
    return bool(_UUID_RE.fullmatch(value))


# --------------------------------------------------------------------------
# Passbolt operations
# --------------------------------------------------------------------------

def _body(answer, kind: type, what: str):
    """
    The `body` of a decoded API answer, checked to be a `kind` (dict or list).

    A different Passbolt version or a proxy can answer with valid JSON of
    another shape; that has to surface as a PassboltError, not as a KeyError
    or AttributeError somewhere further down.
    """
    body = answer.get("body") if isinstance(answer, dict) else None
    if not isinstance(body, kind):
        raise PassboltError(f"Unexpected answer from the Passbolt server for {what}.")
    return body


def _with_id(body: dict, what: str) -> dict:
    """`body`, checked to carry the UUID the rest of the run depends on."""
    if not isinstance(body.get("id"), str) or not body["id"]:
        raise PassboltError(f"The Passbolt server's answer for {what} has no id.")
    return body


def user_label(user: dict) -> str:
    profile = user.get("profile") or {}
    name = " ".join(
        part for part in (profile.get("first_name"), profile.get("last_name")) if part
    )
    email = user.get("username", "?")
    return f"{name} <{email}>" if name else email


def list_active_users(client: PassboltClient) -> list:
    """
    Users that can receive secrets: active, not deleted, with a public key.
    Sorted by label for a stable selection list.
    """
    users = _body(client.get("/users.json?api-version=v2"), list, "the user list")
    usable = [
        user for user in users
        if isinstance(user, dict)
        and isinstance(user.get("id"), str)
        and user.get("active", True)
        and not user.get("deleted", False)
        and (user.get("gpgkey") or {}).get("armored_key")
    ]
    return sorted(usable, key=lambda user: user_label(user).lower())


def pick_resource_type(client: PassboltClient) -> dict:
    """
    The resource type to create passwords with.

    Only the v4 types with cleartext metadata are supported. A v5 server that
    only allows encrypted metadata has none of them available.
    """
    types = _body(client.get("/resource-types.json?api-version=v2"), list, "the resource types")
    by_slug = {
        t.get("slug"): t for t in types if isinstance(t, dict) and not t.get("deleted")
    }
    for slug in _RESOURCE_TYPE_SLUGS:
        if slug in by_slug:
            return _with_id(by_slug[slug], f"resource type {slug}")
    raise PassboltError(
        "The Passbolt server offers none of the supported resource types "
        f"({', '.join(_RESOURCE_TYPE_SLUGS)}). Servers that only allow encrypted "
        "metadata (v5 resource types) are not supported by this helper."
    )


def secret_plaintext(resource_type: dict, password: str) -> str:
    """The cleartext that gets encrypted as the resource's secret."""
    if resource_type["slug"] == "password-string":
        return password
    return json.dumps({"password": password, "description": ""})


def create_group(
    client: PassboltClient, name: str, member_ids: Sequence[str], manager_ids: Iterable[str]
) -> dict:
    """Create a group; returns the group as the server reports it."""
    managers = set(manager_ids)
    if not managers & set(member_ids):
        raise PassboltError("A group needs at least one group manager among its members.")
    payload = {
        "name": name,
        "groups_users": [
            {"user_id": user_id, "is_admin": user_id in managers} for user_id in member_ids
        ],
    }
    group = _with_id(
        _body(client.post("/groups.json?api-version=v2", payload), dict, "the new group"),
        "the new group",
    )
    group.setdefault("name", name)
    return group


def get_group(client: PassboltClient, group_id: str) -> dict:
    """An existing group with its memberships."""
    group = _with_id(
        _body(
            client.get(f"/groups/{group_id}.json?api-version=v2&contain[groups_users]=1"),
            dict, "the group",
        ),
        "the group",
    )
    group.setdefault("name", group_id)
    return group


def create_resource(
    client: PassboltClient,
    backend: SequoiaBackend,
    resource_type: dict,
    own_cert: str,
    name: str,
    username: str,
    uri: str,
    password: str,
) -> str:
    """Create a resource owned by the operator; returns its UUID."""
    payload = {
        "name": name,
        "username": username,
        "uri": uri,
        "resource_type_id": resource_type["id"],
        "secrets": [
            {"data": backend.encrypt(secret_plaintext(resource_type, password), [own_cert])}
        ],
    }
    answer = client.post("/resources.json?api-version=v2", payload)
    return _with_id(_body(answer, dict, "the new password"), "the new password")["id"]


def find_created_resource(
    client: PassboltClient,
    backend: SequoiaBackend,
    resource_type: dict,
    name: str,
    password: str,
    known_ids: Iterable[str],
) -> Optional[str]:
    """
    After a create request whose outcome is unknown (timeout, unreadable
    answer): the UUID of the resource if the server did create it, else None.

    A resource counts as ours if the operator owns it, it has the name, it is
    not one we already recorded, and its secret decrypts to exactly what we
    sent. The last check keeps an older resource of the same name out.
    """
    known = set(known_ids)
    expected = secret_plaintext(resource_type, password)
    resources = _body(
        client.get("/resources.json?api-version=v2&filter[is-owned-by-me]=1"),
        list, "the resource list",
    )
    for resource in resources:
        if not isinstance(resource, dict) or resource.get("name") != name:
            continue
        resource_id = resource.get("id")
        if not isinstance(resource_id, str) or resource_id in known:
            continue
        secret = _body(
            client.get(f"/secrets/resource/{resource_id}.json?api-version=v2"), dict, "a secret"
        )
        try:
            if backend.decrypt(secret.get("data") or "") == expected:
                return resource_id
        except Exception:  # not decryptable by us: not the one we just created
            continue
    return None


def _added_user_ids(simulation: dict) -> list:
    """User UUIDs that gain access according to a share simulation."""
    changes = simulation.get("changes") or {}
    entries = (changes.get("added") if isinstance(changes, dict) else None) or []
    if not isinstance(changes, dict) or not isinstance(entries, list):
        raise PassboltError("Unexpected answer from the Passbolt server for the share simulation.")
    user_ids = []
    for entry in entries:
        nested = (entry.get("User") or entry.get("user")) if isinstance(entry, dict) else None
        user_id = nested.get("id") if isinstance(nested, dict) else None
        if user_id is None and isinstance(entry, dict):
            user_id = entry.get("user_id")
        if not isinstance(user_id, str) or not user_id:
            raise PassboltError(
                "The share simulation of the Passbolt server lists a user without an id."
            )
        user_ids.append(user_id)
    return user_ids


def share_with_group(
    client: PassboltClient,
    backend: SequoiaBackend,
    resource_type: dict,
    resource_id: str,
    group_id: str,
    permission: int,
    password: str,
    certs_by_user: dict,
) -> int:
    """
    Grant the group access to a resource. Returns the number of users who
    gained access.

    The server's share simulation tells us exactly which users gain access;
    the secret is encrypted once per such user, as Passbolt requires.
    """
    permissions = [{
        "is_new": True,
        "aro": "Group",
        "aro_foreign_key": group_id,
        "aco": "Resource",
        "aco_foreign_key": resource_id,
        "type": permission,
    }]
    simulation = _body(
        client.post(
            f"/share/simulate/resource/{resource_id}.json?api-version=v2",
            {"permissions": permissions},
        ),
        dict, "the share simulation",
    )
    added = _added_user_ids(simulation)

    plaintext = secret_plaintext(resource_type, password)
    new_secrets = []
    for user_id in added:
        cert = certs_by_user.get(user_id)
        if not cert:
            raise PassboltError(
                f"User {user_id} would gain access but has no usable public key."
            )
        new_secrets.append({
            "resource_id": resource_id,
            "user_id": user_id,
            "data": backend.encrypt(plaintext, [cert]),
        })

    client.put(
        f"/share/resource/{resource_id}.json?api-version=v2",
        {"permissions": permissions, "secrets": new_secrets},
    )
    return len(new_secrets)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def format_summary(server: str, group: dict, resources: Sequence[dict]) -> str:
    """
    YAML listing of everything that was touched. Contains identifiers only,
    never secrets. Strings are JSON-quoted, which is valid YAML.
    """
    q = json.dumps
    lines = [
        "# Passbolt resources for Salt (identifiers only, no secrets)",
        f"server: {q(server)}",
        "group:",
        f"  name: {q(group['name'])}",
        f"  uuid: {group['id']}",
        "# Pillar (#!py): from salt_passbolt import fetch_passbolt_passwords",
        f"#               return fetch_passbolt_passwords(\"{group['id']}\")",
        "# State/template: {{ pillar['passbolt']['<uuid>'] }}",
    ]
    if not resources:
        lines.append("passwords: []")
        return "\n".join(lines)
    lines.append("passwords:")
    for resource in resources:
        lines += [
            f"  - uuid: {resource['id']}",
            f"    name: {q(resource['name'])}",
            f"    username: {q(resource['username'])}",
            f"    url: {q(resource['uri'])}",
        ]
        if not resource.get("shared", True):
            lines.append("    # WARNING: created, but NOT shared with the group")
    return "\n".join(lines)


def explain(error: Exception) -> str:
    """Human-readable reason for a failed step, including the server's answer."""
    response = getattr(error, "response", None)
    if isinstance(error, requests.exceptions.HTTPError) and response is not None:
        return _describe(response)
    return str(error) or type(error).__name__


# --------------------------------------------------------------------------
# Interaction
# --------------------------------------------------------------------------

def parse_selection(text: str, count: int) -> list:
    """
    Parse "1,3,5-7" (1-based) into sorted 0-based indices. "all" selects
    everything. Raises ValueError on anything out of range or malformed.
    """
    text = text.strip().lower()
    if text in ("all", "*"):
        return list(range(count))
    chosen = set()
    for part in text.replace(" ", ",").split(","):
        if not part:
            continue
        first, dash, last = part.partition("-")
        start, end = int(first), int(last if dash else first)
        if not 1 <= start <= end <= count:
            raise ValueError(f"{part} is outside 1-{count}")
        chosen.update(range(start - 1, end))
    return sorted(chosen)


def _multi_select_plain(title: str, labels: Sequence[str], preselected: Iterable[int]) -> list:
    """Numbered-list fallback for terminals where curses is unusable."""
    print(f"\n{title}")
    for index, label in enumerate(labels, start=1):
        print(f"  {index:>3}. {label}")
    default = ",".join(str(i + 1) for i in sorted(preselected))
    while True:
        suffix = f" [{default}]" if default else ""
        answer = input(f"Numbers, e.g. 1,3,5-7 or 'all'{suffix}: ").strip() or default
        try:
            return parse_selection(answer, len(labels))
        except ValueError as e:
            print(f"  Invalid selection: {e}")


def _multi_select_curses(title: str, labels: Sequence[str], preselected: Iterable[int]) -> list:
    """
    Checkbox list. Arrow keys move, Tab toggles, typing filters, Enter
    confirms, Esc clears the filter, Ctrl-C cancels.

    Space toggles too, but only while the filter is empty: labels are
    "First Last <email>", so a space has to be typeable into the filter
    without ticking whichever row happens to be highlighted.

    Esc never cancels. A lone Esc is indistinguishable from the start of an
    arrow-key sequence that arrives slowly (SSH) or from Alt+letter, and
    cancelling here would throw away the whole run.
    """
    import curses

    def run(screen):
        try:
            curses.curs_set(0)
            curses.use_default_colors()
        except curses.error:
            pass
        selected = set(preselected)
        needle = ""
        cursor = 0
        top = 0
        while True:
            visible = [i for i, label in enumerate(labels) if needle.lower() in label.lower()]
            cursor = max(0, min(cursor, len(visible) - 1))
            height, width = screen.getmaxyx()
            rows = max(1, height - 4)
            top = max(0, min(top, cursor))
            if cursor >= top + rows:
                top = cursor - rows + 1

            screen.erase()

            def put(y, text, attr=0):
                if 0 <= y < height:
                    try:
                        screen.addnstr(y, 0, text, max(0, width - 1), attr)
                    except curses.error:
                        pass

            put(0, title, curses.A_BOLD)
            put(1, f"Filter: {needle}_  (Esc clears)" if needle else "Type to filter")
            for row, index in enumerate(visible[top:top + rows]):
                mark = "x" if index in selected else " "
                attr = curses.A_REVERSE if top + row == cursor else 0
                put(2 + row, f"[{mark}] {labels[index]}", attr)
            if not visible:
                put(2, "  (no match)")
            put(height - 1,
                f"{len(selected)} selected | Tab: toggle | Ctrl-A: all | "
                "Enter: confirm | Ctrl-C: cancel", curses.A_DIM)
            screen.refresh()

            key = screen.get_wch()
            if key in (curses.KEY_UP,):
                cursor -= 1
            elif key in (curses.KEY_DOWN,):
                cursor += 1
            elif key == curses.KEY_PPAGE:
                cursor -= rows
            elif key == curses.KEY_NPAGE:
                cursor += rows
            elif key == curses.KEY_HOME:
                cursor = 0
            elif key == curses.KEY_END:
                cursor = len(visible) - 1
            elif key == "\t" or (key == " " and not needle):
                if visible:
                    selected ^= {visible[cursor]}
                    cursor += 1
            elif key == "\x01":  # Ctrl-A: toggle everything currently shown
                shown = set(visible)
                selected = selected - shown if shown <= selected else selected | shown
            elif key in ("\n", "\r", curses.KEY_ENTER):
                return sorted(selected)
            elif key == "\x1b":
                needle = ""
            elif key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                needle = needle[:-1]
            elif key == "\x15":  # Ctrl-U
                needle = ""
            elif isinstance(key, str) and key.isprintable():
                needle += key
                cursor = 0

    if hasattr(curses, "set_escdelay"):
        # Long enough for an arrow-key sequence over a slow link to arrive in
        # one piece, short enough that Esc still feels immediate.
        curses.set_escdelay(200)
    return curses.wrapper(run)


def multi_select(title: str, labels: Sequence[str], preselected: Iterable[int] = ()) -> list:
    """Let the operator tick any number of `labels`; returns 0-based indices."""
    preselected = list(preselected)
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            import curses
        except ImportError:
            curses = None
        if curses is not None:
            try:
                return _multi_select_curses(title, labels, preselected)
            except curses.error:
                pass  # e.g. unknown terminal type: fall back to the plain list
    return _multi_select_plain(title, labels, preselected)


def ask(prompt: str, default: Optional[str] = None) -> str:
    suffix = f" [{default}]" if default else ""
    answer = input(f"{prompt}{suffix}: ").strip()
    return answer or (default or "")


def login(client: PassboltClient, ask_totp: Callable[[], str]):
    """Log in, asking for a TOTP code if the account requires MFA."""
    try:
        client.login()
    except PassboltMfaRequired as e:
        if e.providers and "totp" not in e.providers:
            raise PassboltError(
                "This account requires MFA, but only TOTP is supported here. "
                f"The server offers: {', '.join(e.providers)}."
            ) from e
        for attempt in range(1, _TOTP_ATTEMPTS + 1):
            try:
                client.verify_totp(ask_totp())
                return
            except PassboltMfaRequired as still:
                # The code was accepted but the session is not: asking again
                # cannot help.
                raise PassboltAuthError(
                    "Passbolt accepted the TOTP code but still asks for MFA. The MFA cookie "
                    "was probably not kept, e.g. because of a proxy or a server URL that "
                    "differs from the one Passbolt is configured with."
                ) from still
            except PassboltAuthError as rejected:
                if attempt == _TOTP_ATTEMPTS:
                    raise
                print(f"  {rejected}\n  Try again with a fresh code.")


def choose_group(client: PassboltClient, users: Sequence[dict], me_id: str) -> dict:
    """Ask for a new group name or an existing group UUID; returns the group."""
    while True:
        answer = ask("New group name, or UUID of an existing group")
        if not answer:
            continue
        if not is_uuid(answer):
            break
        try:
            group = get_group(client, answer.lower())
        except requests.exceptions.HTTPError as e:
            if not _is_client_error(e):
                raise
            print(f"  No usable group with that UUID: {explain(e)}")
            continue
        by_id = {user["id"]: user for user in users}
        members = [
            user_label(by_id[m["user_id"]]) if m.get("user_id") in by_id
            else str(m.get("user_id") or "?")
            for m in group.get("groups_users") or [] if isinstance(m, dict)
        ]
        print(f"Using existing group \"{group['name']}\" ({group['id']}).")
        if members:
            print("Members (unchanged): " + ", ".join(sorted(members)))
        return group

    labels = [user_label(user) for user in users]
    while True:
        chosen = multi_select(f"Members of group \"{answer}\"", labels)
        if chosen:
            break
        print("Select at least one member.")
    members = [users[i] for i in chosen]
    print("Members: " + ", ".join(user_label(user) for user in members))

    if len(members) == 1:
        managers = members
    else:
        preselected = [i for i, user in enumerate(members) if user["id"] == me_id]
        while True:
            chosen = multi_select(
                "Group manager(s), at least one", [user_label(u) for u in members], preselected
            )
            if chosen:
                break
            print("Select at least one group manager.")
        managers = [members[i] for i in chosen]
    print("Group manager(s): " + ", ".join(user_label(user) for user in managers))

    name = answer
    while True:
        try:
            group = create_group(
                client, name, [user["id"] for user in members], [user["id"] for user in managers]
            )
            break
        except requests.exceptions.HTTPError as e:
            # Typically a name that is taken. Keep the selection, ask again.
            if not _is_client_error(e):
                raise
            print(f"  The server refused to create group \"{name}\": {explain(e)}")
            name = ""
            while not name:
                name = ask("Different group name (members are kept)")
    print(f"Created group \"{group['name']}\" ({group['id']}).")
    return group


def _is_client_error(error: Exception) -> bool:
    """True if the server answered with a 4xx, i.e. it refused the request."""
    response = getattr(error, "response", None)
    return response is not None and 400 <= response.status_code < 500


def choose_permission() -> int:
    while True:
        answer = ask(
            "Group permission on the new passwords (read/update/owner)", _DEFAULT_PERMISSION
        ).lower()
        if answer in PERMISSIONS:
            return PERMISSIONS[answer]
        print("  Please answer read, update or owner.")


def ask_password() -> Optional[str]:
    """
    The password to store, or None if one should be generated.

    Input is hidden, so a typed password is asked for twice: a typo would
    otherwise end up in Passbolt, and from there on the minions, unnoticed.
    """
    while True:
        password = getpass.getpass(
            f"  Password (hidden, empty = generate {PASSWORD_LENGTH} alphanumeric chars): "
        )
        if not password:
            return None
        if getpass.getpass("  Repeat the password: ") == password:
            return password
        print("  The two entries differ. Try again.")


def _surely_not_created(error: Exception) -> bool:
    """
    True if a failed create request cannot have left a resource behind:
    encryption failed before anything was sent, no connection was made, or
    the server refused the request.
    """
    if isinstance(error, requests.exceptions.ConnectTimeout):
        return True
    if isinstance(error, requests.exceptions.RequestException):
        return _is_client_error(error)
    return isinstance(error, RuntimeError)


def password_loop(
    client: PassboltClient,
    backend: SequoiaBackend,
    resource_type: dict,
    own_cert: str,
    certs_by_user: dict,
    group: dict,
    permission: int,
    created: list,
) -> int:
    """
    Ask for passwords until an empty name is entered. Each one is created and
    shared immediately, and appended to `created` so that the summary is
    complete even if a later step fails.

    Returns the number of passwords that could not be created. Passwords that
    were created but not shared are in `created` with `shared` False.
    """
    failed = 0
    print("\nEnter the passwords to create. Leave the name empty to finish.")
    while True:
        print(f"\nPassword #{len(created) + 1}")
        name = ask("  Name (empty to finish)")
        if not name:
            return failed
        uri = ask("  URL")
        username = ask("  Username")
        password = ask_password()
        generated = password is None
        if generated:
            password = generate_password()

        try:
            resource_id = create_resource(
                client, backend, resource_type, own_cert, name, username, uri, password
            )
        except KeyboardInterrupt:
            print(
                f"\n  Interrupted while creating \"{name}\". It may exist on the server "
                "without being listed below: check in Passbolt.",
                file=sys.stderr,
            )
            raise
        except (requests.exceptions.RequestException, RuntimeError, PassboltError) as e:
            print(f"  FAILED to create \"{name}\": {explain(e)}")
            if _surely_not_created(e):
                failed += 1
                continue
            # A timeout or an unreadable answer says nothing about whether the
            # server stored the resource. Retrying blindly would leave an
            # unshared duplicate that the summary does not mention.
            print("  The server may have created it anyway. Checking ...")
            try:
                resource_id = find_created_resource(
                    client, backend, resource_type, name, password,
                    [entry["id"] for entry in created],
                )
            except Exception as lookup_error:
                failed += 1
                print(f"  Could not check: {explain(lookup_error)}")
                print(f"  Look for \"{name}\" in Passbolt before entering it again, "
                      "to avoid a duplicate.")
                continue
            if resource_id is None:
                failed += 1
                print("  It was not created. Enter it again to retry.")
                continue
            print("  It was created after all. Continuing with sharing.")

        entry = {"id": resource_id, "name": name, "username": username, "uri": uri,
                 "shared": False}
        created.append(entry)
        try:
            count = share_with_group(
                client, backend, resource_type, resource_id, group["id"], permission,
                password, certs_by_user,
            )
        except Exception as e:
            # Anything at all: the resource exists by now, so the run has to
            # go on and the summary has to flag it, whatever went wrong.
            print(f"  Created {resource_id}, but sharing with the group FAILED: {explain(e)}")
            print("  The password exists and is only visible to you. Share it manually.")
            continue
        entry["shared"] = True
        origin = "generated password" if generated else "given password"
        print(f"  Created {resource_id} ({origin}), shared with {count} more user(s).")


def run(args) -> int:
    server = args.server or ask("Passbolt server URL")
    if not server:
        print("A server URL is required.", file=sys.stderr)
        return 2
    passphrase = getpass.getpass("Passphrase of the private key: ")

    backend = SequoiaBackend(key_file=args.key_file, passphrase=passphrase or None)
    client = PassboltClient({"SERVER": server}, backend)
    group = None
    created = []
    failed = 0
    try:
        login(client, lambda: ask("TOTP code"))
        me = _with_id(
            _body(client.get("/users/me.json?api-version=v2"), dict, "your user"), "your user"
        )
        print(f"Logged in to {client.server_url} as {user_label(me)}.")

        users = list_active_users(client)
        certs_by_user = {user["id"]: user["gpgkey"]["armored_key"] for user in users}
        own_cert = certs_by_user.get(me["id"]) or (me.get("gpgkey") or {}).get("armored_key")
        if not own_cert:
            raise PassboltError("Could not find your own public key on the server.")
        resource_type = pick_resource_type(client)

        group = choose_group(client, users, me["id"])
        permission = choose_permission()
        failed = password_loop(
            client, backend, resource_type, own_cert, certs_by_user, group, permission, created
        )
    finally:
        client.close()
        if group is not None:
            print("\n" + "=" * 72)
            print(format_summary(client.server_url, group, created))
            print("=" * 72)

    unshared = sum(1 for resource in created if not resource["shared"])
    if failed or unshared:
        print(
            f"Incomplete: {failed} password(s) not created, {unshared} created but not "
            "shared with the group.",
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="passbolt-salt-batch",
        description="Interactively create a Passbolt group and a batch of passwords shared "
                    "with it, then print their UUIDs for use in Salt pillars/states.",
    )
    parser.add_argument("key_file", help="path to your Passbolt private key (ASCII-armored)")
    parser.add_argument("--server", help="Passbolt base URL (asked for if omitted)")
    args = parser.parse_args(argv)

    try:
        return run(args)
    except (KeyboardInterrupt, EOFError):
        print("\nAborted.", file=sys.stderr)
        return 130
    except requests.exceptions.HTTPError as e:
        print(f"Passbolt request failed: {explain(e)}", file=sys.stderr)
    except requests.exceptions.RequestException as e:
        print(f"Could not reach the Passbolt server: {e}", file=sys.stderr)
    except (PassboltError, RuntimeError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
