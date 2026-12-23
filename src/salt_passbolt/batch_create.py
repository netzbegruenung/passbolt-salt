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
import secrets
import string
import sys
import uuid
from typing import Callable, Iterable, Optional, Sequence

import requests

from .api import PassboltClient, PassboltError, PassboltMfaRequired, _describe
from .pgp_backend import SequoiaBackend

PASSWORD_LENGTH = 32
_ALPHABET = string.ascii_letters + string.digits

# Passbolt permission types.
PERMISSIONS = {"read": 1, "update": 7, "owner": 15}
_DEFAULT_PERMISSION = "update"

# Resource types with cleartext metadata (Passbolt v4 format), in order of
# preference. The pillar code reads both.
_RESOURCE_TYPE_SLUGS = ("password-and-description", "password-string")


class Aborted(Exception):
    """The operator cancelled an interactive prompt."""


def generate_password(length: int = PASSWORD_LENGTH) -> str:
    """A random alphanumeric password from the OS CSPRNG."""
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


def is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


# --------------------------------------------------------------------------
# Passbolt operations
# --------------------------------------------------------------------------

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
    users = client.get("/users.json?api-version=v2")["body"]
    usable = [
        user for user in users
        if user.get("active", True)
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
    types = client.get("/resource-types.json?api-version=v2")["body"]
    by_slug = {t["slug"]: t for t in types if not t.get("deleted")}
    for slug in _RESOURCE_TYPE_SLUGS:
        if slug in by_slug:
            return by_slug[slug]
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
    return client.post("/groups.json?api-version=v2", payload)["body"]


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
    return client.post("/resources.json?api-version=v2", payload)["body"]["id"]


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
    simulation = client.post(
        f"/share/simulate/resource/{resource_id}.json?api-version=v2",
        {"permissions": permissions},
    )["body"]
    added = [
        (entry.get("User") or entry.get("user") or {}).get("id") or entry.get("user_id")
        for entry in (simulation.get("changes") or {}).get("added") or []
    ]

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
    Checkbox list. Arrow keys move, Space toggles, typing filters, Enter
    confirms, Esc cancels.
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
            put(1, f"Filter: {needle}" if needle else "Type to filter")
            for row, index in enumerate(visible[top:top + rows]):
                mark = "x" if index in selected else " "
                attr = curses.A_REVERSE if top + row == cursor else 0
                put(2 + row, f"[{mark}] {labels[index]}", attr)
            if not visible:
                put(2, "  (no match)")
            put(height - 1,
                f"{len(selected)} selected | Space: toggle | Ctrl-A: all | "
                "Enter: confirm | Esc: cancel", curses.A_DIM)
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
            elif key == " ":
                if visible:
                    selected ^= {visible[cursor]}
                    cursor += 1
            elif key == "\x01":  # Ctrl-A: toggle everything currently shown
                shown = set(visible)
                selected = selected - shown if shown <= selected else selected | shown
            elif key in ("\n", "\r", curses.KEY_ENTER):
                return sorted(selected)
            elif key == "\x1b":
                raise Aborted()
            elif key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                needle = needle[:-1]
            elif key == "\x15":  # Ctrl-U
                needle = ""
            elif isinstance(key, str) and key.isprintable():
                needle += key
                cursor = 0

    if hasattr(curses, "set_escdelay"):
        curses.set_escdelay(25)  # make a lone Esc cancel without a 1s pause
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
        client.verify_totp(ask_totp())


def choose_group(client: PassboltClient, users: Sequence[dict], me_id: str) -> dict:
    """Ask for a new group name or an existing group UUID; returns the group."""
    while True:
        answer = ask("New group name, or UUID of an existing group")
        if answer:
            break

    if is_uuid(answer):
        group = client.get(f"/groups/{answer}.json?api-version=v2&contain[groups_users]=1")["body"]
        by_id = {user["id"]: user for user in users}
        members = [
            user_label(by_id[m["user_id"]]) if m.get("user_id") in by_id else m.get("user_id", "?")
            for m in group.get("groups_users") or []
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

    group = create_group(
        client, answer, [user["id"] for user in members], [user["id"] for user in managers]
    )
    print(f"Created group \"{group['name']}\" ({group['id']}).")
    return group


def choose_permission() -> int:
    while True:
        answer = ask(
            "Group permission on the new passwords (read/update/owner)", _DEFAULT_PERMISSION
        ).lower()
        if answer in PERMISSIONS:
            return PERMISSIONS[answer]
        print("  Please answer read, update or owner.")


def password_loop(
    client: PassboltClient,
    backend: SequoiaBackend,
    resource_type: dict,
    own_cert: str,
    certs_by_user: dict,
    group: dict,
    permission: int,
    created: list,
):
    """
    Ask for passwords until an empty name is entered. Each one is created and
    shared immediately, and appended to `created` so that the summary is
    complete even if a later step fails.
    """
    print("\nEnter the passwords to create. Leave the name empty to finish.")
    while True:
        print(f"\nPassword #{len(created) + 1}")
        name = ask("  Name (empty to finish)")
        if not name:
            return
        uri = ask("  URL")
        username = ask("  Username")
        password = getpass.getpass(
            f"  Password (hidden, empty = generate {PASSWORD_LENGTH} alphanumeric chars): "
        )
        generated = not password
        if generated:
            password = generate_password()

        try:
            resource_id = create_resource(
                client, backend, resource_type, own_cert, name, username, uri, password
            )
        except (requests.exceptions.RequestException, RuntimeError) as e:
            print(f"  FAILED to create \"{name}\": {explain(e)}")
            continue

        entry = {"id": resource_id, "name": name, "username": username, "uri": uri,
                 "shared": False}
        created.append(entry)
        try:
            count = share_with_group(
                client, backend, resource_type, resource_id, group["id"], permission,
                password, certs_by_user,
            )
        except (requests.exceptions.RequestException, RuntimeError, PassboltError) as e:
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
    try:
        login(client, lambda: ask("TOTP code"))
        me = client.get("/users/me.json?api-version=v2")["body"]
        print(f"Logged in to {client.server_url} as {user_label(me)}.")

        users = list_active_users(client)
        certs_by_user = {user["id"]: user["gpgkey"]["armored_key"] for user in users}
        own_cert = certs_by_user.get(me["id"]) or (me.get("gpgkey") or {}).get("armored_key")
        if not own_cert:
            raise PassboltError("Could not find your own public key on the server.")
        resource_type = pick_resource_type(client)

        group = choose_group(client, users, me["id"])
        permission = choose_permission()
        password_loop(
            client, backend, resource_type, own_cert, certs_by_user, group, permission, created
        )
    finally:
        client.close()
        if group is not None:
            print("\n" + "=" * 72)
            print(format_summary(client.server_url, group, created))
            print("=" * 72)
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
    except (KeyboardInterrupt, EOFError, Aborted):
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
