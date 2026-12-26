"""AVG Chat server — v2.5 Server Management Fix."""

import hashlib
import hmac
import json
import os
import queue
import secrets
import threading
import time
from pathlib import Path

import psycopg
from psycopg.types.json import Jsonb
from websockets.sync.server import serve
from websockets.exceptions import ConnectionClosed

FOLDER = Path(__file__).resolve().parent
DATA = FOLDER / "avg_chat_data2.json"

MAX_LINE = 8_000_000
BACKUP_INTERVAL = 180
BACKUP_KEEP = 20

lock = threading.RLock()
calls = {}
typing = {}
stop_backups = threading.Event()

DATABASE_URL = os.environ["DATABASE_URL"]

state = {
    "users": {},
    "sessions": {},
    "friends": {},
    "requests": {},
    "servers": {},
    "chats": {},
    "messages": {},
    "images": {}
}


# =========================================================
# DATABASE
# =========================================================

def load_state():
    with psycopg.connect(DATABASE_URL) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS avg_state (
                id INTEGER PRIMARY KEY,
                data JSONB NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS avg_backups (
                id BIGSERIAL PRIMARY KEY,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                data JSONB NOT NULL
            )
        """)

        row = db.execute(
            "SELECT data FROM avg_state WHERE id = 1"
        ).fetchone()

        if row is not None:
            return row[0]

        initial = (
            json.loads(DATA.read_text(encoding="utf-8"))
            if DATA.exists()
            else state
        )

        db.execute(
            "INSERT INTO avg_state (id, data) VALUES (1, %s)",
            (Jsonb(initial),)
        )

        return initial


state = load_state()

for key in (
    "users", "sessions", "friends", "requests",
    "servers", "chats", "messages", "images"
):
    state.setdefault(key, {})


def save():
    with lock:
        with psycopg.connect(DATABASE_URL) as db:
            db.execute(
                "UPDATE avg_state SET data = %s WHERE id = 1",
                (Jsonb(state),)
            )


# =========================================================
# AUTOMATIC CLOUD BACKUPS
# =========================================================

def backup_once():
    with psycopg.connect(DATABASE_URL) as db:
        db.execute("""
            INSERT INTO avg_backups (data)
            SELECT data FROM avg_state WHERE id = 1
        """)

        db.execute("""
            DELETE FROM avg_backups
            WHERE id NOT IN (
                SELECT id FROM avg_backups
                ORDER BY id DESC LIMIT %s
            )
        """, (BACKUP_KEEP,))

    print("AVG Chat: cloud backup saved.", flush=True)


def backup_loop():
    while not stop_backups.wait(BACKUP_INTERVAL):
        try:
            backup_once()
        except Exception as exc:
            print(
                "AVG Chat: backup failed:",
                type(exc).__name__,
                flush=True
            )


# =========================================================
# HELPERS
# =========================================================

class Refused(Exception):
    pass


def need(condition, message="That is not allowed."):
    if not condition:
        raise Refused(message)


def hashed(secret, salt):
    return hashlib.scrypt(
        secret.encode(),
        salt=bytes.fromhex(salt),
        n=2**14,
        r=8,
        p=1
    ).hex()


def find_user(name):
    return next(
        (
            i for i, u in state["users"].items()
            if u["name"].casefold() == name.casefold()
        ),
        None
    )


def new_chat(kind, name, members):
    chat_id = secrets.token_hex(8)

    state["chats"][chat_id] = {
        "kind": kind,
        "name": name,
        "members": list(dict.fromkeys(members))
    }

    state["messages"][chat_id] = []
    return chat_id


def public(user_id):
    user = state["users"][user_id]

    return {
        "name": user["name"],
        "key": user["public"],
        "avatar": user.get("avatar"),
        "banner": user.get("banner")
    }


def sign_in(user_id):
    token = secrets.token_hex(32)
    state["sessions"][token] = user_id
    save()

    return {
        "token": token,
        "id": user_id,
        "locked": state["users"][user_id]["locked"]
    }


def my_chat(me, chat_id):
    chat = state["chats"].get(chat_id)
    need(chat and me in chat["members"])
    return chat


def friend_ids(me, ids):
    need(
        isinstance(ids, list)
        and ids
        and all(
            i in state["friends"].get(me, [])
            for i in ids
        ),
        "You can only add friends."
    )

    return ids


def normalize_server(sid, space):
    """Add missing fields without replacing existing server data."""

    space.setdefault("roles", {})
    space.setdefault("member_roles", {})
    space.setdefault("public", False)

    if not space.get("code"):
        space["code"] = secrets.token_hex(5)

    return space


def get_server(sid):
    space = state["servers"].get(sid)
    need(space, "Server not found.")
    return normalize_server(sid, space)


def find_server_by_code(code):
    for sid, space in state["servers"].items():
        normalize_server(sid, space)

        if space["code"].casefold() == code.casefold():
            return sid, space

    raise Refused("Invalid server invite code.")


def remove_server(sid):
    """Remove a server and its channels from persistent state."""

    space = state["servers"].get(sid)
    need(space, "Server not found.")

    for chat_id in list(space.get("channels", [])):
        state["chats"].pop(chat_id, None)
        state["messages"].pop(chat_id, None)
        typing.pop(chat_id, None)
        calls.pop(chat_id, None)

    del state["servers"][sid]


def remove_member(sid, me):
    space = get_server(sid)

    need(
        me in space["members"],
        "You are not in this server."
    )

    need(
        space["owner"] != me,
        "The server owner cannot leave their own server."
    )

    space["members"].remove(me)
    space["member_roles"].pop(me, None)

    for chat_id in space.get("channels", []):
        chat = state["chats"].get(chat_id)

        if chat and me in chat["members"]:
            chat["members"].remove(me)


def join_member(sid, me):
    space = get_server(sid)

    if me not in space["members"]:
        space["members"].append(me)

    for chat_id in space.get("channels", []):
        chat = state["chats"].get(chat_id)

        if chat and me not in chat["members"]:
            chat["members"].append(me)


def find_owned_server(me, target):
    if target in state["servers"]:
        space = get_server(target)
        need(space["owner"] == me, "Only the owner can do that.")
        return target

    matches = [
        sid
        for sid, space in state["servers"].items()
        if space["owner"] == me
        and space["name"].casefold() == target.casefold()
    ]

    need(matches, "Owned server not found.")
    need(len(matches) == 1, "Multiple servers have that name.")
    return matches[0]


# =========================================================
# REQUEST HANDLER
# =========================================================

def handle(request):

    def text(key, limit=200):
        value = request.get(key, "")

        need(
            isinstance(value, str) and len(value) <= limit,
            "Invalid or oversized request."
        )

        return value

    op = text("op")

    # -----------------------------------------------------
    # REGISTER
    # -----------------------------------------------------

    if op == "register":
        name = text("name").strip()
        secret = text("secret")

        need(
            0 < len(name) <= 32,
            "Use a username up to 32 letters."
        )

        with lock:
            need(not find_user(name), "That username is taken.")

            user_id = secrets.token_hex(8)
            salt = secrets.token_hex(16)

            state["users"][user_id] = {
                "name": name,
                "salt": salt,
                "hash": hashed(secret, salt),
                "public": text("public"),
                "locked": text("locked"),
                "avatar": None,
                "banner": None
            }

            return sign_in(user_id)

    # -----------------------------------------------------
    # LOGIN
    # -----------------------------------------------------

    if op == "login":
        with lock:
            user_id = find_user(text("name").strip())
            user = state["users"].get(user_id)

            if user and hmac.compare_digest(
                user["hash"],
                hashed(text("secret"), user["salt"])
            ):
                return sign_in(user_id)

        time.sleep(1)
        raise Refused("Wrong username or password.")

    # -----------------------------------------------------
    # AUTHENTICATED REQUESTS
    # -----------------------------------------------------

    with lock:
        me = state["sessions"].get(text("token"))
        need(me, "Please log in again.")

        friends = state["friends"]
        requests = state["requests"]

        # LOGOUT

        if op == "logout":
            state["sessions"].pop(text("token"), None)

        # REFRESH / POLLING

        elif op in ("resume", "poll"):
            chats = {
                i: c
                for i, c in state["chats"].items()
                if me in c["members"]
            }

            servers = {
                i: normalize_server(i, s)
                for i, s in state["servers"].items()
                if me in s["members"]
            }

            people = {
                me,
                *friends.get(me, []),
                *requests.get(me, [])
            }

            for chat in chats.values():
                people.update(chat["members"])

            current = text("chat")
            history = []

            if current in chats:
                history = [
                    m
                    for m in state["messages"].get(current, [])[-200:]
                    if me in m.get("packet", {}).get("keys", {})
                ][-100:]

                people.update(m["user"] for m in history)

            now = time.time()
            active_typers = typing.get(current, {})

            return {
                "id": me,
                "chat": current,
                "messages": history,
                "chats": chats,
                "servers": servers,
                "friends": friends.get(me, []),
                "requests": requests.get(me, []),
                "people": {
                    i: public(i)
                    for i in people
                    if i in state["users"]
                },
                "typing": [
                    user
                    for user, timestamp in active_typers.items()
                    if user != me and now - timestamp < 3
                ],
                "calls": {
                    i: list(calls[i])
                    for i in chats
                    if calls.get(i)
                }
            }

        # TYPING INDICATOR

        elif op == "typing":
            chat_id = text("chat")
            my_chat(me, chat_id)

            typing.setdefault(chat_id, {})[me] = time.time()
            return {}

        # FRIEND REQUEST

        elif op == "friend":
            other = find_user(text("name").strip())

            need(
                other and other != me,
                "No user with that name."
            )

            need(
                other not in friends.get(me, []),
                "You are already friends."
            )

            if other in requests.get(me, []):
                return handle({
                    **request,
                    "op": "answer",
                    "user": other,
                    "accept": "yes"
                })

            pending = requests.setdefault(other, [])

            if me not in pending:
                pending.append(me)

        # ACCEPT OR DECLINE FRIEND REQUEST

        elif op == "answer":
            other = text("user")
            need(other in requests.get(me, []))

            requests[me].remove(other)

            if text("accept") == "yes":
                if other not in friends.get(me, []):
                    friends.setdefault(me, []).append(other)
                    friends.setdefault(other, []).append(me)
                    new_chat("dm", "", [me, other])

        # CREATE GROUP

        elif op == "new_group":
            name = text("name", 32).strip()
            need(name, "Give the group a name.")

            new_chat(
                "group",
                name,
                [me, *friend_ids(me, request.get("users"))]
            )

        # -------------------------------------------------
        # CREATE SERVER
        # -------------------------------------------------

        elif op == "new_server":
            name = text("name", 32).strip()
            need(name, "Give the server a name.")

            chat_id = new_chat("channel", "general", [me])
            server_id = secrets.token_hex(8)

            state["servers"][server_id] = {
                "name": name,
                "owner": me,
                "members": [me],
                "channels": [chat_id],
                "code": secrets.token_hex(5),
                "public": False,
                "roles": {},
                "member_roles": {}
            }

            save()
            return {"server": server_id}

        # -------------------------------------------------
        # LEAVE SERVER
        # -------------------------------------------------

        elif op == "leave_server":
            sid = text("server")
            remove_member(sid, me)

            save()

            return {
                "server": sid,
                "result": "Server left."
            }

        # -------------------------------------------------
        # DELETE SERVER
        # -------------------------------------------------

        elif op == "delete_server":
            sid = text("server")
            space = get_server(sid)

            need(
                space["owner"] == me,
                "Only the server owner can delete this server."
            )

            remove_server(sid)
            save()

            return {
                "deleted": sid,
                "server": sid,
                "result": "Server deleted."
            }

        # -------------------------------------------------
        # SERVER COMMAND
        # -------------------------------------------------

        elif op == "server_command":
            command = text("command").lower().strip()
            target = text("target").strip()

            need(command == "delete", "Unknown server command.")

            sid = find_owned_server(me, target)
            remove_server(sid)

            save()

            return {
                "deleted": sid,
                "server": sid,
                "result": "Server deleted."
            }

        # -------------------------------------------------
        # ADD CHANNEL OR INVITE
        # -------------------------------------------------

        elif op in ("add_channel", "invite"):
            sid = text("server")
            space = get_server(sid)

            need(
                space["owner"] == me,
                "Only the server owner can do that."
            )

            if op == "add_channel":
                name = (
                    text("name", 32)
                    .strip()
                    .lower()
                    .replace(" ", "-")
                )

                need(name, "Give the channel a name.")

                space["channels"].append(
                    new_chat(
                        "channel",
                        name,
                        list(space["members"])
                    )
                )

            else:
                for user in friend_ids(
                    me, request.get("users")
                ):
                    join_member(sid, user)

        # -------------------------------------------------
        # LOOK UP INVITE CODE
        # -------------------------------------------------

        elif op == "lookup_server":
            sid, space = find_server_by_code(text("code"))

            return {
                "server": sid,
                "name": space["name"],
                "code": space["code"]
            }

        # -------------------------------------------------
        # JOIN SERVER
        # -------------------------------------------------

        elif op == "join_server":
            sid, space = find_server_by_code(text("code"))

            join_member(sid, me)
            save()

            return {
                "server": sid,
                "result": "Server joined."
            }

        # -------------------------------------------------
        # PUBLIC / PRIVATE SERVER
        # -------------------------------------------------

        elif op == "server_settings":
            sid = text("server")
            space = get_server(sid)

            need(
                space["owner"] == me,
                "Only the server owner can change settings."
            )

            value = request.get("public")
            need(isinstance(value, bool), "Invalid visibility.")

            space["public"] = value

        # -------------------------------------------------
        # CREATE ROLE
        # -------------------------------------------------

        elif op == "add_role":
            sid = text("server")
            space = get_server(sid)

            need(
                space["owner"] == me,
                "Only the server owner can create roles."
            )

            name = text("name", 32).strip()
            need(name, "Give the role a name.")

            permissions = request.get("permissions", [])

            allowed = {
                "Administrator",
                "Manage Channels",
                "Manage Roles",
                "Create Invite",
                "Manage Messages",
                "View Channels",
                "Send Messages",
                "Connect",
                "Speak",
                "Kick Members",
                "Ban Members"
            }

            need(
                isinstance(permissions, list)
                and all(
                    isinstance(p, str) and p in allowed
                    for p in permissions
                ),
                "Invalid role permissions."
            )

            role_id = secrets.token_hex(8)

            space["roles"][role_id] = {
                "name": name,
                "permissions": permissions,
                "display_separately": bool(
                    request.get("display_separately", False)
                )
            }

        # -------------------------------------------------
        # ASSIGN ROLE
        # -------------------------------------------------

        elif op == "assign_role":
            sid = text("server")
            space = get_server(sid)

            need(
                space["owner"] == me,
                "Only the server owner can assign roles."
            )

            role_id = text("role")
            user = text("user")

            need(role_id in space["roles"], "Role not found.")
            need(user in space["members"], "Member not found.")

            roles = space["member_roles"].setdefault(user, [])

            if role_id not in roles:
                roles.append(role_id)

        # -------------------------------------------------
        # ADD GROUP MEMBERS
        # -------------------------------------------------

        elif op == "add_to_group":
            chat = my_chat(me, text("chat"))
            need(chat["kind"] == "group")

            for user in friend_ids(
                me, request.get("users")
            ):
                if user not in chat["members"]:
                    chat["members"].append(user)

        # -------------------------------------------------
        # SEND MESSAGE
        # -------------------------------------------------

        elif op == "send":
            chat_id = text("chat")
            chat = my_chat(me, chat_id)
            packet = request.get("packet")

            need(
                isinstance(packet, dict)
                and isinstance(packet.get("keys"), dict)
                and set(packet["keys"]) <= set(chat["members"])
                and len(json.dumps(packet)) < 100_000,
                "Message not sent."
            )

            state["messages"].setdefault(chat_id, []).append({
                "user": me,
                "packet": packet
            })

            typing.get(chat_id, {}).pop(me, None)

        # -------------------------------------------------
        # PROFILE
        # -------------------------------------------------

        elif op == "profile":
            user_id = text("user")
            user = state["users"].get(user_id)

            need(user, "User not found.")

            return {
                "user": user_id,
                "name": user["name"],
                "key": user["public"],
                "avatar": user.get("avatar"),
                "banner": user.get("banner")
            }

        # -------------------------------------------------
        # SET PROFILE IMAGE
        # -------------------------------------------------

        elif op == "set_image":
            data = text("data", 7_000_000)
            kind = text("kind")

            need(kind in ("avatar", "banner") and data)

            image_id = secrets.token_hex(16)

            state["images"].pop(
                state["users"][me].get(kind), None
            )

            state["images"][image_id] = data
            state["users"][me][kind] = image_id

        # -------------------------------------------------
        # GET PROFILE IMAGE
        # -------------------------------------------------

        elif op == "image":
            image_id = text("image")
            data = state["images"].get(image_id)

            need(data is not None, "Image not found.")

            return {
                "image": image_id,
                "data": data
            }

        else:
            raise Refused("Unknown request.")

        save()
        return {}


# =========================================================
# VOICE CALLS
# =========================================================

def call_handler(ws, request):
    with lock:
        me = state["sessions"].get(request.get("token"))
        chat_id = request.get("chat")
        chat = state["chats"].get(chat_id)

        if not (
            me
            and chat
            and chat["kind"] != "channel"
            and me in chat["members"]
        ):
            ws.send(json.dumps({"error": "Call not allowed."}))
            return

        room = calls.setdefault(chat_id, {})
        outgoing = room[me] = queue.Queue(maxsize=50)

    try:
        ws.send(json.dumps({"ok": True}))

        while room.get(me) is outgoing:
            while not outgoing.empty():
                ws.send(outgoing.get())

            try:
                data = ws.recv(timeout=0.05)
            except TimeoutError:
                continue

            packet = json.loads(data)

            frame = json.dumps({
                "user": me,
                "packet": packet
            })

            with lock:
                for user, other in room.items():
                    if user != me and not other.full():
                        other.put_nowait(frame)

    except ConnectionClosed:
        pass

    finally:
        with lock:
            if room.get(me) is outgoing:
                del room[me]

            if not room:
                calls.pop(chat_id, None)


# =========================================================
# WEBSOCKET CONNECTIONS
# =========================================================

def websocket_handler(ws):
    try:
        for message in ws:
            request = None

            try:
                request = json.loads(message)

                if not isinstance(request, dict):
                    ws.send(json.dumps({
                        "error": "Invalid request."
                    }))
                    continue

                if request.get("op") == "call":
                    call_handler(ws, request)
                    return

                try:
                    reply = handle(request)
                except Refused as error:
                    reply = {"error": str(error)}

                reply["op"] = request.get("op")
                ws.send(json.dumps(reply))

            except ConnectionClosed:
                return

            except Exception as exc:
                print(
                    "AVG Chat request error:",
                    type(exc).__name__,
                    flush=True
                )

                ws.send(json.dumps({
                    "op": (
                        request.get("op")
                        if isinstance(request, dict)
                        else None
                    ),
                    "error": "Server request failed."
                }))

    except ConnectionClosed:
        pass


# =========================================================
# SERVER STARTUP
# =========================================================

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "7878"))

    backup_thread = threading.Thread(
        target=backup_loop,
        daemon=True,
        name="AVG-Chat-Cloud-Backups"
    )

    backup_thread.start()

    try:
        with serve(
            websocket_handler,
            "0.0.0.0",
            port,
            max_size=MAX_LINE,
            ping_interval=20,
            ping_timeout=30
        ) as server:
            print(
                f"AVG Chat v2.5 WebSocket running on port {port}",
                flush=True
            )

            server.serve_forever()

    finally:
        stop_backups.set()
        backup_thread.join(timeout=5)
