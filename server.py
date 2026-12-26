"""AVG Chat server — v2.6 Owner Edition."""

import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import select
import socketserver
import ssl
import threading
import time
from pathlib import Path

import secure
import psycopg
from psycopg.types.json import Jsonb

FOLDER = Path(__file__).resolve().parent
DATA = FOLDER / "avg_chat_data2.json"
CERT = FOLDER / "server_cert.pem"
KEY = FOLDER / "server_key.pem"

MAX_LINE = 8_000_000
lock = threading.RLock()
calls = {}

OWNER_ID = os.environ.get("AVG_OWNER_ID", "").strip()
active_users = {}
ACTIVE_TTL = 15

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

DATABASE_URL = os.environ["DATABASE_URL"]
BACKUP_INTERVAL = 180
BACKUP_KEEP = 20
stop_backups = threading.Event()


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


class Refused(Exception):
    pass


def need(condition, message="That is not allowed."):
    if not condition:
        raise Refused(message)


def save():
    with lock:
        with psycopg.connect(DATABASE_URL) as db:
            db.execute(
                "UPDATE avg_state SET data = %s WHERE id = 1",
                (Jsonb(state),)
            )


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
        "members": members
    }

    state["messages"][chat_id] = []
    return chat_id


# OWNER EDITION AND ACTIVE USERS

def online_ids():
    now = time.monotonic()

    for uid, stamp in list(active_users.items()):
        if now - stamp > ACTIVE_TTL:
            del active_users[uid]

    return set(active_users)


def public(user_id):
    user = state["users"][user_id]
    is_owner = bool(OWNER_ID and user_id == OWNER_ID)

    return {
        "name": user["name"],
        "key": user["public"],
        "owner": is_owner,
        "text_color": (
            user.get("owner_color", "#ffffff")
            if is_owner else "#dbdee1"
        ),
        "online": user_id in online_ids()
    }


def sign_in(user_id):
    token = secrets.token_hex(32)
    state["sessions"][token] = user_id
    active_users[user_id] = time.monotonic()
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


def handle(request):

    def text(key, limit=200):
        value = request.get(key, "")

        need(
            isinstance(value, str) and len(value) <= limit,
            "Too long."
        )

        return value

    op = text("op")

    # REGISTER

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

    # LOGIN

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

    with lock:
        me = state["sessions"].get(text("token"))
        need(me, "Please log in again.")

        friends = state["friends"]
        requests = state["requests"]

        # OWNER TEXT COLOR

        if op == "owner_color":
            need(OWNER_ID and me == OWNER_ID, "Owner only.")

            color = text("color", 7)

            need(
                re.fullmatch(r"#[0-9a-fA-F]{6}", color),
                "Invalid color."
            )

            state["users"][me]["owner_color"] = color.lower()
            save()
            return {}

        # LOGOUT

        if op == "logout":
            active_users.pop(me, None)
            del state["sessions"][text("token")]

        # REFRESH / ACTIVE USER COUNT

        elif op in ("resume", "poll"):
            active_users[me] = time.monotonic()
            online = online_ids()

            chats = {
                i: c
                for i, c in state["chats"].items()
                if me in c["members"]
            }

            servers = {
                i: s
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
                    for m in state["messages"][current][-200:]
                    if me in m["packet"]["keys"]
                ][-100:]

                people.update(m["user"] for m in history)

            return {
                "id": me,
                "active_count": len(online),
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
                "calls": {
                    i: list(calls[i])
                    for i in chats
                    if calls.get(i)
                }
            }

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

        # CREATE SERVER

        elif op == "new_server":
            name = text("name", 32).strip()
            need(name, "Give the server a name.")

            chat_id = new_chat("channel", "general", [me])
            server_id = secrets.token_hex(8)

            state["servers"][server_id] = {
                "name": name,
                "owner": me,
                "members": [me],
                "channels": [chat_id]
            }

        # LEAVE SERVER

        elif op == "leave_server":
            sid = text("server")
            space = state["servers"].get(sid)

            need(
                space and me in space["members"],
                "You are not in this server."
            )

            need(
                space["owner"] != me,
                "The server owner cannot leave their own server."
            )

            space["members"].remove(me)

            for chat_id in space.get("channels", []):
                chat = state["chats"].get(chat_id)

                if chat and me in chat["members"]:
                    chat["members"].remove(me)

            save()
            return {"server": sid}

        # ADD CHANNEL OR INVITE

        elif op in ("add_channel", "invite"):
            space = state["servers"].get(text("server"))

            need(
                space and space["owner"] == me,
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
                    if user not in space["members"]:
                        space["members"].append(user)

                        for chat_id in space["channels"]:
                            state["chats"][chat_id][
                                "members"
                            ].append(user)

        # ADD GROUP MEMBERS

        elif op == "add_to_group":
            chat = my_chat(me, text("chat"))
            need(chat["kind"] == "group")

            for user in friend_ids(
                me, request.get("users")
            ):
                if user not in chat["members"]:
                    chat["members"].append(user)

        # SEND MESSAGE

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

            state["messages"][chat_id].append({
                "user": me,
                "packet": packet
            })

        # PROFILE AND OWNER BADGE

        elif op == "profile":
            uid = text("user")
            user = state["users"].get(uid)
            need(user, "User not found.")

            is_owner = bool(OWNER_ID and uid == OWNER_ID)

            return {
                "user": uid,
                "name": user["name"],
                "key": user["public"],
                "avatar": user["avatar"],
                "banner": user["banner"],
                "owner": is_owner,
                "text_color": (
                    user.get("owner_color", "#ffffff")
                    if is_owner else "#dbdee1"
                )
            }

        # SET PROFILE IMAGE

        elif op == "set_image":
            data = text("data", 7_000_000)
            kind = text("kind")

            need(kind in ("avatar", "banner") and data)

            image_id = secrets.token_hex(16)

            state["images"].pop(
                state["users"][me][kind], None
            )

            state["images"][image_id] = data
            state["users"][me][kind] = image_id

        # GET PROFILE IMAGE

        elif op == "image":
            data = state["images"].get(text("image"))
            need(data is not None, "Image not found.")

            return {
                "image": text("image"),
                "data": data
            }

        else:
            raise Refused("Unknown request.")

        save()
        return {}


class Handler(socketserver.BaseRequestHandler):

    def handle(self):
        try:
            self.request.settimeout(15)

            conn = self.server.tls.wrap_socket(
                self.request,
                server_side=True
            )

            conn.settimeout(None)

            with conn, conn.makefile("rb") as reader:
                while True:
                    line = reader.readline(MAX_LINE)

                    if not line.endswith(b"\n"):
                        return

                    request = json.loads(line)

                    if request.get("op") == "call":
                        self.call(conn, request)
                        return

                    try:
                        reply = handle(request)
                    except Refused as error:
                        reply = {"error": str(error)}

                    reply["op"] = request.get("op")

                    conn.sendall(
                        json.dumps(reply).encode() + b"\n"
                    )

        except (
            OSError,
            ValueError,
            AttributeError,
            KeyError,
            TypeError
        ):
            return

    def call(self, conn, request):
        with lock:
            me = state["sessions"].get(request.get("token"))
            chat = state["chats"].get(request.get("chat"))

            if not (
                me
                and chat
                and chat["kind"] != "channel"
                and me in chat["members"]
            ):
                return

            room = calls.setdefault(request["chat"], {})
            outgoing = room[me] = queue.Queue(maxsize=50)

        buffer = bytearray()

        try:
            conn.settimeout(10)
            conn.sendall(b'{"ok": true}\n')

            while room.get(me) is outgoing:
                while not outgoing.empty():
                    conn.sendall(outgoing.get())

                if not (
                    conn.pending()
                    or select.select([conn], [], [], 0.01)[0]
                ):
                    continue

                data = conn.recv(65536)

                if not data:
                    break

                buffer += data

                if len(buffer) > 200_000:
                    break

                while b"\n" in buffer:
                    line, _, rest = buffer.partition(b"\n")
                    buffer = bytearray(rest)

                    frame = json.dumps({
                        "user": me,
                        "packet": json.loads(line)
                    }).encode()

                    with lock:
                        others = [
                            q
                            for u, q in room.items()
                            if u != me
                        ]

                        for other in others:
                            if not other.full():
                                other.put(frame + b"\n")

        finally:
            with lock:
                if room.get(me) is outgoing:
                    del room[me]


class Server(socketserver.ThreadingTCPServer):

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address=("0.0.0.0", 7878)):
        secure.make_certificate(CERT, KEY)

        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(CERT, KEY)

        self.fingerprint = hashlib.sha256(
            ssl.PEM_cert_to_DER_cert(CERT.read_text())
        ).hexdigest()

        super().__init__(address, Handler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "7878"))

    backup_thread = threading.Thread(
        target=backup_loop,
        daemon=True,
        name="AVG-Chat-Cloud-Backups"
    )

    backup_thread.start()

    try:
        with Server(("0.0.0.0", port)) as server:
            print(
                f"AVG Chat v2.6 running on port {port}",
                flush=True
            )
            server.serve_forever()

    finally:
        stop_backups.set()
        backup_thread.join(timeout=5)
