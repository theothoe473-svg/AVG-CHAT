"""AVG Chat - Hosted WebSocket Server."""

import hashlib
import hmac
import json
import os
import queue
import secrets
import threading
import time

from pathlib import Path
from websockets.sync.server import serve
from websockets.exceptions import ConnectionClosed

FOLDER = Path(__file__).resolve().parent
DATA = FOLDER / "avg_chat_data2.json"

MAX_LINE = 8_000_000

lock = threading.RLock()
calls = {}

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

if DATA.exists():
    state = json.loads(DATA.read_text(encoding="utf-8"))


class Refused(Exception):
    pass


def need(condition, message="That is not allowed."):
    if not condition:
        raise Refused(message)


def save():
    tmp = DATA.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, DATA)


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


def public(user_id):
    user = state["users"][user_id]

    return {
        "name": user["name"],
        "key": user["public"]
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


def handle(request):
    def text(key, limit=200):
        value = request.get(key, "")
        need(
            isinstance(value, str) and len(value) <= limit,
            "Invalid request."
        )
        return value

    op = text("op")

    # Account registration
    if op == "register":
        name = text("name").strip()
        secret = text("secret")

        need(
            0 < len(name) <= 32,
            "Use a username up to 32 characters."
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

    # Account login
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

        # Logout
        if op == "logout":
            del state["sessions"][text("token")]

        # Retrieve chat information
        elif op in ("resume", "poll"):
            chats = {
                i: c for i, c in state["chats"].items()
                if me in c["members"]
            }

            servers = {
                i: s for i, s in state["servers"].items()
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
                    m for m in state["messages"][current][-200:]
                    if me in m["packet"]["keys"]
                ][-100:]

                people.update(m["user"] for m in history)

            return {
                "id": me,
                "chat": current,
                "messages": history,
                "chats": chats,
                "servers": servers,
                "friends": friends.get(me, []),
                "requests": requests.get(me, []),
                "people": {
                    i: public(i) for i in people
                },
                "calls": {
                    i: list(calls[i])
                    for i in chats
                    if calls.get(i)
                }
            }

        # Friend requests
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

        # Accept or decline
        elif op == "answer":
            other = text("user")
            need(other in requests.get(me, []))

            requests[me].remove(other)

            if text("accept") == "yes":
                friends.setdefault(me, []).append(other)
                friends.setdefault(other, []).append(me)

                new_chat("dm", "", [me, other])

        # Group chats
        elif op == "new_group":
            name = text("name", 32).strip()
            need(name, "Give the group a name.")

            new_chat(
                "group",
                name,
                [me, *friend_ids(me, request.get("users"))]
            )

        # Create a server
        elif op == "new_server":
            name = text("name", 32).strip()
            need(name, "Give the server a name.")

            chat_id = new_chat("channel", "general", [me])

            state["servers"][secrets.token_hex(8)] = {
                "name": name,
                "owner": me,
                "members": [me],
                "channels": [chat_id]
            }

        # Server channels and invitations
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

        # Add friends to a group
        elif op == "add_to_group":
            chat = my_chat(me, text("chat"))
            need(chat["kind"] == "group")

            for user in friend_ids(
                me, request.get("users")
            ):
                if user not in chat["members"]:
                    chat["members"].append(user)

        # Send encrypted messages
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

        # User profiles
        elif op == "profile":
            user_id = text("user")
            user = state["users"].get(user_id)
            need(user, "User not found.")

            return {
                "user": user_id,
                "name": user["name"],
                "key": user["public"],
                "avatar": user["avatar"],
                "banner": user["banner"]
            }

        # Profile pictures and banners
        elif op == "set_image":
            data = text("data", 7_000_000)
            kind = text("kind")

            need(kind in ("avatar", "banner") and data)

            image_id = secrets.token_hex(16)
            old_image = state["users"][me][kind]

            state["images"].pop(old_image, None)
            state["images"][image_id] = data
            state["users"][me][kind] = image_id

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


def call_connection(ws, request):
    """Relay encrypted voice packets."""

    with lock:
        me = state["sessions"].get(request.get("token"))
        chat_id = request.get("chat")
        chat = state["chats"].get(chat_id)

        need(
            me and chat
            and chat["kind"] != "channel"
            and me in chat["members"],
            "Cannot join this call."
        )

        room = calls.setdefault(chat_id, {})
        outgoing = queue.Queue(maxsize=50)
        room[me] = outgoing

    try:
        ws.send(json.dumps({"ok": True}))

        while True:
            with lock:
                if room.get(me) is not outgoing:
                    break

            while not outgoing.empty():
                ws.send(outgoing.get_nowait())

            try:
                raw = ws.recv(timeout=0.01)
            except TimeoutError:
                continue

            packet = json.loads(raw)

            if not isinstance(packet, dict):
                continue

            frame = json.dumps({
                "user": me,
                "packet": packet
            })

            with lock:
                others = [
                    q for u, q in room.items()
                    if u != me
                ]

            for other in others:
                try:
                    other.put_nowait(frame)
                except queue.Full:
                    pass

    except ConnectionClosed:
        pass

    finally:
        with lock:
            if room.get(me) is outgoing:
                del room[me]

            if not room:
                calls.pop(chat_id, None)


def connection_handler(ws):
    try:
        for raw in ws:
            try:
                request = json.loads(raw)

                if not isinstance(request, dict):
                    continue

                op = request.get("op")

                if op == "call":
                    try:
                        call_connection(ws, request)
                    except Refused as error:
                        ws.send(json.dumps({
                            "error": str(error)
                        }))
                    return

                try:
                    reply = handle(request)

                except Refused as error:
                    reply = {"error": str(error)}

                reply["op"] = op
                ws.send(json.dumps(reply))

            except (ValueError, TypeError, KeyError):
                ws.send(json.dumps({
                    "error": "Invalid request."
                }))

    except ConnectionClosed:
        pass


def main():
    port = int(os.environ.get("PORT", "10000"))

    print(f"AVG Chat server starting on port {port}", flush=True)

    with serve(
        connection_handler,
        "0.0.0.0",
        port,
        max_size=MAX_LINE,
        ping_interval=20,
        ping_timeout=30
    ) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()