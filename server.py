"""AVG Chat Server v2.8 — Render HTTP + WebSocket."""

import asyncio
import json
import os
import secrets
import hashlib
import hmac
import time
import uuid
import traceback

from pathlib import Path
from http import HTTPStatus

from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed


VERSION = "2.8"
PORT = int(os.environ.get("PORT", "10000"))

DATA_FILE = Path(
    os.environ.get("DATA_FILE", "avg_chat_data2.json")
)

DEFAULT_DATA = {
    "users": {},
    "sessions": {},
    "friends": {},
    "requests": [],
    "servers": {},
    "chats": {},
    "messages": {},
    "images": {}
}

connections = {}
call_connections = {}
data_lock = asyncio.Lock()


# ============================================================
# DATABASE
# ============================================================

def uid():
    return uuid.uuid4().hex


def load_data():
    if DATA_FILE.exists():
        with DATA_FILE.open("r", encoding="utf-8") as f:
            result = json.load(f)

        if not isinstance(result, dict):
            raise RuntimeError("Invalid database format.")
    else:
        result = {}

    for key, default in DEFAULT_DATA.items():
        result.setdefault(key, default)

    return result


data = load_data()


def save_data():
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)

    temporary = DATA_FILE.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)

    temporary.replace(DATA_FILE)


# ============================================================
# ACCOUNT FUNCTIONS
# ============================================================

def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        310000
    ).hex()

    return salt + ":" + digest


def verify_password(password, stored):
    try:
        salt, digest = stored.split(":", 1)
        calculated = password_hash(password, salt)
        return hmac.compare_digest(calculated, stored)
    except (ValueError, TypeError, AttributeError):
        return False


def public_user(user_id):
    user = data["users"].get(user_id)

    if not user:
        return None

    return {
        "id": user_id,
        "username": user["username"],
        "display_name": user.get(
            "display_name", user["username"]
        ),
        "avatar": user.get("avatar"),
        "banner": user.get("banner"),
        "tag": user.get("tag", ""),
        "color": user.get("color", "#ffffff"),
        "bio": user.get("bio", ""),
        "online": bool(connections.get(user_id))
    }


def find_user(value):
    value = str(value or "").strip()

    if value in data["users"]:
        return value

    for user_id, user in data["users"].items():
        if user["username"].casefold() == value.casefold():
            return user_id

    return None


def session_user(packet):
    token = packet.get("token", "")

    if not isinstance(token, str):
        return None

    return data["sessions"].get(token)


def new_session(user_id):
    token = secrets.token_urlsafe(32)
    data["sessions"][token] = user_id
    return token


def success(**kwargs):
    return {
        "ok": True,
        "success": True,
        **kwargs
    }


def failure(message):
    return {
        "ok": False,
        "success": False,
        "error": message,
        "message": message
    }


# ============================================================
# CHAT FUNCTIONS
# ============================================================

def make_chat(kind, members, name=""):
    chat_id = uid()

    data["chats"][chat_id] = {
        "id": chat_id,
        "type": kind,
        "name": name,
        "members": list(dict.fromkeys(members)),
        "created": time.time()
    }

    data["messages"][chat_id] = []

    return chat_id


def can_access_chat(user_id, chat_id):
    chat = data["chats"].get(chat_id)

    if not chat:
        return False

    return user_id in chat.get("members", [])


def find_dm(first, second):
    for chat_id, chat in data["chats"].items():
        if (
            chat.get("type") == "dm"
            and set(chat.get("members", [])) == {first, second}
        ):
            return chat_id

    return make_chat("dm", [first, second])


def snapshot(user_id):
    friend_ids = data["friends"].get(user_id, [])

    chats = [
        chat for chat in data["chats"].values()
        if user_id in chat.get("members", [])
    ]

    servers = [
        server for server in data["servers"].values()
        if user_id in server.get("members", [])
    ]

    requests = [
        request for request in data["requests"]
        if request["from"] == user_id
        or request["to"] == user_id
    ]

    messages = {
        chat["id"]: data["messages"].get(chat["id"], [])[-100:]
        for chat in chats
    }

    return {
        "user": public_user(user_id),
        "friends": [
            public_user(friend_id)
            for friend_id in friend_ids
            if friend_id in data["users"]
        ],
        "requests": requests,
        "chats": chats,
        "servers": servers,
        "messages": messages,
        "user_count": len(data["users"])
    }


# ============================================================
# PACKET HANDLER
# ============================================================

def handle_packet(packet):
    op = str(packet.get("op", "")).lower()

    # --------------------------------------------------------
    # REGISTER
    # --------------------------------------------------------

    if op == "register":
        username = str(packet.get("username", "")).strip()
        password = str(packet.get("password", ""))

        if not 2 <= len(username) <= 32:
            return failure("Username must be 2-32 characters.")

        if len(password) < 6:
            return failure("Password must be at least 6 characters.")

        if find_user(username):
            return failure("Username already exists.")

        user_id = uid()[:16]

        data["users"][user_id] = {
            "username": username,
            "display_name": username,
            "password": password_hash(password),
            "created": time.time()
        }

        data["friends"][user_id] = []

        token = new_session(user_id)
        save_data()

        return success(
            token=token,
            user=public_user(user_id),
            user_id=user_id,
            state=snapshot(user_id)
        )

    # --------------------------------------------------------
    # LOGIN
    # --------------------------------------------------------

    if op == "login":
        user_id = find_user(packet.get("username"))
        password = str(packet.get("password", ""))

        if not user_id:
            return failure("Invalid username or password.")

        user = data["users"][user_id]

        if not verify_password(
            password, user.get("password", "")
        ):
            return failure("Invalid username or password.")

        token = new_session(user_id)
        save_data()

        return success(
            token=token,
            user_id=user_id,
            user=public_user(user_id),
            state=snapshot(user_id)
        )

    # --------------------------------------------------------
    # AUTHENTICATION
    # --------------------------------------------------------

    user_id = session_user(packet)

    if not user_id or user_id not in data["users"]:
        return failure("Session expired. Please log in again.")

    if op in ("resume", "poll"):
        return success(
            user_id=user_id,
            state=snapshot(user_id)
        )

    # --------------------------------------------------------
    # PROFILE
    # --------------------------------------------------------

    if op == "profile":
        target = find_user(packet.get("user_id", user_id))

        if not target:
            return failure("User not found.")

        return success(user=public_user(target))

    if op == "update_profile":
        user = data["users"][user_id]

        for field in ("display_name", "tag", "color", "bio"):
            if field in packet:
                user[field] = str(packet[field])[:200]

        save_data()

        return success(user=public_user(user_id))

    # --------------------------------------------------------
    # FRIEND REQUESTS
    # --------------------------------------------------------

    if op in ("friend", "friend_request"):
        target = find_user(
            packet.get("username") or packet.get("target")
        )

        if not target:
            return failure("User not found.")

        if target == user_id:
            return failure("You cannot add yourself.")

        if target in data["friends"].get(user_id, []):
            return failure("Already friends.")

        for request in data["requests"]:
            if {
                request["from"], request["to"]
            } == {user_id, target}:
                return failure("Friend request already exists.")

        data["requests"].append({
            "id": uid(),
            "from": user_id,
            "to": target,
            "created": time.time()
        })

        save_data()

        return success(state=snapshot(user_id))

    if op == "answer":
        request_id = packet.get("request_id")
        accepted = packet.get("accept", False)

        request = next(
            (
                r for r in data["requests"]
                if r["id"] == request_id
                and r["to"] == user_id
            ),
            None
        )

        if not request:
            return failure("Request not found.")

        if accepted:
            other = request["from"]

            for a, b in ((user_id, other), (other, user_id)):
                friends = data["friends"].setdefault(a, [])

                if b not in friends:
                    friends.append(b)

            find_dm(user_id, other)

        data["requests"].remove(request)
        save_data()

        return success(state=snapshot(user_id))

    # --------------------------------------------------------
    # GROUP CHAT
    # --------------------------------------------------------

    if op == "new_group":
        members = [user_id]

        for value in packet.get("members", []):
            target = find_user(value)

            if target and target in data["friends"].get(user_id, []):
                members.append(target)

        chat_id = make_chat(
            "group",
            members,
            str(packet.get("name", "Group Chat"))[:80]
        )

        data["chats"][chat_id]["owner"] = user_id

        save_data()

        return success(
            chat_id=chat_id,
            state=snapshot(user_id)
        )

    if op == "add_to_group":
        chat_id = packet.get("chat_id") or packet.get("chat")
        chat = data["chats"].get(chat_id)

        target = find_user(
            packet.get("target") or packet.get("username")
        )

        if not chat or chat.get("type") != "group":
            return failure("Group not found.")

        if chat.get("owner") != user_id:
            return failure("Only the group owner can add members.")

        if not target or target not in data["friends"].get(user_id, []):
            return failure("User must be your friend.")

        if target not in chat["members"]:
            chat["members"].append(target)

        save_data()

        return success(state=snapshot(user_id))

    # --------------------------------------------------------
    # SERVERS
    # --------------------------------------------------------

    if op == "new_server":
        name = str(packet.get("name", "New Server")).strip()[:80]

        server_id = uid()
        invite = secrets.token_urlsafe(12)

        data["servers"][server_id] = {
            "id": server_id,
            "name": name or "New Server",
            "owner": user_id,
            "members": [user_id],
            "invite": invite,
            "channels": []
        }

        chat_id = make_chat("channel", [user_id], "general")

        data["chats"][chat_id]["server_id"] = server_id

        data["servers"][server_id]["channels"].append({
            "id": chat_id,
            "name": "general"
        })

        save_data()

        return success(
            server_id=server_id,
            invite=invite,
            state=snapshot(user_id)
        )

    if op == "add_channel":
        server_id = packet.get("server_id")
        server = data["servers"].get(server_id)

        if not server or server["owner"] != user_id:
            return failure("Only the server owner can add channels.")

        name = str(packet.get("name", "channel")).strip()[:80]

        chat_id = make_chat(
            "channel",
            server["members"],
            name
        )

        data["chats"][chat_id]["server_id"] = server_id

        server["channels"].append({
            "id": chat_id,
            "name": name
        })

        save_data()

        return success(
            chat_id=chat_id,
            state=snapshot(user_id)
        )

    if op == "invite":
        invite = packet.get("invite") or packet.get("code")

        if not invite:
            return failure("Invalid server invite.")

        server = next(
            (
                s for s in data["servers"].values()
                if s.get("invite") == invite
            ),
            None
        )

        if not server:
            return failure("Invalid server invite.")

        if user_id not in server["members"]:
            server["members"].append(user_id)

        for channel in server["channels"]:
            chat = data["chats"].get(channel["id"])

            if chat and user_id not in chat["members"]:
                chat["members"].append(user_id)

        save_data()

        return success(
            server_id=server["id"],
            state=snapshot(user_id)
        )

    # --------------------------------------------------------
    # MESSAGES
    # --------------------------------------------------------

    if op == "send":
        chat_id = packet.get("chat_id") or packet.get("chat")

        if not can_access_chat(user_id, chat_id):
            return failure("Chat not found or access denied.")

        content = packet.get("content", packet.get("text", ""))

        if not isinstance(content, str) or not content.strip():
            return failure("Empty message.")

        if len(content) > 100000:
            return failure("Message too long.")

        message = {
            "id": uid(),
            "chat_id": chat_id,
            "sender": user_id,
            "content": content,
            "timestamp": time.time()
        }

        data["messages"].setdefault(chat_id, []).append(message)
        save_data()

        return success(message=message)

    # --------------------------------------------------------
    # PROFILE IMAGES
    # --------------------------------------------------------

    if op == "set_image":
        image_type = packet.get("type", "avatar")

        if image_type not in ("avatar", "banner"):
            return failure("Invalid image type.")

        image_data = packet.get("data", "")

        if not isinstance(image_data, str) or len(image_data) > 5000000:
            return failure("Image is too large.")

        data["users"][user_id][image_type] = image_data
        save_data()

        return success(user=public_user(user_id))

    if op == "image":
        target = find_user(packet.get("user_id", user_id))

        if not target:
            return failure("User not found.")

        image_type = packet.get("type", "avatar")

        if image_type not in ("avatar", "banner"):
            return failure("Invalid image type.")

        return success(
            data=data["users"][target].get(image_type)
        )

    # --------------------------------------------------------
    # LOGOUT
    # --------------------------------------------------------

    if op == "logout":
        data["sessions"].pop(packet.get("token"), None)
        save_data()
        return success()

    return failure("Unknown operation: " + op)


# ============================================================
# CALL RELAY
# ============================================================

async def call_relay(ws, user_id, chat_id):
    if not can_access_chat(user_id, chat_id):
        await ws.send(json.dumps(failure("Access denied.")))
        return

    room = call_connections.setdefault(chat_id, set())
    room.add(ws)

    try:
        await ws.send(json.dumps(success(
            event="call_joined",
            chat_id=chat_id
        )))

        async for message in ws:
            for peer in list(room):
                if peer != ws:
                    try:
                        await peer.send(message)
                    except ConnectionClosed:
                        room.discard(peer)

    finally:
        room.discard(ws)

        if not room:
            call_connections.pop(chat_id, None)


# ============================================================
# WEBSOCKET CONNECTION HANDLER
# ============================================================

async def client_handler(ws):
    connected_user = None

    try:
        async for raw in ws:
            try:
                packet = json.loads(raw)

                if not isinstance(packet, dict):
                    await ws.send(json.dumps(
                        failure("Invalid packet.")
                    ))
                    continue

                op = str(packet.get("op", "")).lower()

                if op == "call":
                    user_id = session_user(packet)

                    if not user_id:
                        await ws.send(json.dumps(
                            failure("Not authenticated.")
                        ))
                        continue

                    chat_id = (
                        packet.get("chat_id")
                        or packet.get("chat")
                    )

                    await call_relay(ws, user_id, chat_id)
                    break

                async with data_lock:
                    response = handle_packet(packet)

                if response.get("ok") and op in (
                    "register", "login", "resume"
                ):
                    if connected_user:
                        old = connections.get(connected_user, set())
                        old.discard(ws)

                        if not old:
                            connections.pop(connected_user, None)

                    connected_user = session_user({
                        "token": response.get("token")
                        or packet.get("token")
                    })

                    if connected_user:
                        connections.setdefault(
                            connected_user, set()
                        ).add(ws)

                await ws.send(json.dumps(response))

            except json.JSONDecodeError:
                await ws.send(json.dumps(
                    failure("Invalid JSON.")
                ))

            except ConnectionClosed:
                break

            except Exception:
                traceback.print_exc()

                await ws.send(json.dumps(
                    failure("Internal server error.")
                ))

    except ConnectionClosed:
        pass

    finally:
        if connected_user:
            sockets = connections.get(connected_user, set())
            sockets.discard(ws)

            if not sockets:
                connections.pop(connected_user, None)


# ============================================================
# HTTP HEALTH CHECKS
# ============================================================

def http_health_check(connection, request):
    path = request.path.split("?")[0]

    # Allow WebSocket upgrades even when connecting to "/".
    upgrade = request.headers.get("Upgrade", "").lower()

    if upgrade == "websocket":
        return None

    if path in ("/", "/health"):
        return connection.respond(
            HTTPStatus.OK,
            f"AVG Chat Server v{VERSION} is running.\n"
        )

    return connection.respond(
        HTTPStatus.NOT_FOUND,
        "Not found.\n"
    )


# ============================================================
# START SERVER
# ============================================================

async def main():
    print(f"AVG Chat Server v{VERSION}", flush=True)
    print(f"Listening on 0.0.0.0:{PORT}", flush=True)

    async with serve(
        client_handler,
        host="0.0.0.0",
        port=PORT,
        process_request=http_health_check,
        max_size=8 * 1024 * 1024,
        ping_interval=20,
        ping_timeout=30
    ):
        print("HTTP and WebSocket server ready.", flush=True)
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
