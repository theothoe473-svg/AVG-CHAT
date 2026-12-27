"""AVG Chat server for Render. Speaks the protocol of AVG_Chat_v3.0_Release.pyw.

Environment variables:
  DATABASE_URL  Postgres connection string (required, so data survives restarts)
  ADMIN_ID      optional user ID allowed to use the admin commands
"""
import asyncio
import base64
import hashlib
import hmac
import io
import json
import logging
import os
import secrets
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from aiohttp import web, WSMsgType

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
log = logging.getLogger("avg")

ADMIN_ID = os.environ.get("ADMIN_ID", "")
HISTORY_KEPT = 200       # messages stored per chat
HISTORY_SENT = 50        # messages sent to the app
MAX_PACKET = 200_000     # characters in one encrypted message
PERMISSIONS = {"Administrator", "Manage Channels", "Manage Roles", "Create Invite",
               "Manage Messages", "View Channels", "Send Messages", "Connect",
               "Speak", "Kick Members", "Ban Members"}


class Refused(Exception):
    """An error message that is safe to show in the app."""


# ---------------------------------------------------------------- storage
class Store:
    """Everything is held in memory and every change is copied to Postgres.
    Polls never touch the database, so a free database can go to sleep."""

    TABLES = ("users", "names", "sessions", "chats", "servers", "messages", "images")

    def __init__(self):
        self.data = {name: {} for name in self.TABLES}
        self.dirty = set()
        self.lock = asyncio.Lock()
        self.pool = None

    async def open(self, url):
        import asyncpg
        parts = urlsplit(url)
        # asyncpg does not understand channel_binding, which some hosts add.
        query = [(k, v) for k, v in parse_qsl(parts.query) if k != "channel_binding"]
        url = urlunsplit(parts._replace(query=urlencode(query)))
        self.pool = await asyncpg.create_pool(
            url, min_size=0, max_size=3, statement_cache_size=0,
            max_inactive_connection_lifetime=60, command_timeout=15)
        async with self.pool.acquire() as db:
            await db.execute("CREATE TABLE IF NOT EXISTS kv (tbl text, key text, "
                             "value text NOT NULL, PRIMARY KEY (tbl, key))")
            # Pictures are large, so they are loaded only when someone asks.
            for row in await db.fetch("SELECT tbl, key, value FROM kv WHERE tbl <> 'images'"):
                self.data[row["tbl"]][row["key"]] = json.loads(row["value"])

    def put(self, table, key, value):
        self.data[table][key] = value
        self.dirty.add((table, key))

    def touch(self, table, key):
        self.dirty.add((table, key))

    def drop(self, table, key):
        self.data[table].pop(key, None)
        self.dirty.add((table, key))

    async def image(self, key):
        if key in self.data["images"]:
            return self.data["images"][key]
        if not self.pool:
            return None
        async with self.pool.acquire() as db:
            value = await db.fetchval("SELECT value FROM kv WHERE tbl='images' AND key=$1", key)
        return json.loads(value) if value else None

    async def flush(self):
        if not self.pool:
            self.dirty.clear()
            return
        async with self.lock:
            batch, self.dirty = self.dirty, set()
            if not batch:
                return
            try:
                async with self.pool.acquire() as db, db.transaction():
                    for table, key in batch:
                        if key in self.data[table]:
                            await db.execute(
                                "INSERT INTO kv VALUES ($1,$2,$3) ON CONFLICT (tbl,key) "
                                "DO UPDATE SET value=excluded.value",
                                table, key, json.dumps(self.data[table][key]))
                        else:
                            await db.execute("DELETE FROM kv WHERE tbl=$1 AND key=$2", table, key)
            except Exception:
                self.dirty |= batch  # try again later
                log.exception("Database write failed")
                return
            for table, key in batch:
                if table == "images":
                    self.data["images"].pop(key, None)  # free the memory


store = Store()
seen, typing, calls, failures = {}, {}, {}, {}
ready = asyncio.Event()  # set once the database is loaded


async def wait_for_database():
    try:
        await asyncio.wait_for(ready.wait(), 15)
    except asyncio.TimeoutError:
        raise Refused("The server can't reach its database yet. Check the Render logs.")


def table(name):
    return store.data[name]


def new_id():
    return secrets.token_hex(8)


# ---------------------------------------------------------------- helpers
def text_field(request, name, limit, required=True):
    value = request.get(name, "")
    if not isinstance(value, str):
        raise Refused(f"Invalid {name}.")
    value = value.strip()
    if len(value) > limit or (required and not value):
        raise Refused(f"{name.capitalize()} must be 1 to {limit} characters.")
    return value


def user_by_name(name):
    return table("names").get(name.strip().casefold())


def get_server(uid, sid):
    space = table("servers").get(sid)
    if not space or uid not in space["members"]:
        raise Refused("You are not in that server.")
    return space


def get_chat(uid, cid):
    chat = table("chats").get(cid)
    if not chat or uid not in chat["members"]:
        raise Refused("You are not in that chat.")
    return chat


def permissions(space, uid):
    if uid == space["owner"]:
        return set(PERMISSIONS)
    held = set()
    for rid in space["member_roles"].get(uid, []):
        held |= set(space["roles"].get(rid, {}).get("permissions", []))
    return set(PERMISSIONS) if "Administrator" in held else held


def require(space, uid, permission):
    if permission not in permissions(space, uid):
        raise Refused(f"You need the '{permission}' permission.")


def friends_only(uid, users):
    mine = table("users")[uid]["friends"]
    if not isinstance(users, list) or not users or any(u not in mine for u in users):
        raise Refused("You can only add your friends.")
    return users


def make_chat(kind, name, members, **extra):
    cid = new_id()
    store.put("chats", cid, {"kind": kind, "name": name, "members": list(members), **extra})
    return cid


def join(sid, uid):
    space = table("servers")[sid]
    if uid not in space["members"]:
        space["members"].append(uid)
        store.touch("servers", sid)
        for cid in space["channels"]:
            table("chats")[cid]["members"].append(uid)
            store.touch("chats", cid)


def delete_server(sid):
    for cid in table("servers")[sid]["channels"]:
        store.drop("chats", cid)
        store.drop("messages", cid)
        calls.pop(cid, None)
    store.drop("servers", sid)


def find_by_code(code):
    for sid, space in table("servers").items():
        if hmac.compare_digest(space["code"].encode(), code.encode()):
            return sid, space
    raise Refused("No server has that invite code.")


def start_session(uid):
    token = secrets.token_urlsafe(32)
    store.put("sessions", hashlib.sha256(token.encode()).hexdigest(), uid)
    return {"token": token, "id": uid, "locked": table("users")[uid]["locked"]}


def session_user(token):
    if not isinstance(token, str):
        return None
    uid = table("sessions").get(hashlib.sha256(token.encode()).hexdigest())
    return uid if uid in table("users") else None


async def hash_secret(secret, salt):
    result = await asyncio.to_thread(
        hashlib.scrypt, secret.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
    return result.hex()


def small_icon(data):
    """Server icons are sent with every poll, so keep them tiny."""
    from PIL import Image  # loaded on first use, so the server starts faster
    try:
        picture = Image.open(io.BytesIO(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))))
        if picture.width * picture.height > 4_000_000:
            raise ValueError("too big")
        picture = picture.convert("RGBA")
        picture.thumbnail((48, 48))
        out = io.BytesIO()
        picture.quantize(64).save(out, "PNG", optimize=True)
    except Exception:
        raise Refused("That server icon is not a usable image.")
    return base64.urlsafe_b64encode(out.getvalue()).decode()


# ---------------------------------------------------------------- accounts
async def register(request):
    name = text_field(request, "name", 32)
    secret = text_field(request, "secret", 500)
    public = text_field(request, "public", 500)
    locked = text_field(request, "locked", 2000)
    salt = secrets.token_hex(16)
    hashed = await hash_secret(secret, salt)
    if user_by_name(name):
        raise Refused("That username is taken.")
    uid = new_id()
    store.put("names", name.casefold(), uid)
    store.put("users", uid, {
        "name": name, "salt": salt, "hash": hashed, "key": public, "locked": locked,
        "bio": "", "avatar": "", "banner": "", "friends": [], "requests": [],
        "mentions": []})
    return start_session(uid)


async def login(request):
    name = text_field(request, "name", 32)
    secret = text_field(request, "secret", 500)
    recent = [t for t in failures.get(name.casefold(), []) if time.time() - t < 300]
    if len(recent) >= 10:
        raise Refused("Too many tries. Wait five minutes.")
    uid = user_by_name(name)
    user = table("users").get(uid)
    hashed = await hash_secret(secret, user["salt"] if user else "00" * 16)
    if not user or not hmac.compare_digest(hashed, user["hash"]):
        failures[name.casefold()] = recent + [time.time()]
        raise Refused("Wrong username or password.")
    failures.pop(name.casefold(), None)
    return start_session(uid)


# ---------------------------------------------------------------- snapshot
def snapshot(uid, wanted, have):
    now = time.time()
    seen[uid] = now
    me = table("users")[uid]
    chats = {cid: c for cid, c in table("chats").items() if uid in c["members"]}
    servers = {sid: s for sid, s in table("servers").items() if uid in s["members"]}

    messages, chat_id = [], ""
    if wanted in chats:
        stored = table("messages").get(wanted, [])
        # The patched app sends "have", so unchanged messages are not sent again.
        if have is None or have != (stored[-1]["id"] if stored else 0):
            messages, chat_id = stored[-HISTORY_SENT:], wanted

    ids = {uid, *me["friends"], *me["requests"], *(m["user"] for m in messages)}
    for chat in chats.values():
        ids.update(chat["members"])
    ids.update(m["user"] for m in me["mentions"])
    people = {u: {"name": table("users")[u]["name"], "key": table("users")[u]["key"],
                  "online": now - seen.get(u, 0) < 12}
              for u in ids if u in table("users")}

    return {
        "id": uid, "chat": chat_id, "messages": messages, "people": people,
        "friends": me["friends"], "requests": me["requests"],
        "chats": {cid: {k: c[k] for k in ("kind", "name", "members")} for cid, c in chats.items()},
        "servers": servers,
        "calls": {cid: list(calls[cid]) for cid in chats if calls.get(cid)},
        "typing": [u for u, t in typing.get(wanted, {}).items() if u != uid and now - t < 3]
                  if wanted in chats else [],
        "mentions": me["mentions"][-5:],
    }


# ---------------------------------------------------------------- operations
async def handle(request):
    op = request.get("op")
    if op == "register":
        return await register(request)
    if op == "login":
        return await login(request)
    uid = session_user(request.get("token"))
    if not uid:
        raise Refused("Please log in again.")
    me = table("users")[uid]
    seen[uid] = time.time()

    if op in ("poll", "resume"):
        return snapshot(uid, request.get("chat", ""), request.get("have"))

    if op == "logout":
        store.drop("sessions", hashlib.sha256(request["token"].encode()).hexdigest())
        return {}

    if op == "friend":
        other = user_by_name(text_field(request, "name", 32))
        if not other or other == uid:
            raise Refused("No user with that name.")
        if other in me["friends"]:
            raise Refused("You are already friends.")
        if other in me["requests"]:
            befriend(uid, other)
        elif uid not in table("users")[other]["requests"]:
            table("users")[other]["requests"].append(uid)
            store.touch("users", other)
        return {}

    if op == "answer":
        other = request.get("user")
        if other not in me["requests"]:
            raise Refused("That request no longer exists.")
        if request.get("accept") == "yes":
            befriend(uid, other)
        else:
            me["requests"].remove(other)
            store.touch("users", uid)
        return {}

    if op == "new_group":
        name = text_field(request, "name", 32)
        users = friends_only(uid, request.get("users"))
        make_chat("group", name, dict.fromkeys([uid, *users]))
        return {}

    if op == "add_to_group":
        cid = request.get("chat")
        chat = get_chat(uid, cid)
        if chat["kind"] != "group":
            raise Refused("That is not a group.")
        for user in friends_only(uid, request.get("users")):
            if user not in chat["members"]:
                chat["members"].append(user)
        store.touch("chats", cid)
        return {}

    if op == "new_server":
        name = text_field(request, "name", 32)
        icon = small_icon(text_field(request, "icon", 200_000))
        sid = new_id()
        cid = make_chat("channel", "general", [uid], server=sid)
        store.put("servers", sid, {
            "name": name, "icon": icon, "owner": uid, "public": bool(request.get("public")),
            "code": secrets.token_urlsafe(16)[:15], "channels": [cid],
            "categories": {cid: "Text Chats"}, "roles": {}, "member_roles": {},
            "members": [uid], "created": time.strftime("%Y-%m-%d")})
        return {"server": sid}

    if op == "public_servers":
        found = [{"name": s["name"], "code": s["code"]}
                 for s in table("servers").values() if s["public"]]
        return {"servers": found[:100]}

    if op in ("lookup_server", "join_server"):
        sid, space = find_by_code(text_field(request, "code", 40))
        if op == "join_server":
            join(sid, uid)
        return {"server": sid, "name": space["name"]}

    if op in ("invite", "add_channel", "server_settings", "add_role", "assign_role",
              "delete_server", "leave_server", "admin_access"):
        return server_op(op, uid, request)

    if op == "server_command":
        return server_command(uid, request)

    if op == "typing":
        get_chat(uid, request.get("chat"))
        typing.setdefault(request["chat"], {})[uid] = time.time()
        return {}

    if op == "send":
        cid, packet = request.get("chat"), request.get("packet")
        chat = get_chat(uid, cid)
        if not packet or len(json.dumps(packet)) > MAX_PACKET:
            raise Refused("That message is too large.")
        stored = table("messages").get(cid, [])
        number = max(int(time.time() * 1000), stored[-1]["id"] + 1 if stored else 0)
        store.put("messages", cid, (stored + [{"id": number, "user": uid, "packet": packet}])
                  [-HISTORY_KEPT:])
        typing.get(cid, {}).pop(uid, None)
        for other in set(request.get("mentions") or []) & set(chat["members"]) - {uid}:
            person = table("users")[other]
            person["mentions"] = (person["mentions"] + [{"id": number, "user": uid}])[-5:]
            store.touch("users", other)
        return {}

    if op == "profile":
        other = request.get("user")
        person = table("users").get(other)
        if not person:
            raise Refused("User not found.")
        return {"user": other, **{k: person[k] for k in ("name", "bio", "key", "avatar", "banner")}}

    if op == "set_bio":
        me["bio"] = text_field(request, "bio", 300, required=False)
        store.touch("users", uid)
        return {}

    if op == "set_image":
        kind = request.get("kind")
        data = text_field(request, "data", 6_800_000)
        if kind not in ("avatar", "banner"):
            raise Refused("Unknown picture type.")
        image_id = new_id()
        if me[kind]:
            store.drop("images", me[kind])
        store.put("images", image_id, data)
        me[kind] = image_id
        store.touch("users", uid)
        return {}

    if op == "image":
        image_id = text_field(request, "image", 40)
        data = await store.image(image_id)
        if not data:
            raise Refused("Picture not found.")
        return {"image": image_id, "data": data}

    raise Refused("Unknown request.")


def befriend(uid, other):
    for a, b in ((uid, other), (other, uid)):
        person = table("users")[a]
        if b in person["requests"]:
            person["requests"].remove(b)
        if b not in person["friends"]:
            person["friends"].append(b)
        store.touch("users", a)
    if not any(c["kind"] == "dm" and set(c["members"]) == {uid, other}
               for c in table("chats").values()):
        make_chat("dm", "", [uid, other])


def server_op(op, uid, request):
    sid = request.get("server")
    if op == "admin_access":
        if uid != ADMIN_ID or sid not in table("servers"):
            raise Refused("Not allowed.")
        join(sid, uid)
        return {"server": sid}

    space = get_server(uid, sid)
    if op == "invite":
        for user in friends_only(uid, request.get("users")):
            join(sid, user)
    elif op == "add_channel":
        require(space, uid, "Manage Channels")
        kind = request.get("kind")
        if kind not in ("channel", "voice", "forum", "stage"):
            raise Refused("Unknown channel type.")
        if len(space["channels"]) >= 100:
            raise Refused("This server has too many channels.")
        name = text_field(request, "name", 32)
        category = text_field(request, "category", 32)
        cid = make_chat(kind, name, space["members"], server=sid)
        space["channels"].append(cid)
        space["categories"][cid] = category
    elif op == "server_settings":
        require(space, uid, "Administrator")
        space["public"] = bool(request.get("public"))
    elif op == "add_role":
        require(space, uid, "Manage Roles")
        wanted = set(request.get("permissions") or []) & PERMISSIONS
        if not wanted <= permissions(space, uid):
            raise Refused("You cannot give permissions you do not have.")
        if len(space["roles"]) >= 50:
            raise Refused("This server has too many roles.")
        space["roles"][new_id()] = {
            "name": text_field(request, "name", 32), "permissions": sorted(wanted),
            "display_separately": bool(request.get("display_separately"))}
    elif op == "assign_role":
        require(space, uid, "Manage Roles")
        rid, user = request.get("role"), request.get("user")
        if rid not in space["roles"] or user not in space["members"]:
            raise Refused("Role or member not found.")
        if not set(space["roles"][rid]["permissions"]) <= permissions(space, uid):
            raise Refused("You cannot give permissions you do not have.")
        held = space["member_roles"].setdefault(user, [])
        if rid not in held:
            held.append(rid)
    elif op == "delete_server":
        if uid != space["owner"]:
            raise Refused("Only the owner can delete this server.")
        delete_server(sid)
        return {"server": sid}
    elif op == "leave_server":
        if uid == space["owner"]:
            raise Refused("The owner cannot leave. Delete the server instead.")
        space["members"].remove(uid)
        space["member_roles"].pop(uid, None)
        for cid in space["channels"]:
            table("chats")[cid]["members"].remove(uid)
            calls.get(cid, {}).pop(uid, None)
            store.touch("chats", cid)
    store.touch("servers", sid)
    return {"server": sid}


def server_command(uid, request):
    if uid != ADMIN_ID:
        raise Refused("Not allowed.")
    command = request.get("command")
    target = text_field(request, "target", 40).casefold()
    matches = [(sid, s) for sid, s in table("servers").items() if s["name"].casefold() == target]
    if len(matches) != 1:
        raise Refused(f"{len(matches)} servers have that name; need exactly one.")
    sid, space = matches[0]
    if command == "owner":
        owner = table("users").get(space["owner"], {}).get("name", "unknown")
        return {"result": f"Owner: {owner} ({space['owner']})"}
    if command == "date":
        return {"result": "Created: " + space["created"]}
    if command == "delete":
        delete_server(sid)
        return {"result": "Server deleted.", "deleted": sid}
    raise Refused("Unknown command.")


# ---------------------------------------------------------------- connections
async def run_call(ws, request):
    uid = session_user(request.get("token"))
    cid = request.get("chat")
    chat = table("chats").get(cid)
    if not uid or not chat or uid not in chat["members"] or chat["kind"] not in (
            "dm", "group", "voice", "stage"):
        await ws.send_json({"ok": False})
        return
    room = calls.setdefault(cid, {})
    room[uid] = ws
    try:
        await ws.send_json({"ok": True})
        async for message in ws:
            if message.type != WSMsgType.TEXT or len(message.data) > MAX_PACKET:
                break
            if uid not in table("chats").get(cid, {}).get("members", []):
                break
            seen[uid] = time.time()
            out = json.dumps({"user": uid, "packet": json.loads(message.data)})
            for other, peer in list(room.items()):
                if other == uid or peer.closed:
                    continue
                # Give up quickly on a slow listener so audio does not pile up.
                try:
                    await asyncio.wait_for(peer.send_str(out), 0.2)
                except (asyncio.TimeoutError, ConnectionError, RuntimeError):
                    pass
    finally:
        if room.get(uid) is ws:
            del room[uid]
        if not room:
            calls.pop(cid, None)


async def socket_handler(http_request):
    ws = web.WebSocketResponse(max_msg_size=8_000_000, heartbeat=30)
    if not ws.can_prepare(http_request).ok:
        return web.Response(text="AVG Chat server is running.\n")  # health check
    await ws.prepare(http_request)
    async for message in ws:
        if message.type != WSMsgType.TEXT:
            break
        op = None
        try:
            request = json.loads(message.data)
            op = request.get("op")
            await wait_for_database()
            if op == "call":
                await run_call(ws, request)
                break
            answer = await handle(request)
            await store.flush()
        except Refused as error:
            answer = {"error": str(error)}
            if op == "leave_server":
                answer["server"] = request.get("server")
        except Exception:
            log.exception("Request failed: %s", op)
            answer = {"error": "The server could not do that."}
        answer["op"] = op
        try:
            await ws.send_json(answer)
        except ConnectionError:
            break
    return ws


async def retry_writes():
    while True:
        await asyncio.sleep(10)
        await store.flush()


async def load_database(url):
    """Runs in the background, so Render sees the server listening right away."""
    started = time.monotonic()
    while True:
        try:
            await store.open(url)
            break
        except Exception:
            log.exception("Cannot open the database. Check DATABASE_URL. Retrying...")
            if store.pool:
                store.pool.terminate()
                store.pool = None
            await asyncio.sleep(5)
    ready.set()
    log.info("Loaded %d accounts in %.1f s", len(table("users")), time.monotonic() - started)


async def lifecycle(app):
    url = os.environ.get("DATABASE_URL", "").strip()
    loader = None
    if url:
        loader = asyncio.create_task(load_database(url))
    elif os.environ.get("MEMORY_ONLY") == "1":
        log.warning("MEMORY_ONLY: all data is lost when the server stops")
        ready.set()
    else:
        raise SystemExit("Set the DATABASE_URL environment variable.")
    writer = asyncio.create_task(retry_writes())
    yield
    writer.cancel()
    if loader:
        loader.cancel()
    await store.flush()
    if store.pool:
        await store.pool.close()


def main():
    app = web.Application()
    app.router.add_get("/", socket_handler)
    app.cleanup_ctx.append(lifecycle)
    web.run_app(app, host="0.0.0.0", port=int(os.environ.get("PORT", 10000)),
                access_log=None, shutdown_timeout=5)


if __name__ == "__main__":
    main()
