"""AVG Chat server for Render. Speaks the protocol of AVG_Chat_v3.0_Release.pyw.

Environment variables:
  DATABASE_URL  Postgres connection string (required, so data survives restarts)
  ADMIN_ID      optional user ID allowed to use the admin commands
  DISCORD_BOT_TOKEN  optional; turns on Discord friends and DMs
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

import discord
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

    TABLES = ("users", "names", "sessions", "chats", "servers", "messages", "images", "bridge")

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


# ---------------------------------------------------------------- discord
REQUESTS_PER_HOUR = 5  # friend requests per account
TOTAL_PER_HOUR = 30    # for everyone together


class Button(discord.ui.DynamicItem[discord.ui.Button],
             template=r"lh:(?P<action>accept|decline|remove):(?P<user>[0-9a-f]{16})"):
    """Keeps working after the bot restarts."""
    STYLES = {"accept": discord.ButtonStyle.success, "decline": discord.ButtonStyle.secondary,
              "remove": discord.ButtonStyle.danger}

    def __init__(self, action, user):
        self.action, self.user = action, user
        label = "Remove friend" if action == "remove" else action.title()
        super().__init__(discord.ui.Button(label=label, style=self.STYLES[action],
                                           custom_id=f"lh:{action}:{user}"))

    @classmethod
    async def from_custom_id(cls, interaction, item, match):
        return cls(match["action"], match["user"])

    async def callback(self, interaction):
        await interaction.response.defer()
        answer = await interaction.client.hub.answer(str(interaction.user.id), self.user, self.action)
        view = view_of(self.user, "remove") if self.action == "accept" else None
        await interaction.edit_original_response(content=answer, view=view)


def view_of(user, *actions):
    view = discord.ui.View(timeout=None)
    for action in actions:
        view.add_item(Button(action, user))
    return view


class Hub:
    def __init__(self, bot):
        self.bot = bot
        self.online = {}   # lighthouse id -> websocket
        self.recent = {}   # lighthouse id -> times of friend requests

    @property
    def state(self):
        if "state" not in store.data["bridge"]:
            store.put("bridge", "state", {"users": {}, "replies": {}, "next": 1})
        return store.data["bridge"]["state"]

    @property
    def users(self):
        return self.state["users"]

    def save(self):
        store.touch("bridge", "state")
        asyncio.get_running_loop().create_task(store.flush())

    # ----- Lighthouse side -----
    def login(self, hello):
        """The app proves who it is with its normal Lighthouse login."""
        uid = session_user(hello.get("token"))
        if not uid:
            raise ValueError("Please log in again.")
        user = self.users.setdefault(uid, {"name": "", "friends": {}, "pending": []})
        user["name"] = table("users")[uid]["name"]
        self.save()
        return uid

    async def push(self, uid, event):
        """Send now if the app is open; messages are kept until it confirms them."""
        if event["op"] == "message":
            event["id"] = self.state["next"]
            self.state["next"] += 1
            self.users[uid]["pending"] = (self.users[uid]["pending"] + [event])[-200:]
            self.save()
        socket = self.online.get(uid)
        if socket:
            try:
                await socket.send_str(json.dumps(event))
            except (ConnectionError, RuntimeError):
                pass

    async def request(self, uid, username):
        username = username.strip().lstrip("@").lower()
        if len(username) < 2:
            raise ValueError("Enter their Discord username.")
        times = [t for t in self.recent.get(uid, []) if time.time() - t < 3600]
        if len(times) >= REQUESTS_PER_HOUR:
            raise ValueError("Too many friend requests. Try again in an hour.")
        everyone = sum(time.time() - t < 3600 for ts in self.recent.values() for t in ts)
        if everyone >= TOTAL_PER_HOUR:
            raise ValueError("The bot is busy. Try again in an hour.")
        self.recent[uid] = times + [time.time()]
        if not self.bot.is_ready():
            raise ValueError("The bot is still starting. Try again in a moment.")
        found = await self.bot.find_user(username)
        if not found:
            raise ValueError("User not found. Without a shared server, enter their numeric Discord user ID or paste their Discord mention.")
        did, name, avatar = found
        old = self.users[uid]["friends"].get(did)
        if old:
            raise ValueError({"accepted": "You are already friends.",
                              "pending": "They have not answered yet."}.get(
                                  old["status"], "They declined or removed you."))
        me = self.users[uid]["name"]
        await self.bot.send_dm(did, f"**{discord.utils.escape_markdown(me)}** sent you a "
                               "friend request from Lighthouse.", view=view_of(uid, "accept", "decline"))
        friend = {"name": name, "avatar": avatar, "status": "pending"}
        self.users[uid]["friends"][did] = friend
        self.save()
        await self.push(uid, {"op": "friend", "uid": did, **friend})

    async def from_lighthouse(self, uid, message):
        did, text = str(message.get("uid")), str(message.get("text", "")).strip()
        friend = self.users[uid]["friends"].get(did)
        if not friend or friend["status"] != "accepted":
            raise ValueError("You are not friends yet.")
        if not 0 < len(text) <= 2000:
            raise ValueError("Messages must be 1 to 2000 characters.")
        try:
            picture = base64.b64decode(message.get("avatar", ""), validate=True)[:200_000]
        except ValueError:
            picture = b""
        sent = await self.bot.send_message(did, self.users[uid]["name"], picture, text)
        self.state["replies"][sent] = uid
        while len(self.state["replies"]) > 5000:
            del self.state["replies"][next(iter(self.state["replies"]))]
        self.save()

    # ----- Discord side -----
    async def answer(self, did, uid, action):
        friend = self.users.get(uid, {}).get("friends", {}).get(did)
        if not friend:
            return "This request no longer exists."
        name = self.users[uid]["name"]
        if action == "accept" and friend["status"] == "pending":
            friend["status"] = "accepted"
            text = (f"You are now friends with **{name}**. Send a message here to reach them. "
                    "With more than one Lighthouse friend, use Discord's Reply on their message.")
        elif action == "decline" and friend["status"] == "pending":
            friend["status"], text = "declined", f"You declined {name}'s request."
        elif action == "remove":
            friend["status"], text = "declined", f"You removed {name}."
        else:
            return "You already answered this."
        self.save()
        await self.push(uid, {"op": "friend", "uid": did, **friend})
        return text

    async def from_discord(self, did, name, avatar, text, reply_to=None):
        """Route a Discord DM to the intended Lighthouse account."""
        mine = [u for u, data in self.users.items()
                if data["friends"].get(did, {}).get("status") == "accepted"]

        # Text command: /add @username adds this Discord user to that
        # Lighthouse account. /remove @username removes only that pairing.
        add = re.fullmatch(r"/add\s+@?([A-Za-z0-9_.-]{1,32})\s*", text.strip(), re.I)
        if add:
            wanted = add.group(1).casefold()
            matches = [u for u, data in self.users.items()
                       if data.get("name", "").casefold() == wanted]
            if len(matches) != 1:
                if not matches:
                    return "No Lighthouse account found named @" + wanted + ". Check the username and try again."
                return "That Lighthouse username is ambiguous."
            target = matches[0]
            existing = self.users[target]["friends"].get(did)
            if existing and existing.get("status") == "accepted":
                return "You are already friends with @" + self.users[target]["name"] + "."
            friend = {"name": name, "avatar": avatar, "status": "accepted"}
            self.users[target]["friends"][did] = friend
            self.save()
            await self.push(target, {"op": "friend", "uid": did, **friend})
            return "Added you as a friend on Lighthouse account @" + self.users[target]["name"] + "."

        remove = re.fullmatch(r"/remove\s+@?([A-Za-z0-9_.-]{1,32})\s*", text.strip(), re.I)
        if remove:
            wanted = remove.group(1).casefold()
            matches = [u for u in mine
                       if self.users[u]["name"].casefold() == wanted]
            if len(matches) == 1:
                return await self.answer(did, matches[0], "remove")
            if not mine:
                return "You have no accepted Lighthouse friendships to remove."
            if not matches:
                return ("No accepted Lighthouse friendship found for @" + wanted + ". "
                        "Available: " + ", ".join("@" + self.users[u]["name"] for u in mine))
            return "That Lighthouse username is ambiguous."

        if not mine:
            return "You have no Lighthouse friends yet."
        target = None
        match = re.match(r"^@([A-Za-z0-9_.-]{1,32})(?:\s+|[:,]\s*)(.*)$", text, re.S)
        if match:
            wanted, text = match.group(1).casefold(), match.group(2).strip()
            matches = [u for u in mine if self.users[u]["name"].casefold() == wanted]
            if len(matches) == 1:
                target = matches[0]
            elif not matches:
                return ("Not sent. No Lighthouse friend named @" + wanted + ". "
                        "Use one of: " + ", ".join("@" + self.users[u]["name"] for u in mine))
            else:
                return "Not sent. That Lighthouse name is ambiguous."
        if target is None:
            target = self.state["replies"].get(reply_to)
        if target not in mine:
            if len(mine) > 1:
                return ("Not sent. Start your message with @username (for example, @admin hello), "
                        "or use Discord Reply. Available: "
                        + ", ".join("@" + self.users[u]["name"] for u in mine))
            target = mine[0]
        if not text:
            return "Not sent. Add a message after the @username."
        self.users[target]["friends"][did].update(name=name, avatar=avatar)
        await self.push(target, {"op": "message", "uid": did, "name": name,
                                 "avatar": avatar, "text": text})


class Bot(discord.Client):
    def __init__(self):
        intents = discord.Intents.default()  # DM text needs no privileged intent
        super().__init__(intents=intents, allowed_mentions=discord.AllowedMentions.none())
        self.hub = Hub(self)

    async def setup_hook(self):
        self.add_dynamic_items(Button)

    def app_id(self):
        return str(self.application_id or "")

    async def picture(self, user):
        data = await user.display_avatar.replace(size=64, static_format="png").read()
        return base64.b64encode(data).decode()

    async def find_user(self, username):
        # Discord bots cannot globally search usernames. IDs and user mentions
        # can be fetched globally and do not require a mutual server.
        raw_id = username.strip()
        mention = re.fullmatch(r"<@!?(\d{15,22})>", raw_id)
        if mention:
            raw_id = mention.group(1)
        if raw_id.isdigit() and 15 <= len(raw_id) <= 22:
            try:
                user = self.get_user(int(raw_id)) or await self.fetch_user(int(raw_id))
                if not user.bot:
                    return str(user.id), user.global_name or user.name, await self.picture(user)
            except discord.NotFound:
                return None
        for guild in self.guilds:
            for member in await guild.query_members(query=username, limit=100):
                if member.name.casefold() == username.casefold() and not member.bot:
                    return str(member.id), member.global_name or member.name, await self.picture(member)

    async def send_dm(self, did, text, view=None):
        user = self.get_user(int(did)) or await self.fetch_user(int(did))
        await user.send(text, view=view)

    async def send_message(self, did, name, picture, text):
        """An embed showing the Lighthouse sender's name and picture."""
        user = self.get_user(int(did)) or await self.fetch_user(int(did))
        embed = discord.Embed(description=discord.utils.escape_markdown(text), colour=0xFFB454)
        extra = {}
        if picture:
            extra["file"] = discord.File(io.BytesIO(picture), filename="avatar.png")
            embed.set_author(name=f"{name} (Lighthouse)", icon_url="attachment://avatar.png")
        else:
            embed.set_author(name=f"{name} (Lighthouse)")
        return str((await user.send(embed=embed, **extra)).id)

    async def on_message(self, message):
        if message.author.bot or message.guild is not None:
            return
        text = " ".join([message.content] + [a.url for a in message.attachments]).strip()
        if not text:
            return
        reply_to = str(message.reference.message_id) if message.reference else None
        problem = await self.hub.from_discord(
            str(message.author.id), message.author.global_name or message.author.name,
            await self.picture(message.author), text, reply_to)
        if problem:
            await message.channel.send(problem)


bridge_bot = None


async def run_discord(token):
    """Runs beside the chat server. A Discord problem never stops the chats."""
    global bridge_bot
    await ready.wait()
    while True:
        bridge_bot = Bot()
        try:
            await bridge_bot.start(token)
            return
        except discord.LoginFailure:
            log.error("Discord rejected DISCORD_BOT_TOKEN. Fix it in Render's Environment tab.")
            bridge_bot = None
            return
        except Exception:
            log.exception("Discord bot stopped. Retrying in a minute...")
            await bridge_bot.close()
            await asyncio.sleep(60)


async def discord_handler(http_request):
    """The app's Discord connection, at /discord."""
    socket = web.WebSocketResponse(max_msg_size=400_000, heartbeat=30)
    if not socket.can_prepare(http_request).ok:
        return web.Response(text="Lighthouse Discord bridge.\n")
    await socket.prepare(http_request)
    uid = hub = None
    try:
        hello = json.loads((await socket.receive(timeout=15)).data)
        await wait_for_database()
        if not bridge_bot or not bridge_bot.application_id:
            await socket.send_json({"op": "offline"})
            return socket
        hub = bridge_bot.hub
        try:
            uid = hub.login(hello)
        except ValueError as error:
            await socket.send_json({"op": "refused", "text": str(error)})
            return socket
        hub.online[uid] = socket
        me = hub.users[uid]
        await socket.send_json({"op": "welcome", "friends": me["friends"],
                                "app_id": hub.bot.app_id()})
        for event in list(me["pending"]):
            await socket.send_json(event)
        async for raw in socket:
            if raw.type != WSMsgType.TEXT:
                break
            message = json.loads(raw.data)
            op = message.get("op")
            if op == "ack":
                me["pending"] = [e for e in me["pending"] if e["id"] != message.get("id")]
                hub.save()
                continue
            try:
                if op == "request":
                    await hub.request(uid, str(message.get("username", "")))
                elif op == "send":
                    await hub.from_lighthouse(uid, message)
                    await socket.send_json({"op": "sent", "nonce": message.get("nonce")})
            except (ValueError, discord.HTTPException) as error:
                text = ("Discord could not deliver the DM. They may need to share a server with the bot and allow DMs."
                        if isinstance(error, discord.HTTPException) else str(error))
                await socket.send_json({"op": "error", "text": text,
                                        "nonce": message.get("nonce")})
    except (Refused, ConnectionError, asyncio.TimeoutError, ValueError, TypeError, AttributeError):
        pass
    finally:
        if uid and hub.online.get(uid) is socket:
            del hub.online[uid]
    return socket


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
    token = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
    bot_task = asyncio.create_task(run_discord(token)) if token else None
    yield
    if bot_task:
        bot_task.cancel()
    if bridge_bot:
        await bridge_bot.close()
    writer.cancel()
    if loader:
        loader.cancel()
    await store.flush()
    if store.pool:
        await store.pool.close()


def main():
    app = web.Application()
    app.router.add_get("/", socket_handler)
    app.router.add_get("/discord", discord_handler)
    app.cleanup_ctx.append(lifecycle)
    web.run_app(app, host="0.0.0.0", port=int(os.environ.get("PORT", 10000)),
                access_log=None, shutdown_timeout=5)


if __name__ == "__main__":
    main()
