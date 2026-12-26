"""Run once on your v2.5 WebSocket server: python AVGCHAT_PATCH_SERVER_v2.6.py server.py
Creates server_v2.6.py beside the original. Does not connect to the database.
"""
from pathlib import Path
import sys

source = Path(sys.argv[1] if len(sys.argv) > 1 else 'server.py')
s = source.read_text(encoding='utf-8')

def replace(old, new):
    global s
    if s.count(old) != 1:
        raise SystemExit('Unexpected server version; no file written. Missing or repeated anchor: ' + old[:100])
    s = s.replace(old, new, 1)

replace('def public(user_id):', '''# Set AVG_OWNER_ID to the account ID returned at login (not a username).
OWNER_ID = os.environ.get("AVG_OWNER_ID", "").strip()
active_users = {}
ACTIVE_TTL = 15

def online_ids():
    now = time.monotonic()
    for uid, stamp in list(active_users.items()):
        if now - stamp > ACTIVE_TTL:
            del active_users[uid]
    return set(active_users)

def public(user_id):''')
replace('''        "banner": user.get("banner")
    }


def sign_in''', '''        "banner": user.get("banner"),
        "owner": bool(OWNER_ID and user_id == OWNER_ID),
        "text_color": user.get("owner_color", "#ffffff") if OWNER_ID and user_id == OWNER_ID else "#dbdee1",
        "online": user_id in online_ids()
    }


def sign_in''')
replace('''        # LOGOUT

        if op == "logout":''', '''        # Only the configured app owner may change the global owner color.
        if op == "owner_color":
            import re
            need(OWNER_ID and me == OWNER_ID, "Owner only.")
            color = text("color", 7)
            need(re.fullmatch(r"#[0-9a-fA-F]{6}", color), "Invalid color.")
            state["users"][me]["owner_color"] = color.lower()
            save()
            return {}

        # LOGOUT

        if op == "logout":
            active_users.pop(me, None)''')
replace('''        elif op in ("resume", "poll"):
            chats = {''', '''        elif op in ("resume", "poll"):
            active_users[me] = time.monotonic()
            online = online_ids()
            chats = {''')
replace('''                "id": me,
                "chat": current,''', '''                "id": me,
                "active_count": len(online),
                "chat": current,''')
replace('''                "banner": user.get("banner")
            }
