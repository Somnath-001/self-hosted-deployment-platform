"""Promote an existing account without changing its password."""
import json
import sys

path = "users.json"
username = sys.argv[1] if len(sys.argv) > 1 else ""
if not username:
    raise SystemExit("Usage: python promote_admin.py USERNAME")
with open(path, "r", encoding="utf-8") as file:
    data = json.load(file)
user = data.get("users", {}).get(username)
if user is None:
    raise SystemExit(f"No existing account named {username!r}; register it first.")
user["role"] = "admin"
with open(path, "w", encoding="utf-8") as file:
    json.dump(data, file, indent=2)
print(f"Promoted {username!r} to admin. Sign out and back in for a new role token.")
