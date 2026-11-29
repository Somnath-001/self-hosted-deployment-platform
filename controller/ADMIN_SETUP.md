# Admin access

New registrations are saved as `role: "user"`. Existing accounts without a role are also treated as users. To grant admin access, register an account through `/login` (or use an existing account), then from the controller directory run:

```bash
./venv/bin/python promote_admin.py USERNAME
```

This changes only that account's role in `users.json`; it does not set or print a password. Sign out and sign back in after promotion so the new JWT includes `role: "admin"`. The existing `admin` username is not automatically privileged; promote it only if you control its password. The `somnath` account remains a normal user unless explicitly promoted.

Start the controller from the controller directory:

```bash
./venv/bin/uvicorn main:app --host 0.0.0.0 --port 9000 --reload
```

Admin users are sent to `/admin` after login. All admin API routes also check the saved account role server-side.
