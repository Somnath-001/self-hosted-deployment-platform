# DeployHub demo guide

A step-by-step script for demonstrating DeployHub with the demo apps in
`https://github.com/Somnath-001/deployhub-demo-apps` (one branch per app).
Every scenario below was run through DeployHub's real deployment code and
Docker on 30 Nov 2026 and behaved as described.

In every deploy form, use:

- **Repository:** `https://github.com/Somnath-001/deployhub-demo-apps`
- **Branch** and **application name:** as given in each scene
- **Runtime:** auto

Ports are assigned automatically (8000–8999, skipping ones already used),
so read the port from the dashboard rather than assuming one.

## Before the demo (10 minutes earlier)

1. Start Docker Desktop and wait until it is running.
2. Download the base images so no deploy waits on the internet:

   ```bash
   docker pull python:3.12-slim
   docker pull node:20-alpine
   ```

3. Start the controller from the `controller` folder:

   ```bash
   cd ~/Documents/self-hosted-deployment-platform/controller
   ./venv/bin/python -m uvicorn main:app --reload --port 9000
   ```

4. Keep the Mac plugged in and awake (a sleeping Mac pauses Docker).
5. Have two accounts ready: your demo user, and a second normal user for
   scene 8. Know the password of an admin account for scene 9.
6. If you are repeating the demo, delete the demo apps from the previous run
   first (dashboard → Delete), so every scene starts fresh.

## Scenes

### 1. A healthy deployment — `success-python-app`

- Branch `success-python`.
- Show the live progress: clone → Python detected → API check (baseline,
  first version) → image build → trial container → health check → promoted.
- Open the app's URL: the page says **Version 1.0**; `/health` says healthy.
- Point out: DeployHub generated the Dockerfile itself; the repository has none.

### 2. A compatible update — `success-python-app` again

- Same app name, branch `success-python-v2`.
- The API check passes and lists two **non-breaking** changes:
  a new endpoint `GET /api/items/{item_id}` and a new optional field `note`.
- The app stays on the **same port** and now shows **Version 2.0**.
- Point out: the v1 image is kept, so DeployHub can roll back to it.

### 3. Another runtime — `success-node-app`

- Branch `success-node`.
- DeployHub detects **Node.js** from `package.json` and builds with Node.

### 4. Blocked by the API compatibility gate — `fail-breaking-api`

The project's main novelty.

- First deploy branch `success-python` (healthy; this becomes the API baseline).
- Then deploy the same app name from branch `fail-breaking-api`.
- Result: **blocked** in under a second, before anything is built. The
  dashboard lists the reasons:
  - `POST /api/items was removed; the path still supports GET`
  - `200 response field '[].id' changed type integer -> string`
- The v1 app keeps running and stays healthy.

### 5. Unhealthy release rejected — `fail-unhealthy-app`

- Branch `fail-unhealthy`. This app's `/health` always answers 500.
- The image builds, the trial container starts, the health check fails
  (about 25 seconds of retries), and the trial container is removed.
- Result: **failed — "Health check failed; previous release preserved"**.
  Nothing was replaced.

### 6. Automatic rollback — `fail-rollback-app`

- First deploy branch `success-python` (v1, healthy).
- Then deploy the same app name from branch `fail-after-promotion`.
  This version passes the trial check but fails once promoted to production
  (it reports unhealthy when reached on a real application port).
- Watch the progress (about 40 seconds): trial healthy → promoted →
  production health check fails → **rollback** to the v1 image.
- Result: **"New release failed production health check; rolled back to …"**,
  and the app URL still shows **Version 1.0**.

### 7. Build and detection failures

- `fail-build-error`, branch `fail-build`: requirements list a package that
  does not exist → **"Docker image build failed"**, with pip's error shown.
- `fail-no-runtime`, branch `fail-no-runtime`: only a static HTML page →
  **"Unable to automatically detect Python or Node.js application"**.

### 8. Lifecycle, self-healing and ownership

- On `success-python-app`: **Stop**, **Start**, **Restart** from the dashboard.
- Self-healing (GitOps): in a terminal, stop the container behind DeployHub's back:

  ```bash
  docker stop success-python-app
  ```

  Within about 30 seconds the background sync starts it again, because its
  desired state is "running". (A Stop from the dashboard, by contrast, is
  respected and not undone.)
- Ownership: sign in as the second user and try to deploy an app named
  `success-python-app` → refused: "already used by another account".

### 9. Admin view

- Sign in as an admin → `/admin` shows every user's apps with their status.
- Stop one demo app from the admin page, then show the **audit log** entry
  (admin, action, app, owner, result).

### 10. Logs and history

- Show the deployment history (healthy, failed, rolled_back entries) and the
  step-by-step logs, including the image clean-up entries.

## After the demo

Delete the demo apps from the dashboard. Delete also removes their
containers, images and API baselines.

## Timings seen in the test run

| Scene | Time |
|---|---|
| Healthy Python deploy | about 10 s |
| Node deploy | about 7 s |
| Blocked by API gate | under 1 s |
| Unhealthy release rejected | about 27 s |
| Rollback | about 38 s |
| Build failure | about 4 s |
