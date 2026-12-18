# Pentest Workbench

Version **1.0.2**

Pentest Workbench is a local web app for organizing penetration-test engagements, reviewing imported scanner results, recording findings, and producing reports. It does not scan targets itself.

## Features

- Manage engagements, scope, and rules of engagement.
- Import OWASP ZAP alerts or saved messages and Burp Suite saved items as reviewable drafts.
- Promote drafts into findings, classify findings with OWASP Top 10:2025, and calculate CVSS 3.1 scores.
- Attach PNG, JPG, JPEG, and TXT evidence (up to 5 MB per file), with per-file descriptions and SHA-256 hashes.
- Record retests and track whether findings are open or resolved.
- Create HTML, PDF, and DOCX reports, and export or restore an engagement as a ZIP archive.
- Sign in with a local admin account. Passwords are stored as scrypt hashes.

## Requirements

The recommended install uses Docker Compose:

- Docker Desktop on Windows or macOS, or Docker Engine and the Docker Compose plugin on Linux.
- A modern web browser.
- Internet access the first time you build the image, to download the Python base image and dependencies.

The workbench uses port **8000** by default.

## Install with Docker Compose

1. Download and extract `pentest-workbench-1.0.1.zip`.
2. Open a terminal in the extracted `pentest-workbench-1.0.1` folder.
3. Start the workbench:

   ```sh
   docker compose up -d --build workbench
   ```

4. Open [http://localhost:8000](http://localhost:8000).

On first start, the default username is `admin`. If you did not configure a password, find the generated password in the startup logs:

```sh
docker compose logs workbench
```

Look for the `FIRST RUN: admin account created` message. Save the generated password; it is only printed once.

### Choose the admin credentials before first start

Create a `.env` file in the same folder as `docker-compose.yml` before starting the app:

```dotenv
WORKBENCH_ADMIN_USER=admin
WORKBENCH_ADMIN_PASSWORD=replace-with-a-long-unique-password
```

Then start the service with the command above. Keep `.env` private and do not include real credentials in a shared release or commit.

The username and password environment variables are used only when the database has no users. Changing `.env` later does not change the existing account. The app currently has no password-change screen. Keep your password safe and export regular backups.

Only test targets that you own or are authorized to assess. Record the approved target hosts in the engagement scope before importing scanner output.

## Configure storage and ports

Docker Compose keeps persistent files in folders beside the Compose file:

- `data/` contains the SQLite database and session signing key.
- `uploads/` contains uploaded evidence.

These folders are created automatically. Back up both folders together, or use **Export engagement (.zip)** for an engagement-level backup. Do not share the database or uploads folder because they may contain client information and evidence.

To change the host port, edit the left side of the port mapping in `docker-compose.yml`. For example, change `8000:8000` to `8001:8000`, then open [http://localhost:8001](http://localhost:8001).

## Use the workbench

1. Sign in and create an engagement with the client name, in-scope targets, and rules of engagement.
2. To import scanner data, expand **Import from ZAP** or **Import from Burp**. Imports are saved as drafts for review; they are not automatically treated as confirmed findings.
3. Promote a draft or choose **New finding**. Select an OWASP category, complete the finding details, and set the CVSS 3.1 metrics. Severity is calculated when the finding is saved.
4. Attach evidence while creating or editing a finding. Select multiple files to enter a separate description for each one. You can also add evidence to an existing finding and edit a description with the pencil control.
5. Use **Record a retest** to save a retest result. A “Fixed” retest marks the finding resolved; other results leave it open.
6. Download the full report as HTML, PDF, or DOCX. In the DOCX report, the executive summary and findings at a glance each start on a new page, and every detailed finding starts on its own page. Individual findings have the same report options.
7. Use **Export engagement (.zip)** to back up one engagement. The ZIP contains its structured records and available evidence. Import the ZIP from the engagements page to restore it.

### Import formats

- **ZAP:** Alerts XML exports and individual saved XML request messages. A saved response message can be supplied with a saved request.
- **Burp:** XML created with **Proxy → HTTP history → Save items**. Burp Community exports are treated as captured requests for manual review.

Imports are checked for duplicate items. When the engagement scope contains recognizable hostnames, out-of-scope items are skipped. Scope parsing is a convenience check; review the imported targets yourself.

### Save a finding draft

Use **Save as draft** to keep partially completed finding text. Drafts do not retain uploaded files. Add evidence when you promote the draft to a finding.

## Run from Python (development)

Docker is the recommended way to run PDF exports on Windows. A direct Python install may need additional native libraries for WeasyPrint.

Use Python 3.12. From the project folder, create and activate a virtual environment, then install the pinned dependencies.

**Windows PowerShell:**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
$env:WORKBENCH_ADMIN_USER = "admin"
$env:WORKBENCH_ADMIN_PASSWORD = "replace-with-a-long-unique-password"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**macOS or Linux:**

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
export WORKBENCH_ADMIN_USER=admin
export WORKBENCH_ADMIN_PASSWORD='replace-with-a-long-unique-password'
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

If `WORKBENCH_ADMIN_PASSWORD` is unset, the app generates a password on first startup and prints it once. The Python install uses `data/` and `uploads/` under the project folder by default. Set `WORKBENCH_DATA_DIR` or `WORKBENCH_UPLOAD_DIR` to use other paths.

Stop the development server with **Ctrl+C**.

## Run the checks

With the virtual environment activated and dependencies installed:

```sh
python tests/test_cvss.py
python tests/smoke_test.py
```

The CVSS script checks published reference vectors. The smoke test exercises login, CSRF protection, engagements, findings, evidence uploads, reports, and retests. It uses a temporary database. PDF checks are skipped if WeasyPrint's native libraries are unavailable.

## Troubleshooting

### Docker says it cannot connect to the engine

Start Docker Desktop and wait until it reports that the engine is running, then retry the Compose command. On Linux, confirm your account can access the Docker socket.

### Port 8000 is already in use

Change the host side of the Compose port mapping, for example `8001:8000`, and open the matching localhost port.

### I cannot find the generated password

Run `docker compose logs workbench` and look for the first-run admin message. If the database already contains a user, the app will not print or recreate the password. There is no in-app password reset. Preserve your data and credentials; deleting the database to recreate the account also deletes engagements and findings.

### PDF export reports missing WeasyPrint libraries

Run the Docker Compose installation. The provided image installs the native libraries required by WeasyPrint.

### Uploaded files are rejected

Evidence accepts `.png`, `.jpg`, `.jpeg`, and `.txt` files up to 5 MB each.

### The page does not reflect a recent style change

Hard-refresh the browser with **Ctrl+F5** (Windows/Linux) or **Cmd+Shift+R** (macOS). Restart the service if you changed Python code or the Compose configuration:

```sh
docker compose up -d --build workbench
```

## Uninstall

From the project folder, stop and remove the containers:

```sh
docker compose down
```

This keeps the `data/` and `uploads/` folders so you can reinstall without losing work. Export engagements or back up those folders before removing them.

To erase all local workbench data, stop the containers first, then remove `data/` and `uploads/` from the extracted project folder. This permanently deletes the SQLite database, signing key, and uploaded evidence.

## Technology

Python 3.12, FastAPI, Starlette sessions, SQLAlchemy, SQLite, Jinja2, and WeasyPrint. The browser UI uses HTML, CSS, and JavaScript.
#   c e h p o i n t - w o r k b e n c h  
 