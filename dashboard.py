#!/usr/bin/env python3
"""
dashboard.py

Central Flask dashboard for Red Team Toolkit (lab-only).
Runs toolkit modules as background subprocesses and shows their logs/results.

Security: DO NOT expose this server to the internet. Run locally only.
"""

import os
import time
import uuid
import shlex
import subprocess
import threading
from flask import (
    Flask, render_template, request, redirect, url_for, flash, send_file, jsonify
)

# ====== Configuration ======
APP_ROOT = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(APP_ROOT, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
RESULT_FOLDER = os.path.join(APP_ROOT, "scan_results")
os.makedirs(RESULT_FOLDER, exist_ok=True)

# Background job storage: task_id -> {"cmd":..., "lines":[...], "status": "running|done|error", "rc": int}
TASKS = {}

app = Flask(__name__)
app.secret_key = "dev-local-secret"  # change if sharing screenshots; don't use in prod

# Helper to run subprocess and capture output to TASKS
def _run_task(task_id: str, cmd: list, cwd: str = APP_ROOT, env=None):
    TASKS[task_id] = {"cmd": cmd, "lines": [], "status": "running", "rc": None, "started": time.time()}
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=cwd, env=env)
    except Exception as e:
        TASKS[task_id]["lines"].append(f"[! ERROR launching] {e}")
        TASKS[task_id]["status"] = "error"
        TASKS[task_id]["rc"] = -1
        return

    # read output line-by-line
    try:
        for line in proc.stdout:
            TASKS[task_id]["lines"].append(line.rstrip("\n"))
    except Exception as e:
        TASKS[task_id]["lines"].append(f"[! ERROR reading stdout] {e}")

    proc.wait()
    TASKS[task_id]["rc"] = proc.returncode
    TASKS[task_id]["status"] = "done" if proc.returncode == 0 else "error"
    TASKS[task_id]["finished"] = time.time()

# ====== Routes ======

@app.route("/")
def index():
    return render_template("index.html")

# -------- Run port scanner (example) --------
@app.route("/run/portscan", methods=["POST"])
def run_portscan():
    host = request.form.get("host", "127.0.0.1").strip()
    ports = request.form.get("ports", "1-1024").strip()
    threads = request.form.get("threads", "100").strip()
    out = os.path.join(RESULT_FOLDER, f"port_{host.replace(':','_')}_{int(time.time())}.json")
    # Construct command - run the module as script
    cmd = ["python", "toolkit/port_scanner.py", "--host", host, "--ports", ports, "--threads", threads, "--out", out]
    task_id = str(uuid.uuid4())
    threading.Thread(target=_run_task, args=(task_id, cmd)).start()
    return redirect(url_for("task_view", task_id=task_id))

# -------- Run header check --------
@app.route("/run/headercheck", methods=["POST"])
def run_headercheck():
    url = request.form.get("url", "").strip()
    out = os.path.join(RESULT_FOLDER, f"headers_{int(time.time())}.json")
    cmd = ["python", "toolkit/header_checker.py", "--url", url, "--out", out]
    task_id = str(uuid.uuid4())
    threading.Thread(target=_run_task, args=(task_id, cmd)).start()
    return redirect(url_for("task_view", task_id=task_id))

# -------- Run form scan --------
@app.route("/run/formscan", methods=["POST"])
def run_formscan():
    url = request.form.get("url", "").strip()
    out = os.path.join(RESULT_FOLDER, f"forms_{int(time.time())}.json")
    cmd = ["python", "toolkit/form_scanner.py", "--url", url, "--out", out]
    task_id = str(uuid.uuid4())
    threading.Thread(target=_run_task, args=(task_id, cmd)).start()
    return redirect(url_for("task_view", task_id=task_id))

# -------- Run hash cracker --------
@app.route("/run/hashcrack", methods=["POST"])
def run_hashcrack():
    target_hash = request.form.get("hash", "").strip()
    wl_file = request.files.get("wordlist")
    if wl_file:
        local_wl = os.path.join(UPLOAD_FOLDER, f"wl_{int(time.time())}_{wl_file.filename}")
        wl_file.save(local_wl)
    else:
        flash("No wordlist uploaded — provide a wordlist file", "warning")
        return redirect(url_for("index"))

    out = os.path.join(RESULT_FOLDER, f"hashcrack_{int(time.time())}.json")
    cmd = ["python", "toolkit/hash_cracker.py", "--hash", target_hash, "--wordlist", local_wl, "--out", out]
    task_id = str(uuid.uuid4())
    threading.Thread(target=_run_task, args=(task_id, cmd)).start()
    return redirect(url_for("task_view", task_id=task_id))

# -------- Run brute-force attacker (lab only) --------
@app.route("/run/bruteforce", methods=["POST"])
def run_bruteforce():
    url = request.form.get("target_url", "http://127.0.0.1:5000/login").strip()
    username = request.form.get("username", "").strip()
    wl_file = request.files.get("wordlist")
    args = ["python", "toolkit/brute_force_attack.py", "--url", url]
    if username:
        args.extend(["--username", username])
    if wl_file:
        local_wl = os.path.join(UPLOAD_FOLDER, f"bf_{int(time.time())}_{wl_file.filename}")
        wl_file.save(local_wl)
        args.extend(["--wordlist", local_wl])
    # optional XFF simulation
    xff = request.form.get("xff")
    if xff:
        args.extend(["--xff", xff])
    task_id = str(uuid.uuid4())
    threading.Thread(target=_run_task, args=(task_id, args)).start()
    return redirect(url_for("task_view", task_id=task_id))

# -------- Run wifi scanner (requires root and monitor-mode) --------
@app.route("/run/wifiscan", methods=["POST"])
def run_wifiscan():
    iface = request.form.get("iface", "").strip()
    timeout = request.form.get("timeout", "30").strip()
    if not iface:
        flash("Provide monitor-mode interface name (e.g., wlan0mon)", "warning")
        return redirect(url_for("index"))
    out = os.path.join(RESULT_FOLDER, f"wifi_{iface}_{int(time.time())}.json")
    cmd = ["sudo", "python", "toolkit/wifi_scanner.py", "--iface", iface, "--timeout", timeout, "--out", out]
    task_id = str(uuid.uuid4())
    threading.Thread(target=_run_task, args=(task_id, cmd)).start()
    return redirect(url_for("task_view", task_id=task_id))

# -------- Task view and logs --------
@app.route("/task/<task_id>")
def task_view(task_id):
    task = TASKS.get(task_id)
    if not task:
        return f"Task {task_id} not found", 404
    return render_template("task_view.html", task_id=task_id, task=task)

@app.route("/tasks")
def tasks_list():
    return render_template("tasks.html", tasks=TASKS)

# ---- Download result files ----
@app.route("/results")
def results_index():
    files = sorted(os.listdir(RESULT_FOLDER), reverse=True)
    return render_template("results.html", files=files)

@app.route("/results/download/<path:filename>")
def download_result(filename):
    full = os.path.join(RESULT_FOLDER, filename)
    if not os.path.isfile(full):
        return "Not found", 404
    return send_file(full, as_attachment=True)

# ---- Simple API for task logs (JSON) ----
@app.route("/api/task/<task_id>/logs")
def task_logs_api(task_id):
    t = TASKS.get(task_id)
    if not t:
        return jsonify({"error": "notfound"}), 404
    return jsonify({
        "task_id": task_id,
        "status": t.get("status"),
        "rc": t.get("rc"),
        "lines": t.get("lines", [])
    })

# ====== Templates for quick navigation ======
@app.route("/ui")
def ui_index():
    return redirect(url_for("index"))

# ======= Start server =======
if __name__ == "__main__":
    app.run(debug=True, port=5001)
