#!/usr/bin/env python3
"""clamwatch - read the weekly ClamAV scan log, email the result,
and send a phone push notification (ntfy) if an infection was found.
Standard library only.

Normally run by systemd (ExecStopPost of clamav-weekly-scan.service).
Manual use:
    clamwatch.py --dry-run                 print what would be sent
    clamwatch.py --log /path/to/log        use a different log file
    clamwatch.py --test                    send a test email + test push
"""
import argparse
import configparser
import os
import re
import smtplib
import socket
import sys
import urllib.error
import urllib.request
from email.message import EmailMessage

CONFIG_PATH = "/etc/clamwatch.ini"
LOG_PATH = "/var/log/clamav/weekly-scan.log"


# ---------- parsing ----------

def parse_log(path):
    r = {"readable": True, "summary": False, "infected": 0, "found": [],
         "errors": 0, "time": None, "end": None}
    try:
        with open(path, errors="replace") as f:
            text = f.read()
    except OSError as e:
        r["readable"] = False
        r["read_error"] = str(e)
        return r

    r["summary"] = "SCAN SUMMARY" in text
    r["found"] = re.findall(r"^(.+): (.+) FOUND$", text, re.M)

    m = re.search(r"^Infected files:\s*(\d+)", text, re.M)
    r["infected"] = int(m.group(1)) if m else 0

    m = re.search(r"^Total errors:\s*(\d+)", text, re.M)
    r["errors"] = int(m.group(1)) if m else len(re.findall(r" ERROR$", text, re.M))

    m = re.search(r"^Time:\s*(.+)$", text, re.M)
    r["time"] = m.group(1).strip() if m else None
    m = re.search(r"^End Date:\s*(.+)$", text, re.M)
    r["end"] = m.group(1).strip() if m else None
    return r


def classify(r):
    """INFECTED / FAILED / COMPLETED_WITH_ERRORS / CLEAN."""
    exit_status = os.environ.get("EXIT_STATUS", "")      # set by systemd
    service_result = os.environ.get("SERVICE_RESULT", "success")
    infected = max(r["infected"], len(r["found"]))

    if infected or exit_status == "1":                   # clamdscan: 1 = virus found
        return "INFECTED"
    if (not r["readable"] or not r["summary"]
            or service_result not in ("success", "exit-code")
            or exit_status not in ("", "0", "2")):
        return "FAILED"
    if exit_status == "2" or r["errors"]:
        return "COMPLETED_WITH_ERRORS"
    return "CLEAN"


# ---------- message building ----------

def build_messages(r, status, host):
    infected = max(r["infected"], len(r["found"]))
    if status == "INFECTED":
        count = f"{infected} file(s)" if infected else "exit code 1, check log"
        subject = f"[{host}] ClamAV weekly scan: INFECTED ({count})"
    else:
        subject = f"[{host}] ClamAV weekly scan: {status}"

    lines = [f"Host:       {host}",
             f"Result:     {status}",
             f"Finished:   {r['end'] or 'unknown'}",
             f"Duration:   {r['time'] or 'unknown'}",
             f"Infected:   {infected}",
             f"Errors:     {r['errors']}"]
    if status == "FAILED":
        lines.append("")
        lines.append("The scan did not finish cleanly: no scan summary in the log, "
                     "or systemd reported a failure.")
        if not r["readable"]:
            lines.append(f"Could not read the log: {r.get('read_error')}")
        lines.append(f"systemd result: {os.environ.get('SERVICE_RESULT', 'n/a')}, "
                     f"exit status: {os.environ.get('EXIT_STATUS', 'n/a')}")
    if r["found"]:
        lines.append("")
        lines.append("Detections:")
        for path, sig in r["found"][:25]:
            lines.append(f"  {path}  ->  {sig}")
        if len(r["found"]) > 25:
            lines.append(f"  ... and {len(r['found']) - 25} more (see log)")
    elif status == "INFECTED":
        lines.append("")
        lines.append("clamdscan reported an infection but no FOUND lines were parsed. Check the log.")
    lines += ["", f"Log: {LOG_PATH}"]
    body = "\n".join(lines)

    push = None
    if status == "INFECTED":
        push = f"ClamAV found {infected or 'possible'} infected file(s)."
        if r["found"]:
            push += f" First: {r['found'][0][0]} ({r['found'][0][1]})."
        push += " See email."
        push = push[:300]
    return subject, body, push


# ---------- senders ----------

def send_email(cfg, subject, body):
    s = cfg["email"]
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = s["from"]
    msg["To"] = s["to"]
    msg.set_content(body)
    port = int(s.get("port", "587"))
    if port == 465:
        server = smtplib.SMTP_SSL(s["host"], port, timeout=30)
    else:
        server = smtplib.SMTP(s["host"], port, timeout=30)
        server.starttls()
    with server:
        server.login(s["user"], s["password"])
        server.send_message(msg)


def send_ntfy(cfg, title, text, priority, tags):
    s = cfg["ntfy"]
    url = s.get("server", "https://ntfy.sh").rstrip("/") + "/" + s["topic"]
    req = urllib.request.Request(url, data=text.encode("utf-8"), method="POST")
    req.add_header("Title", title.encode("ascii", "replace").decode())  # headers must be ASCII
    req.add_header("Priority", priority)
    req.add_header("Tags", tags)
    token = s.get("token", "").strip()
    if token:
        req.add_header("Authorization", "Bearer " + token)
    urllib.request.urlopen(req, timeout=30).read()


# ---------- main ----------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default=LOG_PATH)
    ap.add_argument("--config", default=CONFIG_PATH)
    ap.add_argument("--dry-run", action="store_true", help="print instead of sending")
    ap.add_argument("--test", action="store_true", help="send a test email and push notification")
    args = ap.parse_args()

    host = socket.gethostname()
    cfg = configparser.ConfigParser(interpolation=None)
    found_cfg = cfg.read(args.config)
    if not found_cfg and not args.dry_run:
        print(f"clamwatch: cannot read config {args.config}", file=sys.stderr)
        return 1

    if args.test:
        status = "TEST"
        subject, body, push = f"[{host}] clamwatch test", "Test email from clamwatch.", "Test notification from clamwatch."
    else:
        r = parse_log(args.log)
        status = classify(r)
        subject, body, push = build_messages(r, status, host)

    push_enabled = cfg.getboolean("ntfy", "enabled", fallback=False)
    on_failure = cfg.getboolean("ntfy", "notify_on_failure", fallback=False)
    priority, tags = {"INFECTED": ("urgent", "rotating_light"),
                      "FAILED": ("high", "warning"),
                      "TEST": ("default", "white_check_mark")}.get(status, ("default", "white_check_mark"))
    if status == "FAILED" and on_failure:
        push = "ClamAV weekly scan FAILED or incomplete. See email."
    if status == "TEST":
        push_enabled = True
    title = f"{host}: ClamAV {status}"

    if args.dry_run:
        print(f"STATUS: {status}\nSUBJECT: {subject}\n\n{body}\n")
        print(f"PUSH ({'would send' if push and push_enabled else 'not sent'}, priority {priority}): {push}")
        return 0

    failed = False
    try:
        send_email(cfg, subject, body)
        print("clamwatch: email sent")
    except Exception as e:
        failed = True
        print(f"clamwatch: EMAIL FAILED: {e}", file=sys.stderr)

    if push and push_enabled:
        try:
            send_ntfy(cfg, title, push, priority, tags)
            print("clamwatch: push notification sent")
        except urllib.error.HTTPError as e:
            failed = True
            print(f"clamwatch: PUSH FAILED: HTTP {e.code} {e.read().decode(errors='replace')[:300]}", file=sys.stderr)
        except Exception as e:
            failed = True
            print(f"clamwatch: PUSH FAILED: {e}", file=sys.stderr)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
