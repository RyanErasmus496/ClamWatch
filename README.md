# clamwatch

A small Python script that reads the weekly ClamAV scan log on my Proxmox host, emails me the result, and pushes an alert to my phone if anything was infected.

I had a full-system ClamAV scan running every Sunday night and never looked at the logs, which defeats the point of scanning. This closes the loop. It's a single file with no dependencies outside the standard library, and it runs as a systemd hook the moment the scan finishes, so there's no extra daemon or cron job to look after.

## How it works

```
clamav-weekly-scan.timer      Sunday 22:00
        |
clamav-weekly-scan.service    clamdscan --multiscan  ->  weekly-scan.log
        |
ExecStopPost                  clamwatch.py  ->  email (every run)
                                            ->  ntfy push (infection only)
```

After each scan the script lands on one of three results:

- **clean**: the log has a scan summary and nothing was found. Email only.
- **infected**: any `FOUND` line, or `clamdscan` exited with status 1. Email listing the files and signatures, plus an urgent push to my phone.
- **failed**: no summary in the log, the log can't be read, or systemd says the scan was killed or timed out. Email, and optionally a push.

The third case is the one I care about most. A scan that dies halfway still leaves a log, and a quick glance at it looks fine. Treating "no summary" as a failure means a broken scan can't pass as a clean one.

The hook is `ExecStopPost` rather than a normal "run after" step because `clamdscan` exits 1 when it finds something, and systemd treats that as a failed unit. Hooks that depend on success would be skipped in exactly the case I need them. `ExecStopPost` runs either way and gets `$EXIT_STATUS` and `$SERVICE_RESULT` from systemd.

## Setup

This is written for a Debian-based host (it runs on my Proxmox VE box) with `clamav`, `clamav-daemon` and `clamav-freshclam` installed.

**1. Exclusions.** Append `config/clamd-excludes.conf` to `/etc/clamav/clamd.conf` and restart the daemon.

```bash
cat config/clamd-excludes.conf | sudo tee -a /etc/clamav/clamd.conf
sudo systemctl restart clamav-daemon
```

**2. The script and its config.**

```bash
sudo mkdir -p /opt/clamwatch
sudo cp clamwatch.py /opt/clamwatch/
sudo cp config/clamwatch.ini.example /etc/clamwatch.ini
sudo chmod 600 /etc/clamwatch.ini
sudo nano /etc/clamwatch.ini
```

The config holds an SMTP password, so keep it root-only. I send mail through Gmail with an app password; any SMTP server works (port 465 uses SSL, anything else uses STARTTLS).

**3. The systemd units.**

```bash
sudo cp systemd/clamav-weekly-scan.{service,timer} /etc/systemd/system/

sudo mkdir -p /etc/systemd/system/clamav-weekly-scan.service.d
sudo cp systemd/notify.conf /etc/systemd/system/clamav-weekly-scan.service.d/

sudo mkdir -p /etc/systemd/system/clamav-daemon.service.d
sudo cp systemd/clamav-daemon-override.conf /etc/systemd/system/clamav-daemon.service.d/override.conf

sudo systemctl daemon-reload
sudo systemctl restart clamav-daemon
sudo systemctl enable --now clamav-weekly-scan.timer
```

**4. Check it.**

```bash
systemctl list-timers clamav-weekly-scan.timer
python3 /opt/clamwatch/clamwatch.py --dry-run     # prints what it would send
python3 /opt/clamwatch/clamwatch.py --test        # sends a real test email and push
```

For notifications, install the ntfy app on your phone and subscribe to the topic you put in the config. On the public ntfy.sh server the topic name is the only thing protecting your alerts, so make it long and random.

## Notes on scanning a Proxmox host

A few things I ran into while getting the scan to cover the right files in a reasonable time.

**What a scan of `/` actually sees.** VM disks on ZFS are zvols: block devices with no mountpoint, so a recursive file scan never reaches them. LXC containers are different. Their root filesystems are ordinary datasets mounted under the pool (for example `/rpool/data/subvol-103-disk-0`), so scanning `/` walks straight into them. I wanted that, because container contents and the Nextcloud data directory are the places malware is realistically going to land. If you don't want it, add exclusions.

**Exclusions have to match nested paths.** My first exclusions were anchored to the root (`^/proc` and friends). A running container has its own `/proc` and `/sys` inside its rootfs mount, and those weren't excluded, which produced a stream of `fmap_readpage: pread fail` warnings. The patterns in `config/clamd-excludes.conf` match the directory name anywhere in the path.

**Single-threaded `clamscan` was the bottleneck.** On this box `clamscan` sat at about one core with the rest of the machine idle and 0% iowait, reading roughly 8 MB/s. That's CPU-bound, not disk-bound. Switching to `clamdscan --multiscan` against the running daemon spreads the work across cores and keeps the signature database loaded in memory.

**Priority goes on the daemon.** With `clamdscan` the scanning happens inside `clamd`, so `Nice=` on the scan service does nothing. The override in `systemd/clamav-daemon-override.conf` is what keeps a long scan from starving the VMs.

**Size limits mean some files are skipped.** The stock `clamd.conf` here has `MaxFileSize 25M`, so anything bigger (large ISOs, video uploads) is never scanned. Raise it if you care about those files and can afford the extra time.

## Tests

```bash
python3 -m unittest discover tests
```

The tests cover log parsing and the clean/infected/failed decision using the sample logs in `tests/fixtures`, including a path that contains a colon and the case where systemd reports exit status 1 but the log looks clean. For an end-to-end check, drop an [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) somewhere in the scan path and run the service by hand.

## What's missing

- The parser is written against `clamdscan`'s summary format. Other ClamAV versions might word things differently. The fields beyond the infected count and the `SCAN SUMMARY` header are optional on purpose.
- The first version was meant to be plain code only. A later idea is to hand the parsed result to a small local model (Qwen through Ollama) to write a plainer summary and flag things like a sudden drop in files scanned. The decision to alert would stay in ordinary code, so a model getting it wrong could never suppress a real alert. I haven't built that yet.
- I originally planned SMS through Twilio, but paying for a number to send a text that should almost never fire didn't make sense, so it uses ntfy.

## License

MIT
