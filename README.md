# Threat Hunt: PHP2Shell — Webshell, a Failed Evasion, and an Implant Older Than It Looked

**Portfolio project.** Reconstructed an unauthenticated web-server compromise from raw Azure Log Analytics
telemetry, established that the attacker's attempt to switch off monitoring failed, and found that the
persistence they appeared to install at 14:16 had in fact been running since 04:36 that morning.

`Nmap scan → session.upload_progress exploit → webshell driven by a custom header → discovery as www-data → wp_users and wp-config theft → failed monitoring shutdown → /dev/shm cron implant → ransom note`

**Analyst:** Kekoa Giron
**Scenario:** Operation PHP2Shell, Hartwell Medical Group — a simulated healthcare practice running WordPress
**Range:** Log(N) Pacific cyber range
**Host in scope:** `debian13` (192.168.1.120)
**Time window:** 23 October 2026, 04:00 – 16:00 UTC
**Tooling:** Azure Log Analytics / Microsoft Sentinel (KQL), workspace `LAW-HuntPractice`, MITRE ATT&CK
**Telemetry:** 6 custom tables — Apache access and error, enriched HTTP, Sysmon, Linux audit, auth

> **Evidence standard:** every finding uses the same three beats — **State** what happened, **Show** the table,
> timestamp and value it came from, **Interpret** what it means and how sure I am. Confidence is High, Moderate
> or Not established. Where the logs do not record something, the gap is stated and not filled.

## Navigation

- **Start here:** [Key findings](#key-findings) · [The four findings that matter most](#the-four-findings-that-matter-most) · [Skills demonstrated](#skills-demonstrated)
- **The case:** [Executive summary](#executive-summary) · [Attack timeline](#attack-timeline) · [Full investigation](#full-investigation) — all nine findings
- **The reasoning:** [Analyst pivot](#analyst-pivot-one-intrusion-or-two) · [Alternative explanations tested and rejected](#alternative-explanations-tested-and-rejected) · [Lessons learned](#lessons-learned)
- **The output:** [Limitations](#limitations) · [Recommendations](#recommendations) · [MITRE ATT&CK mapping](#mitre-attck-mapping) · [Open questions](#open-questions) · [Evidence sources](#evidence-sources) · [Appendix: key queries](#appendix-key-queries)

## Key findings

| | |
|---|---|
| **Initial access** | PHP `session.upload_progress`, exploited without logging in |
| **Attacker source** | `192.168.1.100` — a **private** address, so an internal host, not an external one |
| **Webshell** | `/var/www/html/health-check.php`, commanded through an `X-HMG-Debug` header |
| **Data taken** | WordPress `wp_users` (names, emails, password hashes), the database login and the WordPress secret keys |
| **Monitoring disabled?** | **No.** Sysmon and auditd logged continuously straight through the attempt |
| **Files encrypted?** | **Not established.** A ransom note was written. No encryption activity appears anywhere in the data |
| **Persistence installed** | ~04:36, not 14:16 — the later copy was a reinstall after a root cleanup |

## The four findings that matter most

**1. The evasion failed, and the logs are the proof.**
At 14:13:55 the attacker ran `auditctl -D`, then `systemctl stop sysmon` and `systemctl stop SplunkForwarder`.
Sysmon recorded **45 to 286 events in every single minute** from 14:12 to 14:24; audit recorded 9 to 210 per
minute, including 56 during the minute of the attempt itself. The three log-reading requests that followed each
returned **196 bytes** — the smallest repeated response size on the server, consistent with empty output — and
the last command returned HTTP 500. The likely reason is that `www-data` holds no root rights, but no denial
message was captured, so the cause is labelled inferred, not proven.
→ [Finding 6](#f6-attempt-to-disable-monitoring-failed)

**2. There were two cycles, and the second one is a rebuild.**
A `root` process at 13:52 deleted `health-check.php`, `NOTICE.txt` and the `www-data` crontab. Audit records
both file deletions. Everything the 14:01–14:19 session creates, it is re-creating. That reframes the whole
timeline: the implant was not installed at 14:16, it was *reinstalled* — audit shows `cp /tmp/.update
/dev/shm/.cache-helper` at **04:36:21** and the cron job executing at 04:45, 04:50 and 04:55.
→ [Analyst pivot](#analyst-pivot-one-intrusion-or-two) · [Finding 7](#f7-persistence-through-cron-and-a-hidden-implant)

**3. A four-hour clock offset, found by matching milliseconds.**
The Apache error log stamps the same events four hours earlier than the access log. I established it by pairing
events to the millisecond — a session warning at 09:53:35.077 against a POST at 13:53:35.073 — and corrected
the error log by +4 h. Because that correction is inferred rather than documented, every error-log time in this
report is treated as approximate to the second.
→ [Limitations](#limitations) · [Finding 2](#f2-initial-access-through-sessionupload_progress)

**4. The ransom note is a claim, not an outcome.**
`NOTICE.txt` demands 15 BTC and asserts RSA-4096 encryption of every file. Nothing in the commands reviewed
shows encryption, and a FileCreate query returned no rows for the window. The note is reported as a written
file — which is established — and the encryption as unverified. Same discipline applied to lateral movement:
no evidence of it, and these data could not have proved its absence either way.
→ [Finding 8](#f8-ransom-note-and-encryption-claim) · [Finding 9](#f9-lateral-movement-not-evidenced)

## Skills demonstrated

**Querying and data work** — KQL across six custom tables in Azure Log Analytics · cross-table correlation over
two clocks four hours apart · `make-series` with zero-fill to prove logging continuity rather than assert it ·
response-size analysis to infer command output when stdout was never captured

**Telemetry** — Apache access and error logs · enriched HTTP with decoded headers · Sysmon process and network
events · Linux audit (`auditd`) records and audit keys · auth log, including recognising that its coverage
starts after the attack and therefore proves nothing

**Analysis** — layered-encoding decode (ROT13 then base64) · separating attacker activity from administrator
and system activity sharing the same table · distinguishing a failed technique from a successful one ·
confidence labels per finding · alternative explanations tested and rejected · open questions kept open

**Adversary tradecraft** — unauthenticated exploitation of a PHP handler · webshell with a covert header
channel · credential theft from configuration and database · defense-evasion attempt against audit, Sysmon and
a log forwarder · cron persistence from RAM-backed `/dev/shm` · masquerading an implant as `/usr/bin/sleep`

## Executive summary

An attacker at `192.168.1.100` scanned the Hartwell WordPress server, exploited PHP's `session.upload_progress`
handler without logging in, and dropped a webshell named `health-check.php`. Over about **18 minutes** (14:01 to
14:19) they ran commands as `www-data`, took the database credentials and the WordPress user table, tried and
failed to switch off the monitoring tools, installed a cron job for a hidden implant, and left a ransom note.

**There was an earlier cycle.** The same activity ran from about 04:36 and was cleaned up by a `root` process
at 13:52, before the observed session began. The 14:01 session is the second pass, and the only one with fully
decoded commands, so the narrative centres on it — but the implant's true install time belongs to the first.

**What was exposed.** In the commands reviewed: WordPress staff and administrator account names, email
addresses and password hashes, the database login, and the WordPress secret keys. Only the `wp_users` table was
queried. Any patient-facing data held in the same WordPress database is at risk but was not observed being
read. The ransom note claims every file was encrypted; no sign of encryption appears in the data, so that is a
claim, not an established outcome.

**What did not happen, as far as the evidence shows.** The monitoring tools were not stopped, and there is no
sign the attacker left `debian13`.

**Priority actions.** Rebuild the server from a known-good image after capturing memory, rotate every
credential the attacker could have read, and investigate `192.168.1.100` as a compromised or hostile internal
host. Full list in [Recommendations](#recommendations).

## Attack timeline

All times UTC (`OriginalTime`). Error-log times are corrected by +4 h — see [Limitations](#limitations).

| Time | Event | Source |
|---|---|---|
| 04:04:26 | First request from `192.168.1.100` (`curl/8.5.0`) | Apache |
| 04:32 – 13:52 | 93 requests carrying the Nmap Scripting Engine user agent | Apache |
| **04:36:21** | **`cp /tmp/.update /dev/shm/.cache-helper` — the implant's real install** | Audit |
| 04:45:01 onward | `.cache-helper` executed as `www-data` every 5 minutes | Audit |
| 12:13:04 | `debian` (uid 1000) runs `sudo cat /var/www/html/health-check.php` | Sysmon |
| 12:18 – 12:19 | `python-requests` probes; first session warnings | Apache, Error |
| 12:25 – 13:49 | Apparent host reboot — audit serials restart, PIDs drop ~256,000 → ~1,380 | Audit, Sysmon |
| 13:49 – 13:52 | `root` lists then deletes `health-check.php`, `NOTICE.txt` and the `www-data` crontab | Sysmon, Audit |
| 13:53 – 13:57 | Multipart POSTs to `/` and `/index.php`; boundary `----0x4148php2shell` | HTTP enriched |
| 14:01:23 | First webshell command (`id`), then `whoami`, `uname -a`, `hostname` | HTTP enriched |
| 14:02:28 | `ss -tlnp` | HTTP enriched, Sysmon |
| 14:08:11 – 14:09:16 | `grep DB_` and `grep -i AUTH` on `wp-config.php`; two `wp_users` queries | Sysmon |
| 14:12:49 – 14:13:21 | `ip addr show`, `ip neigh`, `cat /etc/resolv.conf`, `systemctl list-units` | Sysmon |
| **14:13:55 – 14:14:14** | **`auditctl -D`, `systemctl stop sysmon`, `systemctl stop SplunkForwarder` — all fail** | Sysmon |
| 14:14:39 | `base64 wp-config.php` | Sysmon |
| 14:15:15 | `SELECT * FROM wp_users` piped to `base64` — 1,240-byte response | Sysmon, Apache |
| 14:15:49 – 14:16:00 | `cp /usr/bin/sleep /dev/shm/.cache-helper`; crontab `*/5 * * * * /dev/shm/.cache-helper 300` | Sysmon |
| 14:16:23 | `NOTICE.txt` written (ransom note) | HTTP enriched |
| 14:18:52 – 14:19:26 | Attacker reads Apache, Sysmon and audit logs — 196-byte responses, then HTTP 500 | Sysmon, Apache |

## Full investigation

**Attack chain:** scan (F1) → exploit (F2) → webshell (F3) → discovery (F4) → credential theft and
exfiltration (F5) → failed evasion (F6) → persistence (F7) → ransom note (F8). F9 records what was not found.

### F1. Scanning from 192.168.1.100
- **State:** One host scanned the site with Nmap before the attack.
- **Show:** `HartwellApache_CL`, `192.168.1.100`: 1,419 requests, 102 distinct URIs, 40 client errors, first
  seen 04:04:26. User agents include `Mozilla/5.0 (compatible; Nmap Scripting Engine; ...)` (93 requests,
  04:32:44 to 13:52:17), `curl/8.5.0`, and browser and Googlebot strings.
- **Interpret:** The Nmap user agent is a default tool signature and is the clearest evidence of scanning. The
  browser and bot strings suggest an attempt to blend in. `192.168.1.100` is a private address, so in a real
  network it would be an internal host, not an external one. *Confidence: High.*

### F2. Initial access through `session.upload_progress`
- **State:** The attacker exploited PHP session upload-progress handling to run code unauthenticated.
- **Show:** `HartwellApacheError_CL` repeats `PHP Request Startup: Session ID is too long or contains illegal
  characters` in bursts of 6 to 21 per worker. `HartwellHTTPEnriched_CL` shows multipart POSTs from
  `192.168.1.100` to `/` and `/index.php` between 13:53 and 13:57, including a hand-set boundary
  `----0x4148php2shell`. The only other POST carrying a content type is a normal form submission.
- **Interpret:** Multipart POSTs with malformed session IDs fit the upload-progress path, which runs before any
  WordPress code. The CVE numbers come from the hunt briefing, not from anything in the logs.
  *Confidence: High for the technique, Moderate for the specific CVE mapping.*

### F3. Webshell and hidden command channel
- **State:** `health-check.php` was placed in the web root and driven by a custom HTTP header.
- **Show:** `HartwellHTTPEnriched_CL`: GET requests to `/health-check.php` carrying `X-HMG-Debug`, for example
  `ZmxmZ3J6KCJ2cSIpOw==`, decoded in `x_hmg_debug_decoded` as `system("id");`. Base64 decoding alone gives
  `flfgrz("vq");`; ROT13 of that is `system("id");`.
- **Interpret:** The encoding is ROT13 first, then base64. It exists to hide command strings from simple
  inspection, not to protect secrets. The header never appears in the Apache access log, so only the enriched
  log reveals it. The Firefox user agent on these requests makes them look like browsing. *Confidence: High.*

### F4. Execution context and discovery
- **State:** Every webshell command ran as `www-data` with Apache as parent, and the attacker profiled the host
  and network.
- **Show:** `HartwellSysmon_CL`: user `www-data`, parent `/usr/sbin/apache2`, via `sh -c --`. Commands: `id`,
  `whoami`, `uname -a`, `hostname`; `ip addr show`, `ip neigh`, `ss -tlnp`; `systemctl list-units
  --type=service --state=running`.
- **Interpret:** Interfaces, neighbours and listening services were enumerated. The `root` and `debian`
  commands in the same table — including `wp-cron` curl calls and log reviews — are a separate actor or system
  activity, not the attacker. *Confidence: High.*

### F5. Credential theft and exfiltration
- **State:** The attacker read the WordPress config, queried user accounts, and returned the data in HTTP
  responses.
- **Show:** `grep DB_` and `grep -i AUTH` on `/var/www/html/wp-config.php` (14:08); `SELECT
  user_login,user_email,user_registered FROM wp_users` (14:09:06); `SELECT user_login,user_pass FROM wp_users`
  (14:09:16); `base64 wp-config.php` (14:14:39); `SELECT * FROM wp_users | base64` (14:15:15). The database
  password appears in cleartext in the command lines — redacted throughout this report.
- **Interpret:** The attacker obtained the database login, secret keys, account names, emails and password
  hashes. Base64 makes the output safe to return in the webshell's HTTP response. No `curl`, `wget`, `scp` or
  `nc` command was seen, so the response body is the likely exfiltration path. `HartwellApache_CL` supports
  this for the user table: the 14:15:15 request returned **1,240 bytes**, against 196 bytes, the smallest
  repeated response size. The 14:14:39 `wp-config.php` request has no matching Apache row, so I could not
  confirm that file's contents left in a response. *Confidence: High for access and for the user table being
  returned; Not confirmed for the `wp-config.php` contents.*

### F6. Attempt to disable monitoring (failed)
- **State:** The attacker tried to stop the monitoring tools and did not succeed.
- **Show:** `auditctl -D` (14:13:55), `systemctl stop sysmon` (14:14:01), `systemctl stop SplunkForwarder`
  (14:14:07), then `systemctl is-active sysmon auditd SplunkForwarder` (14:14:14). Sysmon recorded 45 to 286
  events in every minute from 14:12 to 14:24. Audit recorded 9 to 210 events in every minute from 14:12 to
  14:19, including 56 at 14:14. The three log-reading requests at 14:18:52 to 14:18:58 each returned 196 bytes
  in Apache, consistent with empty output, and the final command at 14:19:26 returned HTTP 500. The tamper
  attempts themselves have no Apache rows, so their error output was not captured.
- **Interpret:** Sysmon and auditd kept logging, so they were not stopped. The likely reason is that `www-data`
  has no root or sudo rights, but no denial message was captured, so that reason is inferred. The Splunk
  forwarder's status is not evidenced either way. *Confidence: High for continuity, Moderate for the cause.*

### F7. Persistence through cron and a hidden implant
- **State:** A cron job runs a hidden binary in memory-backed storage every five minutes.
- **Show:** `cp /usr/bin/sleep /dev/shm/.cache-helper` (14:15:49) and the line `*/5 * * * *
  /dev/shm/.cache-helper 300` (14:16:00). `HartwellAudit_CL` shows `/bin/sh -c /dev/shm/.cache-helper` run as
  UID 33 at 04:45:01, 04:50:01 and 04:55:01 under audit key `php_worker_exec`, and an earlier copy `cp
  /tmp/.update /dev/shm/.cache-helper` at 04:36:21.
- **Interpret:** `/dev/shm` is RAM-backed, so the file leaves no disk artifact and disappears on reboot. The
  binary is a copy of `sleep`, so its hash should match the legitimate binary — I did not check the Sysmon
  `Hashes` field — and the path and process name are the tell. The 04:36 and 04:45 audit records predate the
  14:16 install. `root` deleted the `www-data` crontab at 13:52 (`crontab -u www-data -r`), so the 14:16 line
  is a reinstall. The `rm` at 13:52 did not target `/dev/shm/.cache-helper`, and the apparent reboot before
  then would have cleared `/dev/shm`, so the 14:15:49 copy most likely re-created the file.
  **Original installation: about 04:36, copied from `/tmp/.update`.** *Confidence: High for the mechanism,
  Moderate for the earlier install.*

### F8. Ransom note and encryption claim
- **State:** The attacker wrote `NOTICE.txt` claiming RSA-4096 encryption and demanding 15 BTC.
- **Show:** `file_put_contents("/var/www/html/NOTICE.txt", ...)` at 14:16:23 in `HartwellHTTPEnriched_CL`, with
  a contact address and reference ID (see [Indicators](#mitre-attck-mapping)).
- **Interpret:** The logs show a text file being written and no encryption activity in the commands reviewed.
  `NOTICE.txt` already existed at 13:52, when audit records its deletion, so the 14:16 write re-created it. My
  FileCreate query returned no rows for the window, so file-level impact is limited by the available telemetry.
  The encryption claim is unverified, and I would treat it as a threat until the file system is checked
  directly. *Confidence: Not established for encryption; High that the note was written.*

### F9. Lateral movement not evidenced
- **State:** No evidence that the attacker reached another host.
- **Show:** No `ssh`, `scp`, `rsync`, `nc` or scanner commands from `www-data`. Discovery commands read local
  state only. All attacker traffic is inbound HTTP from `192.168.1.100`. `.cache-helper` made Sysmon network
  connections at 05:25:01 and 12:19 to 12:25, but Sysmon records no destination, and the audit log has no
  `connect` records to decode — that query returned nothing.
- **Interpret:** There is no sign of movement, and these data cannot prove there was none. The auth log begins
  at 15:06, after the attack, so it adds nothing on SSH use during the session. The `.cache-helper` connections
  need a destination before they can be ruled in or out. *Confidence: Moderate.*

## Analyst pivot: one intrusion or two

The first pass through this data read as a single intrusion starting at 14:01. Three things broke that reading.

**A root process deleted the attacker's files before the session I was watching began.** At 13:49 `root` lists
the `www-data` crontab, the implant, `health-check.php` and `NOTICE.txt`. At 13:52 it deletes both files and
runs `crontab -u www-data -r`. Audit records both deletions, with the files owned by `www-data`. So every
artifact the 14:01 session creates, it is *re-creating*.

**The audit log already had the implant running, nine hours earlier.** `cp /tmp/.update
/dev/shm/.cache-helper` at 04:36:21, then execution as UID 33 at 04:45:01, 04:50:01 and 04:55:01 under the
`php_worker_exec` key. If I had reported the 14:16 crontab line as the install, the dwell time would have been
wrong by about nine and a half hours, and `/tmp/.update` — the actual seed file — would never have been named.

**The host appears to have rebooted in between.** Audit serials reach `:2087` at 04:55 and are `:100` and
`:101` at 13:52. Sysmon PIDs at 12:25 are around 256,000; audit PIDs at 13:52 are around 1,380. Neither is a
reboot record — no log in scope holds one — but two independent counters restarting is hard to explain any
other way, and a reboot would have cleared `/dev/shm`, which is why the 14:15:49 copy was needed at all.

What I did **not** resolve: what started the root cleanup. The audit record shows `uid=0` with `auid` unset, no
session and no terminal, so it was not run from a login session or via `sudo` from a user's login, which would
carry that user's `auid`. It came from a service, script or other automation running as root. The auth table
starts at 15:06, Syslog has no entries in the window, and Sysmon shows no parent process. It stays an
[open question](#open-questions).

## Limitations

- **Clock offset in the error log.** Apache error times run exactly four hours behind access times for the same
  events (warning at 09:53:35.077 against a POST at 13:53:35.073; warning at 08:18:05 against the first
  `python-requests` probe at 12:18:05). I corrected by +4 h. That correction is inferred from millisecond
  matches, not documented, so error-log times are approximate to the second.
- **No destination field in Sysmon.** Network events show that a connection happened, not where it went. This
  is what prevents resolving the `.cache-helper` connections.
- **The auth log starts too late.** `HartwellAuth_CL` holds events only from 15:06:48, after the attack
  session. It cannot show who ran the `sudo` commands at 12:13 and 13:52, and says nothing about SSH during
  the session.
- **Server-generated traffic skews volume ranking.** The highest request count belongs to `192.168.1.120`
  itself — WordPress calling its own cron. Filter it out before ranking sources, or the server looks like the
  attacker.
- **No stdout.** Command output was never captured, so response size is a proxy for it, not a record of it.
- **FileCreate returned no rows**, so file-level impact — including the encryption claim — cannot be assessed
  from this dataset.

## Recommendations

Each is paired with what remains true if it is not done.

| # | Action | If it is not done |
|---|---|---|
| 1 | Capture memory and `/dev/shm`, then rebuild `debian13` from a known-good image. Do not clean in place. | The cron job keeps running `.cache-helper` every five minutes, and other persistence may exist that this data does not show. |
| 2 | Patch PHP and set `session.upload_progress.enabled=0`. | The same unauthenticated exploit works again and needs no credentials. |
| 3 | Rotate the database password and WordPress secret keys, and force password resets on every `wp_users` account. | The stolen hashes crack offline with no lockout and no alert, and the secret keys allow forged logins. |
| 4 | Investigate `192.168.1.100` and where it sits on the network. | A compromised or hostile internal host stays in place and can attack other systems. |
| 5 | Verify exfiltration (Apache `ResponseSize` for the 14:14–14:15 requests) and file integrity. | The real data loss and the ransom claim stay unknown, so notification and recovery decisions are guesses. |
| 6 | Set `disable_functions` for `system`, `exec` and `shell_exec` in PHP, and run Apache under tighter controls. | A future webshell gets the same command execution. |
| 7 | Add detections for `apache2` spawning shells, execution from `/dev/shm`, `systemctl stop` of security services, and log custom request headers at a WAF or proxy. | The header-based channel stays invisible in standard access logs. |
| 8 | Log error and access timestamps in UTC. | Responders spend time reconciling a four-hour offset during an incident. |

## Alternative explanations tested and rejected

| Alternative | Outcome |
|---|---|
| The busiest IP, `192.168.1.120`, is the attacker | **Rejected.** It is the server itself, and its user agent is WordPress calling its own address. |
| Scanner noise (masscan, zgrab, Expanse) caused the compromise | **Rejected.** Those strings appear on loopback and the server's own address, with no link to the exploit. |
| This is normal administrator activity | **Rejected for the `www-data` commands:** parent Apache, header-triggered, and discovery plus credential access. The `debian` and `root` log reviews are treated as a separate actor. |
| Monitoring was disabled | **Rejected.** Sysmon and audit are continuous straight through the attempt. |
| Data was encrypted | **Not established.** A note was written. No encryption activity was seen. |
| The attacker moved to other hosts | **Not established.** No supporting commands or connections, and these data could not prove absence. |
| The implant was installed at 14:16 | **Rejected.** Audit shows copying at 04:36 and execution from 04:45. |
| `192.168.1.100` is an external attacker | **Not established.** It is a private address and may be an internal host. |

## Lessons learned

- **Check what the top talker actually is.** The highest-volume source was the server calling itself. Ranking
  by request count without filtering would have pointed the whole hunt at the victim.
- **Prove continuity, don't assume it.** A zero-filled `make-series` per minute is what turns "they tried to
  stop logging" into "they tried and it kept running" — and the difference changes the severity.
- **A deletion is a timeline boundary.** Once the 13:52 root cleanup was visible, every later artifact had to
  be re-read as a reinstall rather than an install.
- **Compare clocks before quoting times.** Two tables four hours apart, reconciled only by matching
  milliseconds across them.
- **When output was never logged, size is the next best thing.** 196 bytes repeated across the log-reading
  commands said "empty" more clearly than any other field available.
- **Name what starts a process you cannot explain.** The root cleanup has no parent, no session and no
  terminal; saying so is more useful than picking a plausible culprit.

## MITRE ATT&CK mapping

| Stage | Technique | ID |
|---|---|---|
| Reconnaissance | Active Scanning: Vulnerability Scanning | `T1595.002` |
| Initial access | Exploit Public-Facing Application | `T1190` |
| Persistence | Server Software Component: Web Shell | `T1505.003` |
| Execution | Command and Scripting Interpreter: Unix Shell | `T1059.004` |
| Defense evasion | Obfuscated Files or Information | `T1027` |
| Discovery | System Network Configuration Discovery | `T1016` |
| Discovery | Software Discovery: Security Software Discovery | `T1518.001` |
| Credential access | Credentials from Password Stores | `T1555` |
| Defense evasion | Impair Defenses: Disable or Modify Tools | `T1562.001` |
| Persistence | Scheduled Task/Job: Cron | `T1053.003` |
| Defense evasion | Masquerading: Match Legitimate Name or Location | `T1036.005` |
| Exfiltration | Exfiltration Over C2 Channel | `T1041` |

**Indicators**

| Type | Value |
|---|---|
| Source IP | `192.168.1.100` |
| User agent | `Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)` |
| Files | `/var/www/html/health-check.php`, `/var/www/html/NOTICE.txt` |
| Files | `/dev/shm/.cache-helper` (copy of `/usr/bin/sleep`), `/tmp/.update` |
| Header | `X-HMG-Debug` (ROT13 then base64) |
| Multipart boundary | `----0x4148php2shell` |
| Cron | `*/5 * * * * /dev/shm/.cache-helper 300` (user `www-data`) |
| Audit key | `php_worker_exec` |
| Ransom note | contact address, reference `HMG-2026-4891`, and a BTC address — all fictional, from the exercise |

## Open questions

1. **What was `/tmp/.update`?** Audit shows it copied to `.cache-helper` at 04:36:21, starting the first cycle.
   Its contents and origin are unknown.
2. **Where did `.cache-helper` connect?** Sysmon records the connections (05:25 and 12:19–12:25) with no
   destination, and the audit log holds no `connect` records, so the destination cannot be recovered here.
3. **Did the `wp-config.php` contents leave in a response?** The 14:14:39 request has no Apache row. The user
   table is supported by the 1,240-byte response at 14:15:15.
4. **What is `192.168.1.100`?** A private address, labelled external in the hunt materials.
5. **Were any files encrypted?** The only evidence is the ransom note's claim.
6. **What ran the root cleanup at 13:52?** `uid=0`, `auid` unset, no session, no terminal — so not a login
   session and not `sudo` from a user's login. Nothing in scope names what started it.
7. **Did the Splunk forwarder keep running?** Sysmon and auditd continuity is shown. The forwarder's is not.
8. **Why did the host appear to reboot?** Audit serials and process IDs both restart between 12:25 and 13:49.
   No log in scope records the reboot or its cause.

## Evidence sources

| Table | Used for |
|---|---|
| `HartwellApache_CL` | Scanner identification, exploit requests, response sizes |
| `HartwellApacheError_CL` | PHP session warnings; the four-hour clock offset |
| `HartwellHTTPEnriched_CL` | Webshell header and decoded commands, ransom-note write |
| `HartwellSysmon_CL` | Process creation, network events, monitoring continuity |
| `HartwellAudit_CL` | Implant execution history, file deletions, the 04:36 install |
| `HartwellAuth_CL` | Checked for sudo and SSH activity; coverage begins 15:06:48, after the attack |

The CVE identifiers for the initial-access technique come from the hunt briefing, not from the telemetry, and
are labelled as such in [Finding 2](#f2-initial-access-through-sessionupload_progress).

## Appendix: key queries

The decisive query for each finding. The database password string is redacted throughout.

```kql
// Scanner: external sources by volume (filter out the server itself)
HartwellApache_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where SourceIP !in ("192.168.1.50", "192.168.1.80", "192.168.1.120")
| extend Status = toint(StatusCode)
| summarize Requests = count(), DistinctURIs = dcount(URI), Errors4xx = countif(Status between (400 .. 499)),
    UserAgents = make_set(UserAgent, 5), First = min(OriginalTime), Last = max(OriginalTime) by SourceIP
| order by Requests desc
```

```kql
// Scanner user agents by source
HartwellApache_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where UserAgent has_any ("nmap", "nikto", "wpscan", "sqlmap", "gobuster", "masscan", "zgrab", "nuclei", "ffuf")
| summarize Requests = count(), First = min(OriginalTime), Last = max(OriginalTime) by SourceIP, UserAgent
| order by First asc
```

```kql
// PHP session warnings — the exploit's fingerprint in the error log
HartwellApacheError_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where Message has "session" or Module has "session"
| summarize Count = count(), First = min(OriginalTime), Last = max(OriginalTime), Sample = take_any(Message) by Level, Module
| order by First asc
```

```kql
// Exploit delivery: method and content type
HartwellHTTPEnriched_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where id_orig_h == "192.168.1.100"
| summarize Requests = count(), First = min(OriginalTime), Last = max(OriginalTime), SampleURI = take_any(uri) by method, content_type
| order by Requests desc
```

```kql
// Webshell commands, decoded from the X-HMG-Debug header
HartwellHTTPEnriched_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where id_orig_h == "192.168.1.100" and uri has "health-check"
| where isnotempty(x_hmg_debug_decoded)
| project OriginalTime, x_hmg_debug_decoded
| order by OriginalTime asc
```

```kql
// Process activity as www-data via Apache — separates the attacker from root and debian
HartwellSysmon_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where RuleName has "ProcessCreate" and User == "www-data" and ParentImage has "apache2"
| project OriginalTime, User, Image, CommandLine, ParentImage
| order by OriginalTime asc
```

```kql
// Monitoring continuity, zero-filled per minute — this is what proves the evasion failed
union (HartwellSysmon_CL | extend T = "sysmon"), (HartwellAudit_CL | extend T = "audit")
| where OriginalTime between (datetime(2026-10-23T14:05:00Z) .. datetime(2026-10-23T14:25:00Z))
| make-series Events = count() default = 0 on OriginalTime from datetime(2026-10-23T14:05:00Z) to datetime(2026-10-23T14:25:00Z) step 1m by T
| mv-expand OriginalTime to typeof(datetime), Events to typeof(long)
| order by T asc, OriginalTime asc
```

```kql
// Implant: network events (no destination recorded) and audit execution history
HartwellSysmon_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where RuleName has "NetworkConnect" and Image has ".cache-helper"
| order by OriginalTime asc
```

```kql
// The query that moved the install time from 14:16 back to 04:36
HartwellAudit_CL
| where OriginalTime between (datetime(2026-10-23T04:00:00Z) .. datetime(2026-10-23T16:00:00Z))
| where RawLine has "cache-helper"
| project OriginalTime, AuditType, RawLine
| order by OriginalTime asc
```

---

*Conducted in a simulated healthcare environment on the Log(N) Pacific cyber range (Operation PHP2Shell —
Hartwell Medical Group). All hosts, addresses, accounts, credentials and contact details are fictional. No
production system and no real patient information was involved.*
