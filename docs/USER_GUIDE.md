# User guide

## Modes

The top bar shows **Demo** / **Live**. Every page, export and report shows which data it uses (a "Demo data" or "Live" badge).

* **Demo Mode**: a simulated 22-device company network. The demo story (an unknown Raspberry Pi that scans, hits the honeypot, beacons to a C2 domain and spoofs the gateway; a SYN flood on the web server; DNS tunnelling from a developer PC; a tampered web root) was replayed through the *real* detectors and correlation engine. A simulator keeps feeding synthetic packets, and *Live traffic → Inject a scenario* triggers detections on demand.
* **Live Mode**: your authorized network. Scans, audits, FIM paths, honeypot and IoC storage only work here, and only within the allowlist.

Only admins can switch modes. Switching never deletes anything.

## Pages

**Overview**: assets by status, active alerts (24 h sparkline), global risk score with its factors, live throughput, the topology, recent events, traffic with AI-flagged windows, module health, network posture and quick actions.

**Network universe**: the 3D map. Drag to rotate, scroll to zoom, click a device for IP/MAC, services, risk factors and alerts. *Show connections* highlights the selected device's links. Filter by device type or status, toggle labels and suspicious highlighting, switch to 2D, go full screen, or *Refresh from backend*. Colours: green normal, orange suspicious, red critical, grey unknown/offline.

**Asset discovery**: run host discovery (ICMP, TCP liveness, ARP) or port scans (TCP connect / UDP probes) against allowlisted targets, and watch progress live. The inventory supports search, filters, sorting and CSV export. Open an asset to label it, mark it authorized, and see services with banners, risk factors, alerts and device history.

**Security audits**: headers, TLS, safe sensitive-path exposure, offline SSH password robustness, lab firewall filtering. Each audit shows a score, a grade, findings with severity and remediation, and technical details. Export as CSV or PDF.

**Live traffic**: packets/s and bytes/s in real time, protocol mix, SYN-flood and port-scan events, passive DNS (with reasons for suspicious queries), the ARP table and spoofing events, and the syslog stream. In Demo Mode you can inject scenarios. In Live Mode it shows capture status and OS requirements.

**AI detection**: active model metrics (precision, recall, F1, ROC/PR AUC, false-positive rate, confusion matrix, per-profile detection), the dataset card and its caveat, train-and-evaluate, the model registry, predictions with per-feature explanations, and a form to score your own window.

**Incidents**: the incident list (filter by severity, status, date, text), plus details for the selected incident. Details include the correlated timeline (each event with its module, kill-chain stage and *why it was correlated*), related assets and recommended actions. You can also change status, assign, add notes or evidence references, and export a timeline PDF. *Uncorrelated alerts* lists isolated signals, which you can acknowledge.

**File integrity**: add a directory (within allowed roots), view hashes and status per file, check now, accept changes (re-baseline), and review the event history.

**Honeypot lab**: start/stop the decoys (admin, Live), see sessions, sources, most frequent inputs, and full transcripts.

**IoC intelligence**: paste logs and preview the extracted indicators, or extract and store them (Live). Indicators are marked *Verified* only when a reputation source returned a verdict.

**Secure channel**: the server key fingerprint to pin in the sensor, sensor sessions, and an end-to-end encrypted analyst room (agree on a passphrase out of band).

**Reports**: executive / assets / audits / threats / incident / risk PDFs, raw CSV exports, and the report history.

**Settings**: scope, environment, theme, demo reseed, users and roles (admin), and the audit log.

## Assistant

Click **Assistant** in the top bar. It answers from platform data only and returns references (click to open) and an uncertainty note. It never runs actions. Examples:

* What should I investigate first?
* Why is 10.10.3.40 suspicious?
* What caused INC-2026-0003?
* Which assets have the highest risk?
* Summarize the latest network anomalies.
* Explain the latest security audit.

With `LLM_PROVIDER=anthropic` and a key, an LLM rephrases the same retrieved facts and is told not to add findings. If the call fails, you get the grounded rule-based answer.

## Keyboard

`Ctrl/⌘ + K` global search (assets, incidents, alerts, indicators) · `Esc` exits full-screen topology · every table row is reachable with `Tab` and opens with `Enter`.
