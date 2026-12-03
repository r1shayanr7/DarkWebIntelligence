Check out the demo video here

[https://drive.google.com/file/d/1DKPG52L7gVIw5tODfKzeCCiNL7nDWGi-/view?usp=sharing]

1. Architecture Overview
The MVP is built as a unified platform combining a Honeypot Management System with a Dark Web Intelligence Orchestrator. It follows a modular, event driven architecture:

Frontend (Dashboard): A lightweight HTML/CSS/JS interface that uses WebSockets for instant real-time push updates (alerts, live attacks) and an HTTP REST fallback (polling) to ensure resilience.

Backend (FastAPI): A high-performance Python asynchronous web server that handles API requests, manages the WebSocket connections, and runs background tasks.

Network Honeypots: Uses Python's asyncio.start_server to bind to specific TCP ports, instantly capturing and logging the real IP addresses of any entity that connects.

Intelligence Engine: A continuous background loop that fetches real-time threat data from HoneyDB, AlienVault OTX, and AbuseIPDB, correlates the data, and pushes alerts to the frontend.

Orchestration Engine: Executes real kernel-level firewall commands (iptables/ipset in Linux/Docker, netsh in Windows) in a non-blocking thread to block malicious IPs.

2. Workflow
Deployment: The user specifies a name and port in the GUI. The backend spawns a new asynchronous TCP listener on that port.

Live Attack Capture: When a bot or user connects to the port, the honeypot logs the timestamp and source IP, instantly pushing it to the "Live Attack Telemetry" dashboard.

Dark Web Collection & Normalization: Every 20 seconds, the backend polls AlienVault OTX for live OSINT pulses (extracting IPs, Domains, CVEs, and Threat Actors) and HoneyDB for global honeypot attack telemetry.

Enrichment & Correlation: The extracted IPs are cross-referenced. If an IP is attacking the HoneyDB network, the system queries AbuseIPDB to get its real abuse confidence score. It calculates a unified Risk Score.

Alerting & Human-in-the-Loop Blocking: Validated threats are pushed to the dashboard. The user can review the context (Actor, CVE, Attack Count) and click "Block IP".

Blocking: The backend immediately applies a firewall DROP rule in the background, preventing the IP from communicating with the container/host.

3. Integrations
HoneyDB API: Real-time global honeypot attack telemetry.

AlienVault OTX: Free, real-time Open Threat Exchange (OSINT) for extracting Dark Web indicators.

AbuseIPDB: Real-time IP reputation and abuse confidence scoring.

Docker/Linux Kernel (iptables/ipset): Direct network packet filtering.

Windows Firewall (netsh): Native Windows packet filtering.

4. Limitations
Honeypot Scope: The deployed honeypots are TCP listeners. They log connections but do not emulate full SSH/Telnet/HTTP shells like Cowrie.

OTX Rate Limits: Without a registered free API key, AlienVault OTX limits anonymous users, which can temporarily slow down the OSINT collection loop.

Firewall Isolation: In Docker Desktop, iptables rules only apply to the container's internal network, not the host machine's external traffic.

Dark Web Access: The system relies on public OSINT feeds (OTX) rather than direct Tor .onion scraping, ensuring 100% legal and authorized data collection.

5. Potential Next Steps
Automated Blocking: Implement a threshold where a Risk Score > 90 automatically blocks the IP without human intervention.

Cowrie Integration: Replace the basic TCP listener with a full Cowrie honeypot to capture usernames and passwords used by attackers.

Machine Learning: Train an ML model to analyze the text of the OTX pulses to better extract Threat Actors and correlate them to specific MITRE ATT&CK matrices.

Database Storage: Migrate the in-memory state to PostgreSQL or Redis to persist attack history and blocked IP rules across restarts.
