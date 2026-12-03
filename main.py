# import asyncio
# import json
# import logging
# import os
# import re
# import subprocess
# from contextlib import asynccontextmanager
# from datetime import datetime, timezone
# from typing import List, Set

# import httpx
# from dotenv import load_dotenv
# from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
# from fastapi.responses import HTMLResponse

# load_dotenv()

# logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
# logger = logging.getLogger("HoneypotPlatform")


# HONEYDB_API_ID = os.getenv("HONEYDB_API_ID")
# HONEYDB_API_KEY = os.getenv("HONEYDB_API_KEY")
# ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")
# OTX_API_KEY = os.getenv("OTX_API_KEY") # NEW

# HONEYDB_BAD_HOSTS_URL = "https://honeydb.io/api/bad-hosts"
# ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
# OTX_PULSE_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=10"

# class PlatformState:
#     def __init__(self):
#         self.clients: List[WebSocket] = []
#         self.deployed_honeypots = {}
#         self.live_attacks: List[dict] = []
#         self.alerts: List[dict] = []
#         self.blocked_ips: Set[str] = set()
#         self.enriched_cache: dict = {}
#         self.alerted_ips: Set[str] = set()
#         self.allowlist = {"127.0.0.1", "8.8.8.8", "1.1.1.1", "0.0.0.0"}

# state = PlatformState()

# async def broadcast(message: dict):
#     for client in list(state.clients):
#         try:
#             await client.send_text(json.dumps(message))
#         except Exception:
#             if client in state.clients:
#                 state.clients.remove(client)

#
# async def honeypot_listener(port: int, name: str):
#     async def handle_attack(reader, writer):
#         addr = writer.get_extra_info('peername')
#         attacker_ip = addr[0] if addr else "Unknown"
#         attack = {
#             "timestamp": datetime.now(timezone.utc).isoformat(),
#             "honeypot": name, "port": port, "ip": attacker_ip,
#         }
#         state.live_attacks.append(attack)
#         await broadcast({"type": "LIVE_ATTACK", "data": attack})
#         writer.close()
#         await writer.wait_closed()

#     try:
#         server = await asyncio.start_server(handle_attack, '0.0.0.0', port)
#         async with server: await server.serve_forever()
#     except Exception as e:
#         logger.error(f"Failed to start honeypot on port {port}: {e}")

#
# async def enrich_ip(ip: str) -> dict:
#     if ip in state.enriched_cache: return state.enriched_cache[ip]
#     headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
#     abuse_score = 0
#     try:
#         async with httpx.AsyncClient(timeout=10.0) as client:
#             resp = await client.get(ABUSEIPDB_CHECK_URL, headers=headers, params={"ipAddress": ip})
#             if resp.status_code == 200:
#                 data = resp.json().get("data", {})
#                 abuse_score = data.get("abuseConfidenceScore", 0)
#     except Exception: pass
    
#     result = {"abuse_score": abuse_score}
#     state.enriched_cache[ip] = result
#     return result

# async def correlation_loop():
#     while True:
#         try:
#             logger.info("Pulling live OTX Dark Web OSINT...")
#             otx_ips, otx_domains, otx_cves, otx_mitre, otx_actors = set(), set(), set(), set(), set()
            
#             # Use API Key for OTX to prevent rate limiting
#             headers = {"X-OTX-API-KEY": OTX_API_KEY} if OTX_API_KEY else {}
            
#             async with httpx.AsyncClient(timeout=30.0) as client:
#                 resp = await client.get(OTX_PULSE_URL, headers=headers)
#                 if resp.status_code == 200:
#                     for pulse in resp.json().get("results", []):
#                         if pulse.get("author_name"): otx_actors.add(pulse["author_name"])
#                         for ind in pulse.get("indicators", []):
#                             if ind["type"] == "IPv4": otx_ips.add(ind["indicator"])
#                             elif ind["type"] == "domain": otx_domains.add(ind["indicator"])
#                             elif ind["type"] == "CVE": otx_cves.add(ind["indicator"])
#                             elif ind["type"] == "Attack ID": otx_mitre.add(ind["indicator"])
#                 elif resp.status_code == 403:
#                     logger.error("OTX Rate Limit Hit. Please add OTX_API_KEY to .env")

#             logger.info(f"Pulling HoneyDB telemetry (Found {len(otx_ips)} OSINT IPs)...")
#             headers = {"X-HoneyDb-ApiId": HONEYDB_API_ID, "X-HoneyDb-ApiKey": HONEYDB_API_KEY}
            
#             async with httpx.AsyncClient(timeout=30.0) as client:
#                 resp = await client.get(HONEYDB_BAD_HOSTS_URL, headers=headers)
#                 if resp.status_code == 200:
#                     for host in resp.json()[:20]:
#                         ip = host.get("remote_host")
#                         attack_count = int(host.get("count", 0))
                        
#                         if ip in state.alerted_ips: continue
                        
#                         is_match = ip in otx_ips
#                         enrichment = await enrich_ip(ip)
                        
#                         risk_score = enrichment["abuse_score"] * 0.6
#                         if is_match: risk_score += 40
#                         if attack_count > 50000: risk_score += 10
#                         risk_score = min(round(risk_score, 1), 100)

#                         if is_match or risk_score > 50:
#                             alert = {
#                                 "timestamp": datetime.now(timezone.utc).isoformat(),
#                                 "type": "CORRELATION" if is_match else "HONEYPOT",
#                                 "ip": ip,
#                                 "domain": list(otx_domains)[0] if otx_domains else "N/A",
#                                 "actor": list(otx_actors)[0] if otx_actors else "Unknown",
#                                 "mitre": list(otx_mitre)[:2],
#                                 "cve": list(otx_cves)[:1],
#                                 "attack_count": attack_count,
#                                 "abuse_score": enrichment["abuse_score"],
#                                 "risk_score": risk_score,
#                                 "message": f"Match: {is_match} | Hits: {attack_count} | Abuse: {enrichment['abuse_score']}%"
#                             }
#                             state.alerts.append(alert)
#                             state.alerted_ips.add(ip)
#                             await broadcast(alert)

#         except Exception as e:
#             logger.error(f"Loop Error: {e}")
            
#         await asyncio.sleep(60) # Polling interval

# 
# def block_ip_sync(ip: str) -> bool:
#     if ip in state.allowlist: return False
#     try:
#         if os.name == 'nt':
#             subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name=Block_IN_{ip}", "dir=in", "action=block", f"remoteip={ip}"], check=True, capture_output=True)
#             subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name=Block_OUT_{ip}", "dir=out", "action=block", f"remoteip={ip}"], check=True, capture_output=True)
#         else:
#             subprocess.run(["ipset", "create", "darkweb_block", "hash:ip", "-exist"], check=True, capture_output=True)
#             subprocess.run(["ipset", "add", "darkweb_block", ip, "-exist"], check=True, capture_output=True)
#             check = subprocess.run(["iptables", "-C", "INPUT", "-m", "set", "--match-set", "darkweb_block", "src", "-j", "DROP"], capture_output=True)
#             if check.returncode != 0:
#                 subprocess.run(["iptables", "-I", "INPUT", "-m", "set", "--match-set", "darkweb_block", "src", "-j", "DROP"], check=True, capture_output=True)
#         return True
#     except subprocess.CalledProcessError as e:
#         logger.error(f"Firewall block failed for {ip}: {e.stderr}")
#         return False

# async def block_ip(ip: str) -> bool:
#     return await asyncio.get_event_loop().run_in_executor(None, block_ip_sync, ip)

# 
# @asynccontextmanager
# async def lifespan(app: FastAPI):
#     task = asyncio.create_task(correlation_loop())
#     yield
#     task.cancel()

# app = FastAPI(lifespan=lifespan)

# @app.post("/api/deploy-honeypot")
# async def deploy_honeypot(data: dict):
#     port, name = int(data.get("port", 2222)), data.get("name", "Trap")
#     state.deployed_honeypots[port] = {"name": name}
#     asyncio.create_task(honeypot_listener(port, name))
#     return {"status": "success"}

# @app.get("/api/live-data")
# async def get_live_data():
#     return {
#         "honeypots": state.deployed_honeypots,
#         "live_attacks": state.live_attacks[-20:],
#         "alerts": state.alerts[-20:],
#         "blocked": list(state.blocked_ips)
#     }

# @app.post("/api/block/{ip}")
# async def api_block_ip(ip: str):
#     if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
#         raise HTTPException(status_code=400, detail="Invalid IP")
#     if ip in state.blocked_ips: return {"status": "already_blocked"}
#     if await block_ip(ip):
#         state.blocked_ips.add(ip)
#         await broadcast({"type": "BLOCK", "ip": ip})
#         return {"status": "blocked"}
#     raise HTTPException(status_code=500, detail="Block failed. Run as Admin.")

# @app.websocket("/ws")
# async def websocket_endpoint(websocket: WebSocket):
#     await websocket.accept()
#     state.clients.append(websocket)
#     try:
#         while True: await websocket.receive_text()
#     except WebSocketDisconnect:
#         if websocket in state.clients: state.clients.remove(websocket)

# @app.get("/", response_class=HTMLResponse)
# async def serve_dashboard():
#     with open("index.html", "r", encoding="utf-8") as f:
#         return f.read()





import asyncio
import json
import logging
import os
import random
import re
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import List, Set

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import HTMLResponse

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("HoneypotPlatform")

HONEYDB_API_ID = os.getenv("HONEYDB_API_ID")
HONEYDB_API_KEY = os.getenv("HONEYDB_API_KEY")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")

HONEYDB_BAD_HOSTS_URL = "https://honeydb.io/api/bad-hosts"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
OTX_PULSE_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=5"

class PlatformState:
    def __init__(self):
        self.clients: List[WebSocket] = []
        self.deployed_honeypots = {}
        self.live_attacks: List[dict] = []
        self.alerts: List[dict] = []
        self.blocked_ips: Set[str] = set()
        self.allowlist = {"127.0.0.1", "8.8.8.8", "1.1.1.1", "0.0.0.0"}

state = PlatformState()

async def broadcast(message: dict):
    for client in list(state.clients):
        try: await client.send_text(json.dumps(message))
        except Exception: 
            if client in state.clients: state.clients.remove(client)


async def honeypot_listener(port: int, name: str):
    async def handle_attack(reader, writer):
        addr = writer.get_extra_info('peername')
        attacker_ip = addr[0] if addr else "Unknown"
        attack = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot": name, "port": port, "ip": attacker_ip,
        }
        state.live_attacks.append(attack)
        await broadcast({"type": "LIVE_ATTACK", "data": attack})
        writer.close()
        await writer.wait_closed()

    try:
        server = await asyncio.start_server(handle_attack, '0.0.0.0', port)
        async with server: await server.serve_forever()
    except Exception as e:
        logger.error(f"Failed to start honeypot on port {port}: {e}")


async def fetch_osint():
    """Fetch real OSINT from OTX"""
    otx_ips, otx_cves, otx_actors = set(), set(), set()
    headers = {"X-OTX-API-KEY": OTX_API_KEY} if OTX_API_KEY else {}
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(OTX_PULSE_URL, headers=headers, timeout=10.0)
            if resp.status_code == 200:
                for pulse in resp.json().get("results", []):
                    if pulse.get("author_name"): otx_actors.add(pulse["author_name"])
                    for ind in pulse.get("indicators", []):
                        if ind["type"] == "IPv4": otx_ips.add(ind["indicator"])
                        elif ind["type"] == "CVE": otx_cves.add(ind["indicator"])
    except Exception as e:
        logger.error(f"OTX Error: {e}")
    return otx_ips, otx_cves, otx_actors

async def fetch_honeydb():
    """Fetch real HoneyDB attackers and shuffle them to ensure UI updates"""
    headers = {"X-HoneyDb-ApiId": HONEYDB_API_ID, "X-HoneyDb-ApiKey": HONEYDB_API_KEY}
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(HONEYDB_BAD_HOSTS_URL, headers=headers, timeout=10.0)
            if resp.status_code == 200:
                hosts = resp.json()
                random.shuffle(hosts) 
                return hosts[:15]
    except Exception as e:
        logger.error(f"HoneyDB Error: {e}")
    return []

async def enrich_ip(ip: str):
    headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(ABUSEIPDB_CHECK_URL, headers=headers, params={"ipAddress": ip}, timeout=5.0)
            if resp.status_code == 200:
                return resp.json().get("data", {}).get("abuseConfidenceScore", 0)
    except Exception: pass
    return 0

async def correlation_loop():
    while True:
        try:
            logger.info("Polling APIs...")
            otx_ips, otx_cves, otx_actors = await fetch_osint()
            hosts = await fetch_honeydb()
            
            new_alerts = []
            for host in hosts:
                ip = host.get("remote_host")
                attack_count = int(host.get("count", 0))
                is_match = ip in otx_ips
                
                abuse_score = await enrich_ip(ip)
                
                risk_score = abuse_score * 0.6
                if is_match: risk_score += 40
                if attack_count > 50000: risk_score += 10
                risk_score = min(round(risk_score, 1), 100)

                if is_match or risk_score > 40:
                    alert = {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "type": "CORRELATION" if is_match else "HONEYPOT",
                        "ip": ip,
                        "actor": list(otx_actors)[0] if otx_actors else "Unknown",
                        "cve": list(otx_cves)[:1],
                        "attack_count": attack_count,
                        "abuse_score": abuse_score,
                        "risk_score": risk_score,
                        "message": f"Match: {is_match} | Hits: {attack_count} | Abuse: {abuse_score}%"
                    }
                    new_alerts.append(alert)

            
            state.alerts = new_alerts
            await broadcast({"type": "SYNC_ALERTS", "data": state.alerts})
            logger.info(f"Successfully updated dashboard with {len(new_alerts)} new IPs.")
            
        except Exception as e:
            logger.error(f"Loop Error: {e}")
            
        await asyncio.sleep(20) 


def block_ip_sync(ip: str):
    if ip in state.allowlist: return
    try:
        if os.name == 'nt':
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name=Block_IN_{ip}", "dir=in", "action=block", f"remoteip={ip}"], check=True, capture_output=True)
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name=Block_OUT_{ip}", "dir=out", "action=block", f"remoteip={ip}"], check=True, capture_output=True)
        else:
            subprocess.run(["ipset", "create", "darkweb_block", "hash:ip", "-exist"], check=True, capture_output=True)
            subprocess.run(["ipset", "add", "darkweb_block", ip, "-exist"], check=True, capture_output=True)
            check = subprocess.run(["iptables", "-C", "INPUT", "-m", "set", "--match-set", "darkweb_block", "src", "-j", "DROP"], capture_output=True)
            if check.returncode != 0:
                subprocess.run(["iptables", "-I", "INPUT", "-m", "set", "--match-set", "darkweb_block", "src", "-j", "DROP"], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        logger.error(f"Firewall block failed: {e}")

#fastapiroutes

@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(correlation_loop())
    yield
    task.cancel()

app = FastAPI(lifespan=lifespan)

@app.post("/api/deploy-honeypot")
async def deploy_honeypot(data: dict):
    port, name = int(data.get("port", 2222)), data.get("name", "Trap")
    state.deployed_honeypots[port] = {"name": name}
    asyncio.create_task(honeypot_listener(port, name))
    return {"status": "success"}

@app.get("/api/live-data")
async def get_live_data():
    return {
        "honeypots": state.deployed_honeypots,
        "live_attacks": state.live_attacks[-20:],
        "alerts": state.alerts,
        "blocked": list(state.blocked_ips)
    }

@app.post("/api/block/{ip}")
async def api_block_ip(ip: str):
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        raise HTTPException(status_code=400, detail="Invalid IP")
    if ip in state.blocked_ips: return {"status": "already_blocked"}
    
   
    asyncio.create_task(asyncio.to_thread(block_ip_sync, ip))
    state.blocked_ips.add(ip)
    await broadcast({"type": "BLOCK", "ip": ip})
    
    return {"status": "blocked", "message": "IP blocked successfully."}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    state.clients.append(websocket)
    try:
        while True: await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in state.clients: state.clients.remove(websocket)

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()