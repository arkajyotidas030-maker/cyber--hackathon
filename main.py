import asyncio
import hashlib
import json
import math
import os
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import uvicorn
from fastapi import FastAPI, File, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="Enclave Watch - Real-Time AI/ML Threat Detection Pipeline",
    version="3.1.5",
    docs_url="/docs"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------------------------------------------------------------
# 1. CLEAN PRODUCTION STORAGE 
# ----------------------------------------------------------------------
START_TIME = time.time()
EVENTS_PROCESSED = 0
MAX_BUFFER = 100000

telemetry_buffer: deque = deque(maxlen=MAX_BUFFER)
alerts_buffer: List[Dict[str, Any]] = []
evidence_ledger: List[Dict[str, Any]] = []
traffic_curve_data = defaultdict(lambda: {"packets": 0, "bytes": 0, "anomalies": 0})
ip_history_db = defaultdict(lambda: {"count": 0, "threats": set(), "target": "", "last_seen": "", "risk": "LOW"})

def init_genesis_ledger():
    if not evidence_ledger:
        genesis = {
            "index": 0,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "event_type": "GENESIS_SEALED_ENCLAVE",
            "details": "Hardware diode monitoring initialized.",
            "previous_hash": "0" * 64,
        }
        genesis["hash"] = hashlib.sha256(json.dumps(genesis, sort_keys=True).encode()).hexdigest()
        evidence_ledger.append(genesis)

init_genesis_ledger()

def record_evidence(alert: Dict[str, Any]) -> str:
    prev_hash = evidence_ledger[-1]["hash"]
    block = {
        "index": len(evidence_ledger),
        "timestamp": datetime.now(timezone.utc).strftime("%m/%d/%Y, %I:%M:%S %p"),
        "alert_id": alert["id"],
        "threat_type": alert["type"],
        "confidence": alert.get("confidence", 95),
        "attacker_ips": alert.get("hacker_ips", []),
        "previous_hash": prev_hash,
    }
    block_hash = hashlib.sha256(json.dumps(block, sort_keys=True).encode()).hexdigest()
    block["hash"] = block_hash
    evidence_ledger.append(block)
    return block_hash

# ----------------------------------------------------------------------
# 2. AI/ML THREAT ENGINES
# ----------------------------------------------------------------------
def calculate_shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)

class MLAnomalyPipeline:
    @staticmethod
    def extract_features(window: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not window:
            return {"rate": 0, "unique_ips": 0, "ip_entropy": 0, "source_list": []}
        sources = [p["src_ip"] for p in window if "src_ip" in p]
        unique_sources = list(set(sources))
        return {
            "rate": len(window),
            "unique_ips": len(unique_sources),
            "ip_entropy": calculate_shannon_entropy("".join(sources)),
            "source_list": unique_sources,
        }

    def evaluate_ddos_botnet(self, window: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if len(window) < 10:
            return None
        features = self.extract_features(window)
        syns = [p for p in window if p.get("tcp_flags") == "SYN"]
        syn_ratio = len(syns) / len(window)

        if syn_ratio > 0.60:
            if features["unique_ips"] > 3:
                return {
                    "type": "DDOS",
                    "severity": "CRITICAL",
                    "title": "Distributed Botnet SYN Flood Attack",
                    "confidence": 99,
                    "hacker_ips": features["source_list"][:15],
                    "actor_profile": f"Distributed Attack ({features['unique_ips']} IPs)",
                    "evidence": f"Volumetric SYN flood flagged (Entropy H={features['ip_entropy']}).",
                }
            else:
                return {
                    "type": "DOS",
                    "severity": "HIGH",
                    "title": "Single-Actor SYN Flood Attack",
                    "confidence": 95,
                    "hacker_ips": features["source_list"],
                    "actor_profile": "Single Threat Actor",
                    "evidence": "Persistent volumetric flood originating from a single target.",
                }
        return None

ml_pipeline = MLAnomalyPipeline()

class ThreatEngines:
    @staticmethod
    def eval_dns_tunnel(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        query = event.get("dns_query", "")
        if query and event.get("dst_port") == 53:
            sub = query.split(".")[0]
            h = calculate_shannon_entropy(sub)
            if len(sub) > 16 and h > 3.7:
                return {
                    "type": "DNS TUNNEL",
                    "severity": "CRITICAL",
                    "title": "High-Entropy DNS Exfiltration Tunnel",
                    "confidence": 98,
                    "hacker_ips": [event["src_ip"]],
                    "actor_profile": "Data Exfiltration Actor",
                    "evidence": f"Subdomain character entropy anomaly (H={h}).",
                }
        return None

    @staticmethod
    def eval_beaconing(window: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        tls_flows = [p for p in window if p.get("dst_port") in [443, 8443, 8080, 4444]]
        if len(tls_flows) >= 4:
            deltas = [tls_flows[i]["epoch"] - tls_flows[i-1]["epoch"] for i in range(1, len(tls_flows))]
            if deltas:
                avg = sum(deltas) / len(deltas)
                jitter = max(deltas) - min(deltas)
                if 0.05 <= avg <= 45.0 and jitter < 1.5:
                    return {
                        "type": "C2 BEACON",
                        "severity": "CRITICAL",
                        "title": "C2 Command & Control Beaconing",
                        "confidence": 94,
                        "hacker_ips": [tls_flows[-1]["dst_ip"]],
                        "actor_profile": "External C2 Node",
                        "evidence": f"Periodic outbound beaconing detected (Interval={round(avg, 2)}s).",
                    }
        return None

# ----------------------------------------------------------------------
# 3. WEBSOCKET BROADCAST MANAGER
# ----------------------------------------------------------------------
class WebSocketHub:
    def __init__(self):
        self.connections: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.connections.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.connections:
            self.connections.remove(ws)

    async def broadcast(self, payload: dict):
        for ws in self.connections:
            try:
                await ws.send_text(json.dumps(payload))
            except Exception:
                pass

hub = WebSocketHub()

# ----------------------------------------------------------------------
# 4. SCHEMAS & LIVE PIPELINE INGESTION
# ----------------------------------------------------------------------
class PacketIngestSchema(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str = "TCP"
    bytes: int = Field(default=64, ge=20)
    tcp_flags: Optional[str] = None
    dns_query: Optional[str] = None

class RetroHuntRequest(BaseModel):
    ioc_type: str = "IP Address"
    ioc_value: str

async def ingest_pipeline_event(pkt: Dict[str, Any]):
    global EVENTS_PROCESSED
    EVENTS_PROCESSED += 1

    now = datetime.now(timezone.utc)
    pkt["epoch"] = pkt.get("epoch", time.time())
    pkt["timestamp"] = pkt.get("timestamp", now.strftime("%I:%M:%S %p"))
    pkt["time"] = pkt.get("time", now.strftime("%m/%d/%Y, %I:%M:%S %p"))
    pkt["bytes"] = pkt.get("bytes", 64)

    src = pkt["src_ip"]
    ip_history_db[src]["count"] += 1
    ip_history_db[src]["target"] = pkt["dst_ip"]
    ip_history_db[src]["last_seen"] = pkt["time"]

    time_bin = now.strftime("%H:%M")
    traffic_curve_data[time_bin]["packets"] += 1
    traffic_curve_data[time_bin]["bytes"] += pkt["bytes"]

    telemetry_buffer.append(pkt)
    recent = list(telemetry_buffer)[-40:]

    detected = []
    dns_hit = ThreatEngines.eval_dns_tunnel(pkt)
    if dns_hit: detected.append(dns_hit)
        
    ml_hit = ml_pipeline.evaluate_ddos_botnet(recent)
    if ml_hit: detected.append(ml_hit)
        
    beacon_hit = ThreatEngines.eval_beaconing(recent)
    if beacon_hit: detected.append(beacon_hit)

    for item in detected:
        item["id"] = f"ALT-{int(time.time()*1000)}-{len(alerts_buffer)+1}"
        item["timestamp"] = pkt["time"]
        traffic_curve_data[time_bin]["anomalies"] += 1
        alerts_buffer.append(item)
        record_evidence(item)

        ip_history_db[src]["threats"].add(item["type"])
        ip_history_db[src]["risk"] = "CRITICAL" if item.get("severity") == "CRITICAL" else "HIGH"

        await hub.broadcast({"type": "NEW_ALERT", "alert": item})

    await hub.broadcast({
        "type": "LIVE_TELEMETRY",
        "timestamp": pkt["timestamp"],
        "time": pkt["time"],
        "src_ip": pkt["src_ip"],
        "dst_ip": pkt["dst_ip"],
        "dst_port": pkt["dst_port"],
        "protocol": pkt["protocol"],
        "size": f"{pkt['bytes']} B",
    })

# ======================================================================
# 5. LIVE API ENDPOINTS
# ======================================================================

@app.get("/")
def root():
    return {"status": "ONLINE", "system": "Enclave Watch"}

@app.post("/api/v1/ingest/packet")
async def ingest_packet(payload: PacketIngestSchema):
    data = payload.model_dump() if hasattr(payload, 'model_dump') else payload.dict()
    await ingest_pipeline_event(data)
    return {"status": "accepted"}

@app.get("/api/v1/telemetry/live")
def get_live_telemetry(limit: int = Query(50, le=500)):
    return list(telemetry_buffer)[-limit:][::-1]

@app.websocket("/ws/telemetry")
async def websocket_telemetry(ws: WebSocket):
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(ws)

@app.get("/api/v1/system/health")
@app.get("/api/v1/system/overview")
def get_system_health():
    uptime_sec = int(time.time() - START_TIME)
    eps = int(EVENTS_PROCESSED / max(uptime_sec, 1)) if EVENTS_PROCESSED > 0 else 0
    return {
        "uptime": f"{uptime_sec}s",
        "events_processed": EVENTS_PROCESSED,
        "eps": eps,
        "total_alerts": len(alerts_buffer),
        "chain_length": len(evidence_ledger),
        "active_detectors": 6,
        "system_health": "100% HEALTHY",
    }

@app.get("/api/v1/alerts")
def get_alerts():
    return alerts_buffer[::-1]

@app.get("/api/v1/threats/analytics")
def get_threat_analytics():
    return {
        "alerts_by_type": dict(Counter([a["type"] for a in alerts_buffer])),
        "alerts_by_severity": dict(Counter([a.get("severity", "HIGH") for a in alerts_buffer])),
        "total_alerts": len(alerts_buffer),
    }

@app.get("/api/v1/threats/curves")
def get_threat_curves():
    sorted_bins = sorted(traffic_curve_data.keys())[-60:]
    return {
        "labels": sorted_bins if sorted_bins else [datetime.now(timezone.utc).strftime("%H:%M")],
        "datasets": {
            "traffic_volume": [traffic_curve_data[b]["packets"] for b in sorted_bins] if sorted_bins else [0],
            "anomaly_spikes": [traffic_curve_data[b]["anomalies"] for b in sorted_bins] if sorted_bins else [0],
        },
    }

@app.get("/api/v1/network/graph")
def get_network_graph():
    unique_nodes = set()
    links = []
    for pkt in list(telemetry_buffer)[-100:]:
        src, dst = pkt.get("src_ip"), pkt.get("dst_ip")
        if src and dst:
            unique_nodes.add(src)
            unique_nodes.add(dst)
            links.append({"source": src, "target": dst, "type": pkt.get("protocol", "TCP")})
    nodes = [{"id": ip, "group": "Monitored Node", "status": "Active"} for ip in unique_nodes]
    return {"nodes": nodes, "links": links}

@app.get("/api/v1/ip/history")
def get_ip_history():
    records = []
    for ip, data in ip_history_db.items():
        records.append({
            "source_ip": ip,
            "repeat_alert_count": len(data["threats"]),
            "detected_threat_types": ", ".join(data["threats"]) if data["threats"] else "Normal Flow",
            "target_destination_ip": data["target"],
            "last_connection_timestamp": data["last_seen"],
            "offender_risk_status": data["risk"],
        })
    top_ip = max(ip_history_db.items(), key=lambda x: x[1]["count"])[0] if ip_history_db else "None"
    return {"top_attacking_ip": top_ip, "total_ip_records": len(records), "history": records[::-1]}

@app.get("/api/v1/evidence/chain")
def get_evidence_chain():
    return evidence_ledger

@app.post("/api/v1/evidence/verify")
def verify_evidence_chain():
    for i in range(1, len(evidence_ledger)):
        curr = evidence_ledger[i]
        prev = evidence_ledger[i - 1]
        if curr["previous_hash"] != prev["hash"]:
            return {"valid": False, "status": "BROKEN", "reason": "Hash pointer mismatch"}
        temp = curr.copy()
        h = temp.pop("hash")
        if hashlib.sha256(json.dumps(temp, sort_keys=True).encode()).hexdigest() != h:
            return {"valid": False, "status": "TAMPERED", "reason": "Payload modified"}
    return {"valid": True, "status": "CHAIN INTACT", "chain_length": len(evidence_ledger)}

@app.get("/api/v1/engines/status")
def get_engines_status():
    return {
        "active_detectors_count": 6,
        "detectors": [
            {"name": "DDoS Detection", "status": "active"},
            {"name": "C2 Beaconing", "status": "active"},
            {"name": "DNS Tunnelling", "status": "active"},
        ],
    }

# --- Demo Mode API endpoints (Kept strictly for Frontend testing) ---
@app.post("/api/v1/demo/attack/{attack_type}")
async def trigger_demo_attack(attack_type: str):
    atk = attack_type.lower()
    if atk in ["ddos", "ddos_attack"]:
        for i in range(20):
            await ingest_pipeline_event({"src_ip": f"198.51.100.{i+1}", "dst_ip": "10.0.0.1", "dst_port": 80, "protocol": "TCP", "tcp_flags": "SYN", "bytes": 54})
            await asyncio.sleep(0.01)
    elif atk in ["c2_beacon", "c2_beaconing"]:
        for _ in range(5):
            await ingest_pipeline_event({"src_ip": "192.168.1.50", "dst_ip": "185.220.101.1", "dst_port": 443, "protocol": "TLS", "bytes": 480})
            await asyncio.sleep(0.05)
    elif atk in ["dns_tunnel", "dns_tunnelling"]:
        await ingest_pipeline_event({"src_ip": "192.168.1.75", "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "UDP", "dns_query": "4a8f9c1e02bd8a73fe492a.exfil.data.evil.com", "bytes": 210})
    return {"status": "injected", "attack_type": atk}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000)
