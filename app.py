from flask import Flask, jsonify, request
import hashlib, json, logging, os
from datetime import datetime, timezone
from pathlib import Path

app = Flask(__name__)
data_dir = Path(os.getenv("DATA_DIR", "/tmp/nuvemshop_lgpd"))
data_dir.mkdir(parents=True, exist_ok=True)
audit_file = data_dir / "auditoria_lgpd.jsonl"
logging.basicConfig(level=logging.INFO)

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}

def log_event(kind, data):
    raw = request.get_data(cache=True) or b""
    item = {
        "received_at": now(),
        "type": kind,
        "store_id": str(data.get("store_id") or data.get("user_id") or ""),
        "customer_id": str(data.get("customer_id") or data.get("id") or ""),
        "payload_sha256": hashlib.sha256(raw).hexdigest(),
        "payload_bytes": len(raw),
    }
    with audit_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(item, ensure_ascii=False) + "\n")

@app.get("/")
def index():
    return jsonify({"service": "Garimpador Inteligente LGPD", "status": "online"})

@app.get("/health")
def health():
    return jsonify({"status": "ok", "time": now()})

@app.post("/webhooks/store-redact")
def store_redact():
    data = body()
    log_event("store-redact", data)
    return jsonify({"ok": True, "event": "store-redact", "processed_at": now()})

@app.post("/webhooks/customers-redact")
def customers_redact():
    data = body()
    log_event("customers-redact", data)
    return jsonify({"ok": True, "event": "customers-redact", "processed_at": now()})

@app.post("/webhooks/customers-data-request")
def customers_data_request():
    data = body()
    log_event("customers-data-request", data)
    return jsonify({
        "ok": True,
        "event": "customers-data-request",
        "processed_at": now(),
        "customer_data": []
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "10000")))
