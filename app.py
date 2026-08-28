from flask import Flask, jsonify, request, redirect, Response
import hashlib
import html
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import requests

app = Flask(__name__)

data_dir = Path(os.getenv("DATA_DIR", "/tmp/nuvemshop_lgpd"))
data_dir.mkdir(parents=True, exist_ok=True)
audit_file = data_dir / "auditoria_lgpd.jsonl"

NUVEMSHOP_CLIENT_ID = os.getenv("NUVEMSHOP_CLIENT_ID", "").strip()
NUVEMSHOP_CLIENT_SECRET = os.getenv("NUVEMSHOP_CLIENT_SECRET", "").strip()

AUTHORIZE_URL = "https://www.tiendanube.com/apps/{app_id}/authorize"
TOKEN_URL = "https://www.tiendanube.com/apps/authorize/token"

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
    return jsonify({
        "service": "X10 - Nuvemshop OAuth + LGPD",
        "status": "online",
        "oauth_configured": bool(
            NUVEMSHOP_CLIENT_ID and NUVEMSHOP_CLIENT_SECRET
        ),
        "oauth_install": "/oauth/install",
        "oauth_callback": "/oauth/callback"
    })


@app.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "time": now()
    })


# =========================================================
# OAUTH NUVEMSHOP
# =========================================================

@app.get("/oauth/install")
def oauth_install():

    if not NUVEMSHOP_CLIENT_ID:
        return jsonify({
            "ok": False,
            "error": "NUVEMSHOP_CLIENT_ID não configurado no Render."
        }), 503

    url = AUTHORIZE_URL.format(
        app_id=NUVEMSHOP_CLIENT_ID
    )

    return redirect(url)


@app.get("/oauth/callback")
def oauth_callback():

    if not NUVEMSHOP_CLIENT_ID or not NUVEMSHOP_CLIENT_SECRET:
        return jsonify({
            "ok": False,
            "error": "Client ID ou Client Secret não configurado no Render."
        }), 503

    code = request.args.get("code", "").strip()

    if not code:
        return jsonify({
            "ok": False,
            "error": "Código OAuth não recebido."
        }), 400

    try:

        response = requests.post(
            TOKEN_URL,
            data={
                "client_id": NUVEMSHOP_CLIENT_ID,
                "client_secret": NUVEMSHOP_CLIENT_SECRET,
                "code": code
            },
            timeout=30
        )

    except Exception:

        logging.exception("Erro de conexão OAuth")

        return jsonify({
            "ok": False,
            "error": "Falha ao conectar com a Nuvemshop."
        }), 502

    if response.status_code >= 400:

        logging.warning(
            "OAuth recusado HTTP %s",
            response.status_code
        )

        return jsonify({
            "ok": False,
            "error": "Nuvemshop recusou a autenticação.",
            "http_status": response.status_code
        }), 502

    try:
        data = response.json()

    except Exception:

        return jsonify({
            "ok": False,
            "error": "Resposta OAuth inválida."
        }), 502

    access_token = str(
        data.get("access_token", "")
    ).strip()

    user_id = str(
        data.get("user_id", "")
    ).strip()

    if not access_token or not user_id:

        return jsonify({
            "ok": False,
            "error": "Token ou Store ID não retornado."
        }), 502

    token_html = html.escape(access_token)
    user_html = html.escape(user_id)

    page = f"""
<!DOCTYPE html>

<html lang="pt-BR">

<head>

<meta charset="UTF-8">

<title>X10 - Nuvemshop conectada</title>

<style>

body {{
    background:#071426;
    color:white;
    font-family:Segoe UI,Arial;
    padding:40px;
}}

.card {{
    max-width:800px;
    margin:auto;
    background:#0b1f36;
    border:1px solid #1f75fe;
    padding:30px;
    border-radius:15px;
}}

h1 {{
    color:#52e3a4;
}}

label {{
    display:block;
    margin-top:20px;
    color:#9ab0ca;
}}

input {{
    width:100%;
    padding:12px;
    margin-top:5px;
    background:#102b49;
    color:white;
    border:1px solid #315b87;
    border-radius:8px;
}}

.alert {{
    margin-top:25px;
    padding:15px;
    background:#2a210c;
    color:#fde68a;
    border-radius:8px;
}}

</style>

</head>

<body>

<div class="card">

<h1>✓ Nuvemshop conectada ao X10</h1>

<p>
A autorização foi concluída.
Copie os dois dados abaixo para o X10 Importador Simples.
</p>

<label>Store ID / user_id</label>

<input
readonly
value="{user_html}"
onclick="this.select()"
>

<label>Access Token</label>

<input
readonly
value="{token_html}"
onclick="this.select()"
>

<div class="alert">

Não envie seu Access Token por mensagem,
e-mail ou print.

Depois de copiar os dados,
você pode fechar esta página.

</div>

</div>

</body>

</html>
"""

    return Response(
        page,
        status=200,
        content_type="text/html; charset=utf-8",
        headers={
            "Cache-Control": "no-store"
        }
    )


# =========================================================
# WEBHOOKS LGPD
# =========================================================

@app.post("/webhooks/store-redact")
def store_redact():

    data = body()

    log_event(
        "store-redact",
        data
    )

    return jsonify({
        "ok": True,
        "event": "store-redact",
        "processed_at": now()
    })


@app.post("/webhooks/customers-redact")
def customers_redact():

    data = body()

    log_event(
        "customers-redact",
        data
    )

    return jsonify({
        "ok": True,
        "event": "customers-redact",
        "processed_at": now()
    })


@app.post("/webhooks/customers-data-request")
def customers_data_request():

    data = body()

    log_event(
        "customers-data-request",
        data
    )

    return jsonify({
        "ok": True,
        "event": "customers-data-request",
        "processed_at": now(),
        "customer_data": []
    })


if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(
            os.getenv(
                "PORT",
                "10000"
            )
        )
    )
