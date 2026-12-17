import os
import ipaddress
import requests

from flask import Flask, request, jsonify, make_response

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

GAS_URL = os.getenv("GAS_URL", "")
GAS_SECRET = os.getenv("GAS_SECRET", "")
ALLOWED_ORIGIN = os.getenv("ALLOWED_ORIGIN", "")


@app.after_request
def add_cors(response):
    origin = request.headers.get("Origin")

    if origin == ALLOWED_ORIGIN:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"

    return response


@app.route("/")
def index():
    return "ClientLogger API is running."


@app.route("/api/status")
def status():
    return jsonify({
        "status": "online",
        "name": "ClientLogger",
        "version": "1.0.0"
    })


@app.route("/api/log", methods=["POST", "OPTIONS"])
def collect_log():

    if request.method == "OPTIONS":
        return make_response("", 204)
    
    if not GAS_URL or not GAS_SECRET or not ALLOWED_ORIGIN:
        return jsonify({
            "error": "API configuration incomplete"
        }), 503

    if request.headers.get("Origin") != ALLOWED_ORIGIN:
        return jsonify({"error": "Forbidden"}), 403

    data = request.get_json(silent=True)

    if not isinstance(data, dict) or data.get("consent") is not True:
        return jsonify({"error": "Consent required"}), 400

    # Renderのエッジが付与するクライアントIP
    raw_ip = request.headers.get("CF-Connecting-IP", "")

    try:
        client_ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        client_ip = ""

    if not client_ip:
        return jsonify({"error": "Client IP unavailable"}), 400

    # 必要な情報だけを取り出す
    payload = {
        "ip": client_ip,
        "user_agent": request.headers.get("User-Agent", "")[:500],
        "language": str(data.get("language", ""))[:30],
        "timezone": str(data.get("timezone", ""))[:80],
        "screen_width": data.get("screen_width"),
        "screen_height": data.get("screen_height"),
        "page": str(data.get("page", ""))[:200],
        "consent": True
    }

    # GASへ転送する秘密情報はサーバー側だけに置く
    payload["secret"] = GAS_SECRET

    try:
        result = requests.post(
            GAS_URL,
            json=payload,
            timeout=15
        )
        result.raise_for_status()

    except requests.RequestException:
        app.logger.exception("GAS forwarding failed")
        return jsonify({"error": "Storage unavailable"}), 502

    return jsonify({"status": "recorded"}), 200


if __name__ == "__main__":
    app.run()
