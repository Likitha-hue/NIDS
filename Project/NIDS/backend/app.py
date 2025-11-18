# backend/app.py
import os
import json
import subprocess
import time
from datetime import datetime
from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import pandas as pd

app = Flask(__name__)
CORS(app)

# ---------- CONFIG ----------
INTERFACE = "4"  # Use Wi-Fi (as you confirmed)
CAPTURE_FOLDER = "captures"
LATEST_FILE = "latest_result.json"
os.makedirs(CAPTURE_FOLDER, exist_ok=True)

# Capture tuning
DEFAULT_DURATION = 60         # seconds (longer capture for more packets)
DEFAULT_MAX_PACKETS = 300000  # large limit

# ---------- LOAD MODEL FILES (if present) ----------
MODEL_PATH = "model.pkl"
ENCODER_PATH = "encoder.pkl"
LABEL_NAMES_PATH = "label_names.pkl"
COLUMN_NAMES_PATH = "column_names.pkl"

model = joblib.load(MODEL_PATH) if os.path.exists(MODEL_PATH) else None
encoder = joblib.load(ENCODER_PATH) if os.path.exists(ENCODER_PATH) else None
label_names = joblib.load(LABEL_NAMES_PATH) if os.path.exists(LABEL_NAMES_PATH) else None
column_names = joblib.load(COLUMN_NAMES_PATH) if os.path.exists(COLUMN_NAMES_PATH) else None

print("Using interface:", INTERFACE)
print("Model loaded:", bool(model), "Encoder:", bool(encoder))


# ---------- Helpers ----------
def save_latest(obj):
    try:
        with open(LATEST_FILE, "w") as f:
            json.dump(obj, f, indent=2)
    except Exception as e:
        print("Failed saving latest:", e)


def run_tshark_capture(filename, duration, max_packets):
    """
    Run tshark capture. Returns True if file exists after capture (may be small).
    """
    cmd = [
        "tshark",
        "-i", INTERFACE,
        "-f", "ip or ip6",
        "-a", f"duration:{int(duration)}",
        "-c", str(int(max_packets)),
        "-w", filename
    ]
    print("Capturing:", " ".join(cmd))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            print("tshark stderr:", proc.stderr.strip())
        # allow small files too (tshark creates small pcap even if few packets)
        return os.path.exists(filename) and os.path.getsize(filename) > 0
    except Exception as e:
        print("Capture failed:", e)
        return False


def extract_packet_stats(pcap_path):
    """
    Uses tshark to pull frame lengths. Returns dict of stats and packet_count.
    """
    pkt_count = 0
    total_bytes = 0
    avg_len = 0.0
    udp_count = 0
    tcp_count = 0

    try:
        # get frame lengths and protocols
        cmd = ["tshark", "-r", pcap_path, "-T", "fields", "-e", "frame.len", "-e", "_ws.col.Protocol"]
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode(errors="ignore")
        lines = [ln for ln in out.splitlines() if ln.strip()]
        lengths = []
        for ln in lines:
            parts = ln.split("\t")
            if len(parts) >= 1 and parts[0].isdigit():
                lengths.append(int(parts[0]))
            if len(parts) >= 2:
                proto = parts[1].lower()
                if "udp" in proto:
                    udp_count += 1
                if "tcp" in proto:
                    tcp_count += 1

        pkt_count = len(lengths)
        total_bytes = sum(lengths) if lengths else 0
        avg_len = (total_bytes / pkt_count) if pkt_count > 0 else 0.0
    except Exception as e:
        print("tshark parse failed (fallback to 0s):", e)
        pkt_count = 0
        total_bytes = 0
        avg_len = 0.0

    stats = {
        "captured_packets": pkt_count,
        "total_bytes": total_bytes,
        "avg_length": round(avg_len, 2),
        "udp_count": udp_count,
        "tcp_count": tcp_count,
        "udp_ratio": (udp_count / pkt_count) if pkt_count > 0 else 0.0
    }
    return stats


def rule_based_dos_check(stats):
    pkt_count = int(stats.get("captured_packets", 0) or 0)
    avg_len = float(stats.get("avg_length", 0) or 0)
    udp_ratio = float(stats.get("udp_ratio", 0) or 0)

    # Hybrid rule conditions (two indicators required)
    if pkt_count >= 25000 and avg_len < 300:
        return True, f"High packet rate ({pkt_count}) + small packets ({avg_len}) — possible DoS."
    if pkt_count >= 8000 and udp_ratio > 0.6:
        return True, f"High UDP ratio ({udp_ratio*100:.1f}%) with pkt_count {pkt_count} — possible UDP flood."
    if pkt_count >= 15000 and avg_len < 150:
        return True, f"Many small packets ({pkt_count}, avg_len={avg_len}) — suspicious."
    return False, "Normal/Heavy traffic (no rule-based alert)."


# ---------- API endpoints ----------
@app.route("/analyze_url", methods=["POST"])
def analyze_url():
    try:
        payload = request.get_json(force=True)
        url = payload.get("url", "").strip()
        duration = int(payload.get("duration", DEFAULT_DURATION))
        max_packets = int(payload.get("max_packets", DEFAULT_MAX_PACKETS))

        if not url:
            return jsonify({"error": "Missing URL"}), 400

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = url.replace("/", "_").replace(":", "_").replace(".", "_")
        pcap_file = os.path.join(CAPTURE_FOLDER, f"{safe_name}_{timestamp}.pcap")

        # Capture (blocking)
        ok = run_tshark_capture(pcap_file, duration, max_packets)
        if not ok:
            print("Capture returned empty file or error; continuing to parse (may be small)")

        # Extract stats
        stats = extract_packet_stats(pcap_file)
        print("Extracted stats:", stats)

        # Rule-based check
        is_rule_attack, rule_msg = rule_based_dos_check(stats)
        if is_rule_attack:
            result = {
                "status": "Attack",
                "message": f"🚨 Rule: {rule_msg}",
                "confidence": 100.0,
                "captured_packets": stats.get("captured_packets", 0),
                "timestamp": datetime.now().isoformat()
            }
            save_latest(result)
            return jsonify(result)

        # Prepare a dataframe for ML (best-effort)
        features = {
            "duration": duration,
            "protocol_type": "tcp",
            "service": "http",
            "flag": "SF",
            "src_bytes": stats.get("total_bytes", 0),
            "dst_bytes": stats.get("total_bytes", 0),
            "count": stats.get("captured_packets", 0),
            "avg_length": stats.get("avg_length", 0),
            "udp_count": stats.get("udp_count", 0),
            "tcp_count": stats.get("tcp_count", 0),
            "udp_ratio": stats.get("udp_ratio", 0),
        }

        # add any required column_names with fallback zeros
        try:
            if isinstance(column_names, (list, tuple)) and len(column_names) > 0:
                for c in column_names:
                    if c not in features:
                        features[c] = 0
                df = pd.DataFrame([features])[column_names]
            else:
                df = pd.DataFrame([features])
        except Exception as e:
            print("Preparing df error:", e)
            df = pd.DataFrame([features])

        # ML prediction (best-effort)
        predicted_label = "normal"
        confidence = 0.0
        try:
            if encoder is not None:
                try:
                    X = encoder.transform(df)
                except Exception:
                    X = encoder.transform(df.values)
            else:
                X = df.values

            if model is not None:
                pred = model.predict(X)[0]
                proba = max(model.predict_proba(X)[0]) if hasattr(model, "predict_proba") else 0.0
                if isinstance(label_names, (list, tuple)):
                    predicted_label = label_names[pred] if pred < len(label_names) else str(pred)
                elif isinstance(label_names, dict):
                    predicted_label = label_names.get(pred, str(pred))
                else:
                    predicted_label = str(pred)
                confidence = float(proba) * 100.0
            else:
                predicted_label = "normal"
                confidence = 50.0
        except Exception as e:
            print("ML predict failed:", e)
            predicted_label = "normal"
            confidence = 50.0

        status_text = "Safe" if str(predicted_label).lower() in ["normal", "benign", "safe"] else "Attack"
        result = {
            "status": status_text,
            "message": f"Model: {predicted_label}",
            "confidence": round(confidence, 2),
            "captured_packets": stats.get("captured_packets", 0),
            "timestamp": datetime.now().isoformat()
        }

        save_latest(result)
        return jsonify(result)
    except Exception as e:
        print("analyze_url error:", e)
        return jsonify({"error": str(e)}), 500


@app.route("/latest", methods=["GET"])
def latest():
    if os.path.exists(LATEST_FILE):
        try:
            with open(LATEST_FILE, "r") as f:
                return jsonify(json.load(f))
        except Exception as e:
            print("latest read failed:", e)
            return jsonify({})
    return jsonify({})


# optional: debug interfaces
@app.route("/interfaces", methods=["GET"])
def interfaces():
    try:
        res = subprocess.run(["tshark", "-D"], capture_output=True, text=True, check=False)
        return jsonify({"interfaces": res.stdout.splitlines()})
    except Exception:
        return jsonify({"interfaces": []})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
