# backend/real_time_predictor.py
import pyshark
import pickle
import os
import pandas as pd
import asyncio
import datetime

# load model files (same names)
with open("model.pkl", "rb") as f:
    model = pickle.load(f)
with open("encoder.pkl", "rb") as f:
    encoder = pickle.load(f)
with open("label_names.pkl", "rb") as f:
    label_names = pickle.load(f)
with open("column_names.pkl", "rb") as f:
    column_names = pickle.load(f)

excel_file = "captured_packets.xlsx"
if not os.path.exists(excel_file):
    df_init = pd.DataFrame(columns=["timestamp","protocol_type", "service", "flag", "src_bytes", "dst_bytes", "prediction"])
    df_init.to_excel(excel_file, index=False)

def extract_features_from_packet(packet):
    try:
        proto = getattr(packet, "highest_layer", None)
        proto_name = proto.lower() if isinstance(proto, str) else "tcp"
    except Exception:
        proto_name = "tcp"
    try:
        src_bytes = len(packet)
    except Exception:
        src_bytes = 0
    return {
        "protocol_type": proto_name,
        "service": "http",
        "flag": "SF",
        "src_bytes": src_bytes,
        "dst_bytes": 0
    }

def process_packet(packet):
    try:
        data = extract_features_from_packet(packet)
        df_row = pd.DataFrame([data], columns=column_names)
        cat_cols = ["protocol_type", "service", "flag"]
        encoded = encoder.transform(df_row[cat_cols])
        encoded_df = pd.DataFrame(encoded, columns=encoder.get_feature_names_out(cat_cols))
        num_df = df_row.drop(columns=cat_cols)
        final_row = pd.concat([num_df.reset_index(drop=True), encoded_df], axis=1)

        prediction = model.predict(final_row.values)[0]
        label = label_names[prediction]

        with open("latest_prediction.txt", "w") as f:
            f.write(label)

        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        new_entry = pd.DataFrame([{
            "timestamp": ts,
            "protocol_type": data["protocol_type"],
            "service": data["service"],
            "flag": data["flag"],
            "src_bytes": data["src_bytes"],
            "dst_bytes": data["dst_bytes"],
            "prediction": label
        }])

        try:
            with pd.ExcelWriter(excel_file, mode="a", engine="openpyxl", if_sheet_exists="overlay") as writer:
                startrow = writer.sheets['Sheet1'].max_row
                new_entry.to_excel(writer, header=False, index=False, startrow=startrow)
        except Exception:
            # fallback recreate
            df_init = pd.DataFrame(columns=["timestamp","protocol_type","service","flag","src_bytes","dst_bytes","prediction"])
            df_init.to_excel(excel_file, index=False)
            new_entry.to_excel(excel_file, index=False, mode='a', header=False)

        print(f"[+] ✅ Prediction: {label}")
    except Exception as e:
        print("❌ Error processing packet:", e)

if __name__ == "__main__":
    interface = input("Enter interface (exact name from tshark -D) or press Enter to use default: ").strip()
    if not interface:
        interface = r"\Device\NPF_{2263A849-271F-4E29-BA14-DA5601C30BFC}"
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    cap = pyshark.LiveCapture(interface=interface)
    print("📡 Listening for real-time packets... Press Ctrl+C to stop.")
    for pkt in cap.sniff_continuously():
        process_packet(pkt)
