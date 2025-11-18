import React, { useEffect, useState } from "react";
import axios from "axios";

const RealTimeMonitor = () => {
  const [prediction, setPrediction] = useState("Waiting for prediction...");
  const [status, setStatus] = useState("neutral");
  const [time, setTime] = useState("");
  const [packetCount, setPacketCount] = useState(0);
  const [attackType, setAttackType] = useState("N/A");

  // Fetch latest prediction every 3 seconds
  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const response = await axios.get("http://127.0.0.1:5000/latest");
        const text = response.data.prediction || "No data";

        setPrediction(text);
        setTime(new Date().toLocaleTimeString());
        setPacketCount((prev) => prev + 1); // increment packet count

        if (text.toLowerCase().includes("normal")) {
          setStatus("normal");
          setAttackType("None");
        } else if (text.toLowerCase().includes("attack")) {
          setStatus("attack");
          setAttackType(text); // use attack name
        } else {
          setStatus("neutral");
          setAttackType("Unknown");
        }
      } catch (error) {
        setPrediction("⚠️ Error fetching prediction");
        setStatus("neutral");
      }
    }, 3000);

    return () => clearInterval(interval);
  }, []);

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-6 p-6">
      {/* Card 1: Intrusion Status */}
      <div
        className={`p-6 rounded-2xl shadow-lg transition-all duration-500 text-center text-white ${
          status === "normal"
            ? "bg-green-600"
            : status === "attack"
            ? "bg-red-600"
            : "bg-gray-400"
        }`}
      >
        <h3 className="text-xl font-bold mb-2">🔍 Intrusion Status</h3>
        <p className="text-lg font-semibold">{prediction}</p>
        <p className="text-sm mt-2">⏱️ Last updated: {time}</p>
      </div>

      {/* Card 2: Packet Count */}
      <div className="p-6 rounded-2xl shadow-lg bg-blue-600 text-white text-center">
        <h3 className="text-xl font-bold mb-2">📦 Packet Count</h3>
        <p className="text-2xl font-semibold">{packetCount}</p>
      </div>

      {/* Card 3: Attack Type */}
      <div className="p-6 rounded-2xl shadow-lg bg-purple-600 text-white text-center">
        <h3 className="text-xl font-bold mb-2">🚨 Last Attack Type</h3>
        <p className="text-lg font-semibold">{attackType}</p>
      </div>
    </div>
  );
};

export default RealTimeMonitor;
