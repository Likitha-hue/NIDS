// frontend/src/App.jsx
import React, { useState, useEffect } from "react";
import axios from "axios";
import { motion } from "framer-motion";

export default function App() {
  const [loggedIn, setLoggedIn] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [history, setHistory] = useState([]);

  // Poll /latest
  const fetchLatest = async () => {
    try {
      const res = await axios.get("http://127.0.0.1:5000/latest");
      if (res.data && res.data.status) {
        setResult(res.data);
        setHistory((prev) => {
          const next = [...prev, res.data];
          return next.slice(-20); // keep last 20
        });
      }
    } catch (e) {
      // silent
    }
  };

  useEffect(() => {
    fetchLatest();
    const id = setInterval(fetchLatest, 3500);
    return () => clearInterval(id);
  }, []);

  const handleLogin = (e) => {
    e.preventDefault();
    if (!username.trim() || !password.trim()) {
      return alert("Enter username and password");
    }
    setLoggedIn(true);
  };

  const handleAnalyze = async () => {
    if (!url.trim()) return alert("Enter URL");
    setLoading(true);
    try {
      const res = await axios.post("http://127.0.0.1:5000/analyze_url", {
        url,
        duration: 60,
        max_packets: 300000,
      });
      if (res.data) {
        setResult(res.data);
        setHistory((prev) => [...prev, res.data].slice(-20));
      }
    } catch (e) {
      alert("Analysis failed. Check backend logs.");
      console.error(e);
    }
    setLoading(false);
  };

  // ---------- inline Graph component (combined) ----------
  const CombinedGraph = ({ history }) => {
    if (!history || history.length === 0) {
      return <p className="text-center text-gray-500 text-sm mt-4">No data yet</p>;
    }

    const data = history.slice(-10); // last 10
    const width = 420;
    const height = 260;
    const padding = 48;

    // scales for packets (left) and confidence (right)
    const maxPackets = Math.max(...data.map((d) => d.captured_packets || 0), 1000);
    const maxConf = 100;

    const xScale = (i) => padding + (i / (data.length - 1)) * (width - padding * 2);
    const yScalePackets = (p) => height - padding - (p / maxPackets) * (height - padding * 2);
    const yScaleConf = (c) => height - padding - (c / maxConf) * (height - padding * 2);

    const shortTime = (t) => {
      const d = new Date(t);
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    };

    // build polylines
    const pktPoints = data
      .map((d, i) => {
        const jitter = (Math.random() - 0.5) * 8;
        return `${xScale(i)},${yScalePackets(d.captured_packets || 0) + jitter}`;
      })
      .join(" ");

    const confPoints = data
      .map((d, i) => {
        const jitter = (Math.random() - 0.5) * 6;
        return `${xScale(i)},${yScaleConf(d.confidence || 0) + jitter}`;
      })
      .join(" ");

    return (
      <div className="bg-white shadow-md rounded-xl p-4 mt-6">
        <h3 className="text-center text-gray-700 font-semibold mb-3">
          📊 Traffic & Confidence (Last {data.length})
        </h3>

        <svg width={width} height={height} className="mx-auto">
          {/* Y left axis (packets) */}
          <line x1={padding} y1={padding} x2={padding} y2={height - padding} stroke="#444" strokeWidth="1" />
          <text x={padding - 10} y={height - padding} fontSize="10" textAnchor="end">0</text>
          <text x={padding - 10} y={yScalePackets(Math.round(maxPackets / 2))} fontSize="10" textAnchor="end">
            {Math.round(maxPackets / 2)}
          </text>
          <text x={padding - 10} y={yScalePackets(maxPackets)} fontSize="10" textAnchor="end">
            {maxPackets}
          </text>

          {/* Y right axis (confidence %) */}
          <line x1={width - padding} y1={padding} x2={width - padding} y2={height - padding} stroke="#444" strokeWidth="1" />
          <text x={width - padding + 12} y={height - padding} fontSize="10" textAnchor="start">0%</text>
          <text x={width - padding + 12} y={yScaleConf(50)} fontSize="10" textAnchor="start">50%</text>
          <text x={width - padding + 12} y={yScaleConf(100)} fontSize="10" textAnchor="start">100%</text>

          {/* grid lines for left axis */}
          {[0, Math.round(maxPackets / 2), maxPackets].map((v, idx) => (
            <line key={idx} x1={padding} y1={yScalePackets(v)} x2={width - padding} y2={yScalePackets(v)} stroke="#e5e7eb" strokeDasharray="4 3" />
          ))}

          {/* X axis */}
          <line x1={padding} y1={height - padding} x2={width - padding} y2={height - padding} stroke="#444" />

          {/* Packet polyline */}
          <polyline fill="none" stroke="#2563eb" strokeWidth="2.2" points={pktPoints} />

          {/* Confidence polyline */}
          <polyline fill="none" stroke="#f59e0b" strokeWidth="2.2" points={confPoints} />

          {/* Points: colored circles (status) + packet labels + time labels */}
          {data.map((d, i) => {
            const cx = xScale(i);
            const jitter = (Math.random() - 0.5) * 8;
            const cyPkt = yScalePackets(d.captured_packets || 0) + jitter;
            const cyConf = yScaleConf(d.confidence || 0) + jitter;
            const statusLower = (d.status || "").toLowerCase();
            const fill = statusLower === "safe" ? "#22c55e" : statusLower === "attack" ? "#ef4444" : "#f59e0b";

            return (
              <g key={i}>
                {/* status circle (use packet Y for positioning) */}
                <circle cx={cx} cy={cyPkt} r={6} fill={fill} stroke="#000" strokeWidth="0.6" />
                {/* packet count */}
                <text x={cx} y={cyPkt - 12} fontSize="10" textAnchor="middle" fill="#111">{d.captured_packets ?? 0}</text>
                {/* small confidence dot near right scale (visual) */}
                <circle cx={cx} cy={cyConf} r={4} fill="#f59e0b" opacity="0.9" />
                {/* time label (short + tilted) */}
                <text x={cx} y={height - padding + 18} fontSize="9" textAnchor="middle" fill="#666" transform={`rotate(30, ${cx}, ${height - padding + 18})`}>
                  {new Date(d.timestamp).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'})}
                </text>
              </g>
            );
          })}

          {/* simple legend */}
          <g transform={`translate(${padding + 10}, ${padding - 6})`}>
            <rect x="0" y="-12" width="120" height="28" rx="6" fill="#ffffff" opacity="0.9" stroke="#eee" />
            <circle cx="12" cy="0" r="6" fill="#22c55e" stroke="#000" />
            <text x="26" y="4" fontSize="11" fill="#111">Safe</text>
            <circle cx="72" cy="0" r="6" fill="#ef4444" stroke="#000" />
            <text x="86" y="4" fontSize="11" fill="#111">Attack</text>
            <rect x="140" y="-12" width="160" height="28" rx="6" fill="#fff" opacity="0.9" stroke="#eee" />
          </g>
        </svg>

        <div className="flex justify-center gap-4 text-xs mt-3">
          <span className="flex items-center gap-1"><span>🔵</span> Packets</span>
          <span className="flex items-center gap-1"><span>🟠</span> Confidence</span>
          <span className="flex items-center gap-1"><span>🟢/🔴</span> Status</span>
        </div>
      </div>
    );
  };

  // ---------- UI ----------
  if (!loggedIn) {
    return (
      <div className="flex flex-col items-center justify-center min-h-screen bg-gradient-to-br from-blue-50 to-indigo-100 relative">
        <motion.div initial={{ opacity: 0, y: -20 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.6 }} className="bg-white shadow-lg p-8 rounded-2xl w-80 text-center">
          <h1 className="text-2xl font-bold mb-4 text-blue-700">🔐 Welcome to NIDS Dashboard</h1>
          <form onSubmit={handleLogin}>
            <input type="text" placeholder="Username" className="w-full border p-2 rounded mb-3 text-sm" value={username} onChange={(e)=>setUsername(e.target.value)} />
            <input type="password" placeholder="Password" className="w-full border p-2 rounded mb-4 text-sm" value={password} onChange={(e)=>setPassword(e.target.value)} />
            <button className="w-full bg-blue-600 hover:bg-blue-700 text-white py-2 rounded-lg text-sm">Login</button>
          </form>
        </motion.div>

        <footer className="absolute bottom-3 text-center text-gray-600 text-xs leading-relaxed">
          <p><b>Group Members:</b> Nandini M, P Likitha, Pallavi C S, Pallavi S</p>
          <p><b>Guide:</b> Dr. Shrihari M</p>
          <p>SJC Institute of Technology</p>
        </footer>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-gray-50">
      <header className="bg-blue-700 text-white py-4 text-center text-xl font-bold shadow">Enhanced Network Intrusion Detection System</header>

      <main className="flex-grow flex flex-col items-center p-6">
        <div className="bg-white shadow-md rounded-2xl p-6 w-full max-w-3xl">
          <h2 className="text-lg font-semibold text-gray-800 mb-4 text-center">Enter URL for Analysis</h2>
          <input type="text" placeholder="e.g. https://example.com" className="w-full border p-2 rounded mb-4 text-sm" value={url} onChange={(e)=>setUrl(e.target.value)} />
          <button onClick={handleAnalyze} disabled={loading} className="w-full bg-blue-600 hover:bg-blue-700 text-white py-2 rounded text-sm transition-all">{loading ? "Analyzing..." : "Start Detection"}</button>

          {result && (
            <div className="mt-6 border-t pt-4 text-center">
              <h3 className={`text-lg font-bold ${result.status === "Safe" ? "text-green-600" : "text-red-600"}`}>{result.status}</h3>
              <p className="text-gray-700 text-sm">{result.message}</p>
              <p className="mt-1 text-xs text-gray-500">Confidence: <b>{result.confidence}%</b> | Packets: <b>{result.captured_packets}</b></p>
              <p className="text-xs text-gray-500">Time: {new Date(result.timestamp).toLocaleTimeString()}</p>
            </div>
          )}

          {/* combined graph */}
          {history.length > 0 && <CombinedGraph history={history} />}
        </div>
      </main>

      <footer className="bg-gray-100 py-2 text-center text-xs text-gray-600 border-t leading-relaxed">
        <p><b>Group Members:</b> Nandini M, P Likitha, Pallavi C S, Pallavi S</p>
        <p><b>Guide:</b> Dr. Shrihari M</p>
        <p>SJC Institute of Technology</p>
      </footer>
    </div>
  );
}
