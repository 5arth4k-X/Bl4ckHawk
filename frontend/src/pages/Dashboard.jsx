import { useEffect, useState } from "react";
import { Pie, Bar, Line } from "react-chartjs-2";
import {
  Chart as ChartJS, ArcElement, BarElement, LineElement, PointElement,
  CategoryScale, LinearScale, Tooltip, Legend, Filler,
} from "chart.js";
import StatCard from "../components/StatCard.jsx";
import { dashboardStats } from "../api/client.js";

ChartJS.register(ArcElement, BarElement, LineElement, PointElement, CategoryScale, LinearScale, Tooltip, Legend, Filler);

const SEVERITY_ORDER = ["low", "medium", "high", "critical"];
const SEVERITY_COLORS = ["#3DDC97", "#FFD166", "#FF8C42", "#FF4D4D"];

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    dashboardStats()
      .then((res) => setStats(res.data))
      .catch(() => setError("Could not reach the Bl4ckHawk API. Is the backend running?"));
  }, []);

  if (error) {
    return <p className="text-riskcrit font-body text-sm">{error}</p>;
  }
  if (!stats) {
    return <p className="text-inkmuted font-body text-sm">Loading dashboard…</p>;
  }

  const distribution = stats.threat_distribution || {};

  return (
    <div className="space-y-8">
      <div>
        <p className="mono-tag text-signalmuted">DASHBOARD</p>
        <h1 className="font-display font-semibold text-2xl mt-1">Operations Overview</h1>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <StatCard eyebrow="TOTAL" label="IOCs analyzed" value={stats.total_iocs_analyzed} />
        <StatCard eyebrow="CRITICAL" label="Critical threats" value={stats.critical_threats?.length || 0} />
        <StatCard eyebrow="FAMILIES" label="Malware families tracked" value={stats.top_malware_families?.length || 0} />
        <StatCard eyebrow="KEV" label="Actively exploited CVEs" value={stats.recently_exploited?.length || 0} />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="panel p-6">
          <p className="mono-tag text-inkmuted mb-4">THREAT DISTRIBUTION</p>
          <Pie
            data={{
              labels: SEVERITY_ORDER,
              datasets: [{
                data: SEVERITY_ORDER.map((s) => distribution[s] || 0),
                backgroundColor: SEVERITY_COLORS,
                borderColor: "#131A22",
                borderWidth: 2,
              }],
            }}
            options={{ plugins: { legend: { labels: { color: "#7C8896" } } } }}
          />
        </div>

        <div className="panel p-6">
          <p className="mono-tag text-inkmuted mb-4">TOP MALWARE FAMILIES</p>
          <Bar
            data={{
              labels: (stats.top_malware_families || []).map((f) => f.family),
              datasets: [{
                label: "Sightings",
                data: (stats.top_malware_families || []).map((f) => f.count),
                backgroundColor: "#FFB020",
              }],
            }}
            options={{
              plugins: { legend: { display: false } },
              scales: {
                x: { ticks: { color: "#7C8896" }, grid: { color: "#232D38" } },
                y: { ticks: { color: "#7C8896" }, grid: { color: "#232D38" } },
              },
            }}
          />
        </div>
      </div>

      <div className="panel p-6">
        <p className="mono-tag text-inkmuted mb-4">ANALYSIS VOLUME — LAST 14 DAYS</p>
        {stats.timeline?.some((d) => d.count > 0) ? (
          <Line
            data={{
              labels: (stats.timeline || []).map((d) =>
                new Date(d.date).toLocaleDateString(undefined, { month: "short", day: "numeric" })
              ),
              datasets: [{
                label: "IOCs analyzed",
                data: (stats.timeline || []).map((d) => d.count),
                borderColor: "#FFB020",
                backgroundColor: "rgba(255,176,32,0.12)",
                fill: true,
                tension: 0.3,
                pointRadius: 3,
                pointBackgroundColor: "#FFB020",
              }],
            }}
            options={{
              plugins: { legend: { display: false } },
              scales: {
                x: { ticks: { color: "#7C8896" }, grid: { color: "#232D38" } },
                y: { ticks: { color: "#7C8896", precision: 0 }, grid: { color: "#232D38" }, beginAtZero: true },
              },
            }}
          />
        ) : (
          <p className="text-inkmuted text-sm">No activity in the last 14 days yet.</p>
        )}
      </div>

      <div className="panel p-6">
        <p className="mono-tag text-inkmuted mb-4">TOP COUNTRIES (BY IP GEOLOCATION)</p>
        {stats.top_countries?.length ? (
          <Bar
            data={{
              labels: (stats.top_countries || []).map((c) => c.country),
              datasets: [{
                label: "IOCs",
                data: (stats.top_countries || []).map((c) => c.count),
                backgroundColor: "#8A5E1E",
              }],
            }}
            options={{
              indexAxis: "y",
              plugins: { legend: { display: false } },
              scales: {
                x: { ticks: { color: "#7C8896", precision: 0 }, grid: { color: "#232D38" }, beginAtZero: true },
                y: { ticks: { color: "#7C8896" }, grid: { color: "#232D38" } },
              },
            }}
          />
        ) : (
          <p className="text-inkmuted text-sm">No IP-based indicators with geolocation data yet.</p>
        )}
      </div>

      <div className="panel p-6">
        <p className="mono-tag text-inkmuted mb-4">RECENTLY EXPLOITED (CISA KEV)</p>
        {stats.recently_exploited?.length ? (
          <table className="w-full text-sm">
            <tbody>
              {stats.recently_exploited.map((c) => (
                <tr key={c.cve_id} className="border-t border-hairline">
                  <td className="py-2 font-body text-signal">{c.cve_id}</td>
                  <td className="py-2 text-inkmuted">CVSS {c.cvss ?? "n/a"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="text-inkmuted text-sm">No known-exploited CVEs recorded yet.</p>
        )}
      </div>
    </div>
  );
}
