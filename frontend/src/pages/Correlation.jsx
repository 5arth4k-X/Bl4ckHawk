import { useState } from "react";
import CorrelationGraph from "../components/CorrelationGraph.jsx";
import { correlateIOCs } from "../api/client.js";

function GroupList({ title, groups, tone }) {
  if (!groups?.length) return null;
  return (
    <div className="panel p-6">
      <p className="mono-tag text-inkmuted mb-3">{title}</p>
      <div className="space-y-3">
        {groups.map((g) => (
          <div key={g.label} className="border border-hairline rounded-md p-3">
            <div className="flex items-center justify-between gap-3 mb-2">
              <span className={`mono-tag px-2 py-1 rounded bg-panelraised border ${tone}`}>{g.label}</span>
              {g.common && (
                <span className="text-[11px] font-body text-riskmed border border-riskmed/40 rounded px-2 py-0.5 shrink-0">
                  common — links {g.members.length} of the compared indicators, may be coincidental
                </span>
              )}
            </div>
            <p className="text-inkmuted text-xs font-body break-words">{g.members.join(", ")}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function Correlation() {
  const [input, setInput] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    const values = input
      .split(/[\n,]/)
      .map((v) => v.trim())
      .filter(Boolean);
    if (values.length < 2) {
      setError("Enter at least two indicators (one per line, or comma-separated) — correlation needs something to compare.");
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await correlateIOCs(values);
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || "Correlation failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="mono-tag text-signalmuted">MODULE 05</p>
        <h1 className="font-display font-semibold text-2xl mt-1">Threat Correlation Engine</h1>
        <p className="text-inkmuted text-sm mt-1">
          Paste a set of previously-analyzed indicators (hash, domain, IP) to surface shared malware families
          (amber links) and shared hosting infrastructure — same ASN/org or WHOIS registrant (blue links). Run
          each one through the IOC Analyzer first so there's history to correlate against.
        </p>
      </div>

      <form onSubmit={submit} className="space-y-3">
        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={"8.8.8.8\nevil-domain.com\nd41d8cd98f00b204e9800998ecf8427e"}
          rows={5}
          className="w-full bg-panel border border-hairline rounded-md px-4 py-3 font-body text-sm focus:outline-none focus:border-signal"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-5 py-3 rounded-md bg-signal text-void font-display font-semibold text-sm disabled:opacity-50"
        >
          {loading ? "Correlating…" : "Correlate"}
        </button>
      </form>

      {error && <p className="text-riskcrit font-body text-sm">{error}</p>}

      {result && (
        <div className="space-y-6">
          <div className="panel p-6">
            <p className="mono-tag text-inkmuted mb-4">RELATIONSHIP GRAPH</p>
            <CorrelationGraph nodes={result.nodes} edges={result.edges} />
            <div className="flex items-center gap-5 mt-4 text-[11px] font-body text-inkmuted">
              <span className="flex items-center gap-1.5">
                <span className="inline-block w-3 h-0.5 bg-signal" /> shared malware family
              </span>
              <span className="flex items-center gap-1.5">
                <span className="inline-block w-3 h-0.5" style={{ background: "#5AA9E6" }} /> shared infrastructure
              </span>
            </div>
          </div>

          {result.unmatched?.length > 0 && (
            <div className="panel p-6">
              <p className="mono-tag text-inkmuted mb-2">NO ANALYSIS HISTORY</p>
              <p className="text-inkmuted text-xs mb-3">
                These indicators aren't in the graph because they haven't been run through the IOC Analyzer yet —
                there's nothing stored to correlate against.
              </p>
              <p className="text-xs font-body text-riskmed break-words">{result.unmatched.join(", ")}</p>
            </div>
          )}

          <GroupList
            title="SHARED MALWARE FAMILIES / CAMPAIGNS"
            groups={result.shared_malware_families}
            tone="border-signalmuted text-signal"
          />
          <GroupList
            title="SHARED INFRASTRUCTURE (ASN / ORG / REGISTRANT)"
            groups={result.shared_infrastructure}
            tone="border-hairline text-ink"
          />
        </div>
      )}
    </div>
  );
}
