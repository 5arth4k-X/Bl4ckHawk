import { useState } from "react";
import { getCVE } from "../api/client.js";

export default function CVELookup() {
  const [cveId, setCveId] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (!cveId.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await getCVE(cveId.trim());
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || "CVE lookup failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="mono-tag text-signalmuted">MODULE 03</p>
        <h1 className="font-display font-semibold text-2xl mt-1">CVE Intelligence</h1>
      </div>

      <form onSubmit={submit} className="flex gap-3">
        <input
          value={cveId}
          onChange={(e) => setCveId(e.target.value)}
          placeholder="CVE-2026-12345"
          className="flex-1 bg-panel border border-hairline rounded-md px-4 py-3 font-body text-sm focus:outline-none focus:border-signal"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-5 py-3 rounded-md bg-signal text-void font-display font-semibold text-sm disabled:opacity-50"
        >
          {loading ? "Looking up…" : "Lookup"}
        </button>
      </form>

      {error && <p className="text-riskcrit font-body text-sm">{error}</p>}

      {result && (
        <div className="panel p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-body text-lg text-signal">{result.cve_id}</h2>
            {result.in_cisa_kev && (
              <span className="text-xs font-body px-2 py-1 rounded bg-riskcrit/20 text-riskcrit border border-riskcrit">
                ACTIVELY EXPLOITED — CISA KEV
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-4 text-sm">
            <div>
              <p className="text-inkmuted text-xs mono-tag">CVSS</p>
              <p className="font-display font-semibold text-xl">{result.cvss ?? "n/a"}</p>
            </div>
            <div>
              <p className="text-inkmuted text-xs mono-tag">SEVERITY</p>
              <p className="font-display font-semibold text-xl">{result.severity ?? "n/a"}</p>
            </div>
          </div>

          <p className="text-ink text-sm leading-relaxed">{result.description}</p>

          {result.cwe && (
            <p className="text-inkmuted text-xs font-body">CWE: {result.cwe}</p>
          )}

          {result.references?.length > 0 && (
            <div>
              <p className="mono-tag text-inkmuted mb-2">REFERENCES</p>
              <ul className="space-y-1">
                {result.references.slice(0, 8).map((ref) => (
                  <li key={ref}>
                    <a href={ref} target="_blank" rel="noreferrer" className="text-xs text-signal underline break-all">
                      {ref}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
