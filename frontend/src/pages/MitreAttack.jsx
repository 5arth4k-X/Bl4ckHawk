import { useEffect, useState } from "react";
import { mitreTechniques } from "../api/client.js";

export default function MitreAttack() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [query, setQuery] = useState("");

  useEffect(() => {
    mitreTechniques()
      .then((res) => setData(res.data))
      .catch((err) => setError(err.response?.data?.detail || "Failed to load MITRE ATT&CK data."));
  }, []);

  const q = query.trim().toLowerCase();
  const tactics = (data?.tactics || [])
    .map((t) => ({
      ...t,
      techniques: q
        ? t.techniques.filter(
          (tech) => tech.id.toLowerCase().includes(q) || tech.name.toLowerCase().includes(q)
        )
        : t.techniques,
    }))
    .filter((t) => t.techniques.length > 0);

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="mono-tag text-signalmuted">MODULE 04</p>
          <h1 className="font-display font-semibold text-2xl mt-1">MITRE ATT&amp;CK Mapping</h1>
          <p className="text-inkmuted text-sm mt-1">
            Technique library used to map malware families found during IOC enrichment to known adversary
            behavior.
          </p>
        </div>
        {data && (
          <span
            className={`text-xs font-body px-2 py-1 rounded border shrink-0 ${data.is_live
                ? "text-risklow border-risklow/40 bg-risklow/10"
                : "text-riskmed border-riskmed/40 bg-riskmed/10"
              }`}
          >
            {data.is_live ? "LIVE STIX SYNC" : "FALLBACK TABLE"}
          </span>
        )}
      </div>

      {error && <p className="text-riskcrit font-body text-sm">{error}</p>}

      {data && (
        <>
          <div className="grid grid-cols-3 gap-4">
            <div className="panel p-4">
              <p className="text-inkmuted text-xs mono-tag">TECHNIQUES</p>
              <p className="font-display font-semibold text-2xl mt-1">{data.technique_count}</p>
            </div>
            <div className="panel p-4">
              <p className="text-inkmuted text-xs mono-tag">MALWARE FAMILIES MAPPED</p>
              <p className="font-display font-semibold text-2xl mt-1">{data.malware_family_count}</p>
            </div>
            <div className="panel p-4">
              <p className="text-inkmuted text-xs mono-tag">SOURCE</p>
              <p className="font-body text-xs mt-2 text-inkmuted leading-relaxed">{data.data_source}</p>
            </div>
          </div>

          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by technique ID or name…"
            className="w-full bg-panel border border-hairline rounded-md px-4 py-3 font-body text-sm focus:outline-none focus:border-signal"
          />

          <div className="space-y-4">
            {tactics.map((t) => (
              <div key={t.tactic} className="panel p-5">
                <p className="mono-tag text-signal mb-3">{t.tactic.toUpperCase()}</p>
                <div className="grid sm:grid-cols-2 gap-2">
                  {t.techniques.map((tech) => (
                    <div
                      key={tech.id}
                      className="flex items-center gap-3 px-3 py-2 rounded-md bg-panelraised/50 border border-hairline"
                    >
                      <span className="font-body text-xs text-signal shrink-0">{tech.id}</span>
                      <span className="text-sm text-ink">{tech.name}</span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
            {tactics.length === 0 && (
              <p className="text-inkmuted text-sm font-body">No techniques match "{query}".</p>
            )}
          </div>
        </>
      )}
    </div>
  );
}
