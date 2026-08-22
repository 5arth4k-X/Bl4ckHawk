import { useState } from "react";
import ThreatScoreCard from "../components/ThreatScoreCard.jsx";
import SourceResultAccordion from "../components/SourceResultAccordion.jsx";
import { analyzeIOC, generateReport, reportDownloadUrl } from "../api/client.js";

export default function IOCSearch() {
  const [value, setValue] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [reportMsg, setReportMsg] = useState(null);
  const [reportId, setReportId] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    if (!value.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    setReportMsg(null);
    setReportId(null);
    try {
      const res = await analyzeIOC(value.trim());
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || "Lookup failed. Check the backend logs.");
    } finally {
      setLoading(false);
    }
  };

  const makeReport = async () => {
    if (!result) return;
    setReportMsg("Generating…");
    setReportId(null);
    try {
      const res = await generateReport(result.ioc_value);
      setReportId(res.data.report_id);
      setReportMsg("Report ready.");
    } catch {
      setReportMsg("Report generation failed.");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="mono-tag text-signalmuted">MODULE 01–02–06</p>
        <h1 className="font-display font-semibold text-2xl mt-1">IOC Analyzer</h1>
        <p className="text-inkmuted text-sm mt-1">
          IPv4 / IPv6 · Domain · URL · Email · MD5 · SHA1 · SHA256
        </p>
      </div>

      <form onSubmit={submit} className="flex gap-3">
        <input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="8.8.8.8, evil-domain.com, or a file hash…"
          className="flex-1 bg-panel border border-hairline rounded-md px-4 py-3 font-body text-sm focus:outline-none focus:border-signal"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-5 py-3 rounded-md bg-signal text-void font-display font-semibold text-sm disabled:opacity-50"
        >
          {loading ? "Scanning…" : "Analyze"}
        </button>
      </form>

      {error && <p className="text-riskcrit font-body text-sm">{error}</p>}

      {result && (
        <div className="space-y-6">
          <ThreatScoreCard
            score={result.threat_score}
            severity={result.severity}
            sourcesUsed={Object.keys(result.sources || {}).filter((k) => result.sources[k])}
          />

          <div className="panel p-6">
            <div className="flex items-center justify-between mb-4">
              <p className="mono-tag text-inkmuted">SOURCE RESULTS</p>
              <button
                onClick={makeReport}
                className="text-xs font-body text-signal border border-signalmuted rounded px-3 py-1.5 hover:bg-panelraised"
              >
                Generate PDF report
              </button>
            </div>
            {reportMsg && (
              <p className="text-inkmuted text-xs font-body mb-3">
                {reportMsg}{" "}
                {reportId && (
                  <a
                    href={reportDownloadUrl(reportId)}
                    target="_blank"
                    rel="noreferrer"
                    className="text-signal underline"
                  >
                    Download PDF
                  </a>
                )}
              </p>
            )}

            <SourceResultAccordion sources={result.sources} />
          </div>

          {result.mitre_attack?.techniques?.length > 0 && (
            <div className="panel p-6">
              <div className="flex items-center justify-between mb-1">
                <p className="mono-tag text-inkmuted">MITRE ATT&amp;CK MAPPING</p>
                <span className="text-[11px] font-body text-inkmuted">{result.mitre_attack.data_source}</span>
              </div>
              <p className="text-inkmuted text-xs mb-4">
                Techniques associated with the malware families detected for this indicator.
              </p>
              <div className="grid sm:grid-cols-2 gap-2">
                {result.mitre_attack.techniques.map((t) => (
                  <div
                    key={t.id}
                    className="flex items-center gap-3 px-3 py-2 rounded-md bg-panelraised/50 border border-hairline"
                  >
                    <span className="font-body text-xs text-signal shrink-0">{t.id}</span>
                    <div>
                      <p className="text-sm text-ink">{t.name}</p>
                      <p className="text-inkmuted text-[11px] font-body">{t.tactic}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
