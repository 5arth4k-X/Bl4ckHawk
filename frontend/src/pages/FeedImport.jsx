import { useEffect, useRef, useState } from "react";
import { importFeed, taxiiDiscover, taxiiPull, iocsByIds } from "../api/client.js";

const STATUS_TONE = {
  pending: "text-riskmed border-riskmed/40",
  enriched: "text-risklow border-risklow/40",
  failed: "text-riskcrit border-riskcrit/40",
};

function ImportBatch({ batch }) {
  const [records, setRecords] = useState(batch.indicators.map((i) => ({ ...i })));
  const pollRef = useRef(null);

  useEffect(() => {
    const ids = batch.indicators.map((i) => i.id);
    if (ids.length === 0) return undefined;

    const poll = async () => {
      try {
        const res = await iocsByIds(ids);
        setRecords(res.data);
        const stillPending = res.data.some((r) => r.status === "pending");
        if (!stillPending && pollRef.current) {
          clearInterval(pollRef.current);
        }
      } catch {
        // transient — next tick will retry
      }
    };

    poll();
    pollRef.current = setInterval(poll, 3000);
    return () => clearInterval(pollRef.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="panel divide-y divide-hairline">
      {records.map((r) => (
        <div key={r.id || r.ioc_value} className="flex items-center justify-between px-4 py-3">
          <div className="min-w-0">
            <p className="font-body text-sm text-ink truncate">{r.ioc_value}</p>
            {r.status === "enriched" && (
              <p className="text-inkmuted text-[11px] font-body mt-0.5">
                score {r.threat_score} · {r.severity}
              </p>
            )}
          </div>
          <span className={`text-xs font-body px-2 py-0.5 rounded border shrink-0 ${STATUS_TONE[r.status] || "text-inkmuted border-hairline"}`}>
            {r.status}
          </span>
        </div>
      ))}
      {batch.invalid.length > 0 && (
        <div className="px-4 py-3">
          <p className="text-inkmuted text-[11px] font-body uppercase tracking-wide mb-2">
            Skipped — not a recognized indicator ({batch.invalid.length})
          </p>
          <div className="space-y-1">
            {batch.invalid.map((inv) => (
              <p key={inv.value} className="text-xs font-body text-riskmed truncate">
                {inv.value} <span className="text-inkmuted">— {inv.reason}</span>
              </p>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function FeedImport() {
  const [file, setFile] = useState(null);
  const [uploadError, setUploadError] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [batches, setBatches] = useState([]); // most-recent-first list of { indicators, invalid }

  const [taxiiUrl, setTaxiiUrl] = useState("");
  const [taxiiUser, setTaxiiUser] = useState("");
  const [taxiiPass, setTaxiiPass] = useState("");
  const [discovery, setDiscovery] = useState(null);
  const [taxiiMsg, setTaxiiMsg] = useState(null);
  const [discovering, setDiscovering] = useState(false);
  const [pullingId, setPullingId] = useState(null);

  const submitUpload = async (e) => {
    e.preventDefault();
    if (!file) return;
    setUploading(true);
    setUploadError(null);
    try {
      const res = await importFeed(file);
      setBatches((prev) => [res.data, ...prev]);
      setFile(null);
    } catch (err) {
      setUploadError(err.response?.data?.detail || "Import failed.");
    } finally {
      setUploading(false);
    }
  };

  const runDiscover = async (e) => {
    e.preventDefault();
    if (!taxiiUrl.trim()) return;
    setDiscovering(true);
    setTaxiiMsg(null);
    setDiscovery(null);
    try {
      const res = await taxiiDiscover(taxiiUrl.trim(), taxiiUser || null, taxiiPass || null);
      setDiscovery(res.data);
    } catch (err) {
      setTaxiiMsg(err.response?.data?.detail || "TAXII discovery failed.");
    } finally {
      setDiscovering(false);
    }
  };

  const pullCollection = async (apiRootUrl, collectionId) => {
    setPullingId(collectionId);
    setTaxiiMsg(null);
    try {
      const res = await taxiiPull(apiRootUrl, collectionId, taxiiUser || null, taxiiPass || null);
      setBatches((prev) => [res.data, ...prev]);
      setTaxiiMsg(`Pulled ${res.data.count} indicator(s) from collection ${collectionId} — see the list below.`);
    } catch (err) {
      setTaxiiMsg(err.response?.data?.detail || "TAXII pull failed.");
    } finally {
      setPullingId(null);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <p className="mono-tag text-signalmuted">MODULE 08</p>
        <h1 className="font-display font-semibold text-2xl mt-1">IOC Feed Import</h1>
        <p className="text-inkmuted text-sm mt-1">
          Bulk-import indicators from a local file, or pull directly from a TAXII 2.x server. Every recognized
          indicator appears below immediately as <span className="font-body text-riskmed">pending</span>, then
          updates to <span className="font-body text-risklow">enriched</span> once background analysis finishes.
        </p>
      </div>

      <div className="panel p-6 space-y-4">
        <p className="mono-tag text-inkmuted">LOCAL FILE (CSV / JSON / STIX 2.x)</p>
        <form onSubmit={submitUpload} className="flex items-center gap-3">
          <input
            type="file"
            accept=".csv,.json,.stix,.stix2"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="text-sm font-body text-inkmuted file:mr-3 file:py-2 file:px-4 file:rounded-md file:border file:border-hairline file:bg-panelraised file:text-ink file:text-sm"
          />
          <button
            type="submit"
            disabled={uploading || !file}
            className="px-5 py-2 rounded-md bg-signal text-void font-display font-semibold text-sm disabled:opacity-50"
          >
            {uploading ? "Uploading…" : "Import"}
          </button>
        </form>
        {uploadError && <p className="text-riskcrit font-body text-xs">{uploadError}</p>}
      </div>

      <div className="panel p-6 space-y-4">
        <p className="mono-tag text-inkmuted">TAXII 2.x SERVER</p>
        <form onSubmit={runDiscover} className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            value={taxiiUrl}
            onChange={(e) => setTaxiiUrl(e.target.value)}
            placeholder="https://taxii.example.com"
            className="md:col-span-3 bg-void border border-hairline rounded-md px-3 py-2 font-body text-sm focus:outline-none focus:border-signal"
          />
          <input
            value={taxiiUser}
            onChange={(e) => setTaxiiUser(e.target.value)}
            placeholder="Username (optional)"
            className="bg-void border border-hairline rounded-md px-3 py-2 font-body text-sm focus:outline-none focus:border-signal"
          />
          <input
            value={taxiiPass}
            type="password"
            onChange={(e) => setTaxiiPass(e.target.value)}
            placeholder="Password (optional)"
            className="bg-void border border-hairline rounded-md px-3 py-2 font-body text-sm focus:outline-none focus:border-signal"
          />
          <button
            type="submit"
            disabled={discovering}
            className="px-4 py-2 rounded-md bg-panelraised border border-signalmuted text-signal font-display font-semibold text-sm disabled:opacity-50"
          >
            {discovering ? "Discovering…" : "Discover collections"}
          </button>
        </form>

        {taxiiMsg && <p className="text-inkmuted text-xs font-body">{taxiiMsg}</p>}

        {discovery && (
          <div className="space-y-3 pt-2">
            <p className="text-xs text-inkmuted font-body">{discovery.title || "TAXII server"}</p>
            {Object.entries(discovery.api_roots || {}).map(([apiRoot, collections]) => (
              <div key={apiRoot} className="border border-hairline rounded-md p-3">
                <p className="text-xs font-body text-signal mb-2">{apiRoot}</p>
                {collections.length === 0 ? (
                  <p className="text-xs text-inkmuted">No accessible collections.</p>
                ) : (
                  <div className="space-y-2">
                    {collections.map((c) => (
                      <div key={c.id} className="flex items-center justify-between text-sm">
                        <span className="text-ink">{c.title || c.id}</span>
                        <button
                          onClick={() => pullCollection(apiRoot, c.id)}
                          disabled={pullingId === c.id}
                          className="text-xs font-body text-signal border border-signalmuted rounded px-3 py-1 hover:bg-panelraised disabled:opacity-50"
                        >
                          {pullingId === c.id ? "Pulling…" : "Pull"}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {batches.length > 0 && (
        <div className="space-y-4">
          <p className="mono-tag text-inkmuted">IMPORTED INDICATORS</p>
          {batches.map((batch, i) => (
            <ImportBatch key={i} batch={batch} />
          ))}
        </div>
      )}
    </div>
  );
}
