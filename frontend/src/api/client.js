import axios from "axios";

// In production, nginx proxies /api/* to the backend on the same origin,
// so the default is a relative empty base. Dev environments (Vite dev
// server on a different port/origin than the backend) override this via
// VITE_API_BASE_URL — see frontend/.env.example and docker-compose.yml.
const baseURL = import.meta.env.VITE_API_BASE_URL || "";

export const api = axios.create({ baseURL });

export const analyzeIOC = (value) => api.post("/api/ioc/analyze", { value });
export const recentIOCs = (limit = 20) => api.get(`/api/ioc/recent?limit=${limit}`);
export const correlateIOCs = (values) => api.post("/api/ioc/correlate", values);
export const getCVE = (cveId) => api.get(`/api/cve/${cveId}`);
export const dashboardStats = () => api.get("/api/dashboard/stats");
export const generateReport = (iocValue) => api.post(`/api/reports/generate/${encodeURIComponent(iocValue)}`);
export const listReports = (limit = 50) => api.get(`/api/reports?limit=${limit}`);
export const reportDownloadUrl = (reportId) => `${baseURL}/api/reports/download/${reportId}`;
export const mitreTechniques = () => api.get("/api/mitre/techniques");
export const mitreMap = (families) => api.get(`/api/mitre/map?families=${encodeURIComponent(families.join(","))}`);
export const iocsByIds = (ids) => api.get(`/api/ioc/by-ids?ids=${ids.join(",")}`);
export const importFeed = (file) => {
  const form = new FormData();
  form.append("file", file);
  return api.post("/api/feed/import", form, { headers: { "Content-Type": "multipart/form-data" } });
};
export const taxiiDiscover = (serverUrl, username, password) =>
  api.post("/api/feed/taxii/discover", { server_url: serverUrl, username, password });
export const taxiiPull = (apiRootUrl, collectionId, username, password) =>
  api.post("/api/feed/taxii/pull", { api_root_url: apiRootUrl, collection_id: collectionId, username, password });
