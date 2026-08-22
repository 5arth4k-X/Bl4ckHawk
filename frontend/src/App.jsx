import { Routes, Route } from "react-router-dom";
import Navbar from "./components/Navbar.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import IOCSearch from "./pages/IOCSearch.jsx";
import CVELookup from "./pages/CVELookup.jsx";
import MitreAttack from "./pages/MitreAttack.jsx";
import Correlation from "./pages/Correlation.jsx";
import FeedImport from "./pages/FeedImport.jsx";
import Reports from "./pages/Reports.jsx";

export default function App() {
  return (
    <div className="flex min-h-screen">
      <Navbar />
      <main className="flex-1 px-8 py-8 max-w-6xl">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/ioc" element={<IOCSearch />} />
          <Route path="/cve" element={<CVELookup />} />
          <Route path="/mitre" element={<MitreAttack />} />
          <Route path="/correlation" element={<Correlation />} />
          <Route path="/feed" element={<FeedImport />} />
          <Route path="/reports" element={<Reports />} />
        </Routes>
      </main>
    </div>
  );
}
