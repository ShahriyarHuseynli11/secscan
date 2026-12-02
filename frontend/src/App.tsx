import { Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import ComparePage from "./pages/ComparePage";
import FindingPage from "./pages/FindingPage";
import HistoryPage from "./pages/HistoryPage";
import HomePage from "./pages/HomePage";
import NotFound from "./pages/NotFound";
import ScanPage from "./pages/ScanPage";
import TokensPage from "./pages/TokensPage";
import TriagePage from "./pages/TriagePage";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<HomePage />} />
        <Route path="scans/:id" element={<ScanPage />} />
        <Route path="scans/:id/findings/:fid" element={<FindingPage />} />
        <Route path="history" element={<HistoryPage />} />
        <Route path="compare" element={<ComparePage />} />
        <Route path="triage" element={<TriagePage />} />
        <Route path="tokens" element={<TokensPage />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
