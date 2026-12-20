import { useState, useEffect } from "react";
import SetupScreen from "./pages/SetupScreen";
import DashboardScreen from "./pages/DashboardScreen";
import { buildDemoScanData } from "./data/demoScanData";
import { clearAllBrowserData } from "./utils/connectionStorage";

function App() {
  // Always start on the privacy-first landing & report import screen.
  // Imported customer reports stay strictly in-memory by default (zero server upload,
  // zero automatic persistence to localStorage/sessionStorage).
  const [view, setView] = useState("setup");
  const [setupInitialStep, setSetupInitialStep] = useState(1);
  const [setupFocusImport, setSetupFocusImport] = useState(false);
  const [isDemoMode, setIsDemoMode] = useState(false);
  const [scanResults, setScanResults] = useState(null);
  const [previousScanResults, setPreviousScanResults] = useState(null);
  const [importedFileName, setImportedFileName] = useState("");
  const [importError, setImportError] = useState("");

  // Update SPA document title on view transitions (modern-web-guidance: accessibility)
  useEffect(() => {
    if (view === "setup") {
      document.title = "AWS Clarity — Privacy-First, Local-Only AWS Assessment";
    } else if (isDemoMode) {
      document.title = "Demo Dashboard | AWS Clarity";
    } else {
      document.title = "Account Dashboard | AWS Clarity";
    }
  }, [view, isDemoMode]);

  const handleExploreDemo = () => {
    setIsDemoMode(true);
    setImportError("");
    setView("dashboard");
  };

  const handleExitDemo = () => {
    setIsDemoMode(false);
    setSetupInitialStep(1);
    setSetupFocusImport(false);
    setView("setup");
  };

  const handleImportFromDemo = () => {
    setIsDemoMode(false);
    setImportError("");
    setSetupInitialStep(3);
    setSetupFocusImport(true);
    setView("setup");
  };

  const handleImportReport = (report, fileName = "") => {
    setIsDemoMode(false);
    setImportError("");
    if (scanResults && scanResults.resources && scanResults.is_demo !== true) {
      setPreviousScanResults(scanResults);
    }
    setScanResults(report);
    setImportedFileName(fileName);
    setView("dashboard");
  };

  const handleReturnHome = () => {
    setIsDemoMode(false);
    setImportError("");
    setSetupInitialStep(1);
    setSetupFocusImport(false);
    setView("setup");
  };

  const handleClearCurrentReport = () => {
    setIsDemoMode(false);
    setScanResults(null);
    setPreviousScanResults(null);
    setImportedFileName("");
    setImportError("");
    setView("setup");
  };

  const handleClearDiffHistory = () => {
    setPreviousScanResults(null);
  };

  const handleClearAllLocalData = () => {
    clearAllBrowserData();
    setIsDemoMode(false);
    setScanResults(null);
    setPreviousScanResults(null);
    setImportedFileName("");
    setImportError("");
    setView("setup");
  };

  const dataControls = {
    hasCurrentReport: Boolean(!isDemoMode && scanResults && scanResults.is_demo !== true),
    hasDiffHistory: Boolean(!isDemoMode && previousScanResults && previousScanResults.is_demo !== true),
    onClearCurrentReport: handleClearCurrentReport,
    onClearDiffHistory: handleClearDiffHistory,
    onClearAllLocalData: handleClearAllLocalData,
  };

  const activeDashboardResults = isDemoMode ? buildDemoScanData() : scanResults;
  const activePreviousResults = isDemoMode ? null : previousScanResults;
  const hasResumableRealReport = Boolean(scanResults && scanResults.is_demo !== true);

  return (
    <>
      {view === "setup" ? (
        <SetupScreen
          initialStep={setupInitialStep}
          focusImportOnMount={setupFocusImport}
          onImportReport={handleImportReport}
          onExploreDemo={handleExploreDemo}
          onResumeReport={
            hasResumableRealReport
              ? () => {
                  setIsDemoMode(false);
                  setView("dashboard");
                }
              : null
          }
          resumableAccountId={hasResumableRealReport ? scanResults?.account_id || "" : ""}
          importError={importError}
          setImportError={setImportError}
          dataControls={dataControls}
        />
      ) : (
        <DashboardScreen
          scanResults={activeDashboardResults}
          previousScanResults={activePreviousResults}
          importedFileName={isDemoMode ? "" : importedFileName}
          isDemoMode={isDemoMode}
          onExitDemo={handleExitDemo}
          onImportFromDemo={handleImportFromDemo}
          onImportNewerReport={handleImportReport}
          onReturnHome={handleReturnHome}
          dataControls={dataControls}
        />
      )}
    </>
  );
}

export default App;
