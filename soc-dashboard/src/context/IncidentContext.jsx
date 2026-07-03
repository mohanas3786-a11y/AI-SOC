import { createContext, useContext, useState, useCallback } from "react";

const IncidentContext = createContext(null);

export function IncidentProvider({ children }) {
  const [activeIncident, setActiveIncident] = useState(null);

  const selectIncident = useCallback((incident) => {
    setActiveIncident(incident);
  }, []);

  return (
    <IncidentContext.Provider value={{ activeIncident, selectIncident }}>
      {children}
    </IncidentContext.Provider>
  );
}

export function useIncident() {
  const ctx = useContext(IncidentContext);
  if (!ctx) throw new Error("useIncident must be used within IncidentProvider");
  return ctx;
}
