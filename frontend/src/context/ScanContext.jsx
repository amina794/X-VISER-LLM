import { createContext, useContext, useState, useEffect } from 'react';

const ScanContext = createContext();

const STORAGE_KEY = 'xviser_scans';
const MAX_STORED_SCANS = 50; // localStorage limit ke liye

export function ScanProvider({ children }) {
  const [scans, setScans] = useState(() => {
    // ✅ App start hote hi localStorage se scans load karo
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      return stored ? JSON.parse(stored) : [];
    } catch {
      return [];
    }
  });

  // ✅ Jab bhi scans change ho, localStorage update karo
  useEffect(() => {
    try {
      // Sirf latest MAX_STORED_SCANS rakhte hain storage full hone se bachne ke liye
      const toStore = scans.slice(-MAX_STORED_SCANS);
      localStorage.setItem(STORAGE_KEY, JSON.stringify(toStore));
    } catch (e) {
      // localStorage full ho gaya — purana data hata ke retry karo
      try {
        localStorage.removeItem(STORAGE_KEY);
        localStorage.setItem(STORAGE_KEY, JSON.stringify(scans.slice(-10)));
      } catch { /* silent fail */ }
    }
  }, [scans]);

  const addScan = (scanData) => {
    setScans(prev => {
      // Duplicate scan_id se bachne ke liye check karo
      const alreadyExists = prev.some(
        s => s.scan_id && s.scan_id === scanData.scan_id
      );
      if (alreadyExists) return prev;
      return [...prev, scanData];
    });
  };

  const clearScans = () => {
    setScans([]);
    try { localStorage.removeItem(STORAGE_KEY); } catch { /* silent */ }
  };

  // Kisi existing scan mein naya data merge karo (e.g. validation_results
  // save karna, jo pehle sirf ValidationPage ki local state mein hota tha
  // aur tab switch pe kho jata tha)
  const updateScan = (scanId, updates) => {
    setScans(prev => prev.map(s =>
      (s.scan_id || s.id) === scanId ? { ...s, ...updates } : s
    ));
  };

  // Kisi specific scan ko delete karo
  const removeScan = (scanId) => {
    setScans(prev => prev.filter(s => (s.scan_id || s.id) !== scanId));
  };

  return (
    <ScanContext.Provider value={{ scans, addScan, clearScans, removeScan, updateScan }}>
      {children}
    </ScanContext.Provider>
  );
}

export function useScans() {
  const ctx = useContext(ScanContext);
  if (!ctx) throw new Error('useScans must be used within ScanProvider');
  return ctx;
}
