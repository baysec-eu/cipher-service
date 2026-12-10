import React, { createContext, useContext, useEffect } from 'react';

const ThemeContext = createContext();

// Dark mode only. The provider and hook are kept so existing imports and
// useTheme() callers keep working, but the theme is always dark and never
// toggles. isDarkMode is a stable true; toggleDarkMode is a no-op.
export const useTheme = () => {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return context;
};

const THEME_VALUE = { isDarkMode: true, toggleDarkMode: () => {} };

export const ThemeProvider = ({ children }) => {
  useEffect(() => {
    // Single, permanent dark theme. Keep the class present so any residual
    // dark-scoped styles resolve; it is set once and never removed.
    document.documentElement.classList.add('dark-mode');
  }, []);

  return (
    <ThemeContext.Provider value={THEME_VALUE}>
      {children}
    </ThemeContext.Provider>
  );
};
