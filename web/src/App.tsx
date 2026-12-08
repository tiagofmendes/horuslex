import React, { useEffect } from 'react';
import { AppRoutes } from './routes/AppRoutes';
import { useForensicStore } from './stores/useForensicStore';

export const App: React.FC = () => {
  const theme = useForensicStore((s) => s.theme);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [theme]);

  return <AppRoutes />;
};

export default App;
