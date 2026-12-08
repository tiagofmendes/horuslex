import React from 'react';
import { HashRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ForensicWorkspacePage } from '../pages/ForensicWorkspacePage';

export const AppRoutes: React.FC = () => {
  return (
    <HashRouter>
      <Routes>
        <Route path="/" element={<ForensicWorkspacePage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </HashRouter>
  );
};
