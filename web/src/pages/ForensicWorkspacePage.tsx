import React from 'react';
import { useKeyboardShortcuts } from '../hooks/useKeyboardShortcuts';
import { ThreeColumnLayout } from '../layouts/ThreeColumnLayout';

export const ForensicWorkspacePage: React.FC = () => {
  useKeyboardShortcuts();
  return <ThreeColumnLayout />;
};
