import { useEffect } from 'react';
import { useForensicStore } from '../stores/useForensicStore';

export function useKeyboardShortcuts() {
  const toggleTheme = useForensicStore((s) => s.toggleTheme);
  const toggleInlineMetadata = useForensicStore((s) => s.toggleInlineMetadata);
  const setEvidencePanelOpen = useForensicStore((s) => s.setEvidencePanelOpen);
  const evidencePanelOpen = useForensicStore((s) => s.evidencePanelOpen);
  const setLightboxSrc = useForensicStore((s) => s.setLightboxSrc);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setLightboxSrc(null);
        return;
      }
      if (e.altKey && e.key.toLowerCase() === 'd') {
        e.preventDefault();
        toggleTheme();
      } else if (e.altKey && e.key.toLowerCase() === 'm') {
        e.preventDefault();
        toggleInlineMetadata();
      } else if (e.altKey && e.key.toLowerCase() === 'e') {
        e.preventDefault();
        setEvidencePanelOpen(!evidencePanelOpen);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [evidencePanelOpen, setEvidencePanelOpen, setLightboxSrc, toggleInlineMetadata, toggleTheme]);
}
