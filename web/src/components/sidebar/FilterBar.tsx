import React from 'react';
import { ConversationFilter } from '../../types/forensic';

interface FilterBarProps {
  active: ConversationFilter;
  onSelect: (filter: ConversationFilter) => void;
  counts?: {
    all?: number;
    media?: number;
    alerts?: number;
  };
}

const FILTERS: { id: ConversationFilter; label: string }[] = [
  { id: 'all', label: 'Tudo' },
  { id: 'media', label: 'Com Midia' },
  { id: 'alerts', label: 'Alertas SHA-256' },
];

export const FilterBar: React.FC<FilterBarProps> = ({ active, onSelect, counts }) => {
  return (
    <div
      role="tablist"
      aria-label="Filtros de conversa"
      className="flex flex-wrap items-center gap-1.5 px-3 pb-2.5 bg-wa-sidebar"
    >
      {FILTERS.map((f) => {
        const isSelected = active === f.id;
        const count =
          f.id === 'all'
            ? counts?.all
            : f.id === 'media'
              ? counts?.media
              : f.id === 'alerts'
                ? counts?.alerts
                : undefined;
        return (
          <button
            key={f.id}
            role="tab"
            aria-selected={isSelected}
            type="button"
            onClick={() => onSelect(f.id)}
            className={`rounded-full px-3 py-1 text-[12.5px] font-medium transition-colors ${
              isSelected
                ? 'bg-[#e7fce3] text-[#008069] dark:bg-[#103529] dark:text-[#21c063]'
                : 'bg-[#f0f2f5] text-wa-textSecondary hover:bg-[#e5e8eb] dark:bg-[#242626] dark:hover:bg-[#2e2f2f]'
            }`}
          >
            {f.label}
            {typeof count === 'number' && (
              <span className="ml-1.5 font-mono text-[10.5px] opacity-75">{count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
};
