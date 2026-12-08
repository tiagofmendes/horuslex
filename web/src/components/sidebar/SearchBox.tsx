import React from 'react';
import { Search, X } from 'lucide-react';

interface SearchBoxProps {
  value: string;
  onChange: (val: string) => void;
  placeholder?: string;
  ariaLabel?: string;
}

export const SearchBox: React.FC<SearchBoxProps> = ({
  value,
  onChange,
  placeholder = 'Pesquisar ou comecar uma nova conversa',
  ariaLabel = 'Pesquisar conversas',
}) => {
  return (
    <div className="px-3 pt-1 pb-2 bg-wa-sidebar">
      <div className="flex items-center gap-2.5 rounded-full bg-[#e9edef] dark:bg-[#2e2f2f] px-3.5 py-2 focus-within:ring-1 focus-within:ring-wa-green/70 transition-shadow">
        <Search className="h-4 w-4 shrink-0 text-wa-textSecondary" />
        <input
          type="text"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          aria-label={ariaLabel}
          className="w-full bg-transparent text-[13.5px] text-wa-textPrimary placeholder:text-wa-textSecondary focus:outline-none"
        />
        {value && (
          <button
            type="button"
            onClick={() => onChange('')}
            aria-label="Limpar busca"
            className="rounded-full p-0.5 text-wa-textSecondary hover:bg-black/10 dark:hover:bg-white/10"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>
    </div>
  );
};
