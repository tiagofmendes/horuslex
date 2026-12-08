import React from 'react';

interface ReactionBarProps {
  reactions?: string[];
}

export const ReactionBar: React.FC<ReactionBarProps> = ({ reactions }) => {
  if (!reactions || reactions.length === 0) return null;

  return (
    <div className="mt-1 inline-flex items-center gap-1 rounded-full border border-wa-border bg-wa-panel px-2 py-0.5 text-xs shadow-sm">
      {reactions.map((emoji, idx) => (
        <span key={`${emoji}-${idx}`}>{emoji}</span>
      ))}
    </div>
  );
};
