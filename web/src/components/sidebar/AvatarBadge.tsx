import React from 'react';
import { useForensicStore } from '../../stores/useForensicStore';
import { extractAvatarInitials, getDeterministicAvatarColor } from '../../utils/avatar';

interface AvatarBadgeProps {
  name: string;
  jidKey: string;
  avatarUrl?: string;
  size?: 'sm' | 'md' | 'lg';
}

export const AvatarBadge: React.FC<AvatarBadgeProps> = ({
  name,
  jidKey,
  avatarUrl,
  size = 'md',
}) => {
  const resolveAvatarUrl = useForensicStore((s) => s.resolveAvatarUrl);
  const mediaFileCount = useForensicStore((s) => s.localMediaFileCount);
  const effectiveUrl = React.useMemo(
    () => resolveAvatarUrl(jidKey, avatarUrl),
    [resolveAvatarUrl, jidKey, avatarUrl, mediaFileCount],
  );

  const sizeClass =
    size === 'sm' ? 'h-8 w-8 text-xs' : size === 'lg' ? 'h-11 w-11 text-sm' : 'h-10 w-10 text-sm';

  if (effectiveUrl) {
    return (
      <img
        src={effectiveUrl}
        alt={`Avatar de ${name || jidKey}`}
        className={`${sizeClass} shrink-0 rounded-full object-cover shadow-sm`}
      />
    );
  }

  return (
    <div
      aria-hidden="true"
      style={{ backgroundColor: getDeterministicAvatarColor(jidKey) }}
      className={`${sizeClass} flex shrink-0 select-none items-center justify-center rounded-full font-semibold text-white shadow-sm`}
    >
      {extractAvatarInitials(name, jidKey)}
    </div>
  );
};
