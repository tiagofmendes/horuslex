const AVATAR_PALETTE = [
  '#00A884',
  '#0088CC',
  '#8E44AD',
  '#E67E22',
  '#16A085',
  '#2980B9',
  '#D35400',
  '#C0392B',
];

export function getDeterministicAvatarColor(jidKey: string): string {
  let hash = 2166136261;
  for (let i = 0; i < jidKey.length; i++) {
    hash ^= jidKey.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const idx = (hash >>> 0) % AVATAR_PALETTE.length;
  return AVATAR_PALETTE[idx];
}

export function extractAvatarInitials(displayName: string, jidKey: string): string {
  const cleanName = (displayName || '').trim();
  if (cleanName && cleanName !== jidKey) {
    const words = cleanName.split(/[\s\-_.]+/).filter((w) => /[a-zA-Z0-9]/.test(w));
    if (words.length >= 2) {
      return `${words[0][0]}${words[words.length - 1][0]}`.toUpperCase();
    }
    const alnum = cleanName.replace(/[^a-zA-Z0-9]/g, '');
    if (alnum.length >= 2) {
      return alnum.slice(0, 2).toUpperCase();
    }
    if (alnum.length === 1) {
      return alnum.toUpperCase();
    }
  }
  const user = jidKey.split('@')[0] || '';
  const digits = user.replace(/\D/g, '');
  if (digits.length >= 2) {
    return digits.slice(-2);
  }
  return user.slice(0, 2).toUpperCase() || 'WA';
}
