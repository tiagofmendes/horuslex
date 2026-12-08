export function formatClockDuration(seconds?: number): string {
  const s = Math.max(0, Math.floor(seconds || 0));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }
  return `${mins}:${String(secs).padStart(2, '0')}`;
}

export function formatShortTime(isoTimestamp?: string, localFallback?: string): string {
  if (isoTimestamp) {
    const d = new Date(isoTimestamp);
    if (!Number.isNaN(d.getTime())) {
      return d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
    }
  }
  if (localFallback && localFallback.includes('-')) {
    const parts = localFallback.split('-');
    return (parts[1] || localFallback).trim().slice(0, 5);
  }
  return '--:--';
}

export function formatDayLabel(isoTimestamp?: string): string {
  if (!isoTimestamp) return 'Data desconhecida';
  const d = new Date(isoTimestamp);
  if (Number.isNaN(d.getTime())) return isoTimestamp.slice(0, 10);
  return d.toLocaleDateString('pt-BR', { day: '2-digit', month: 'long', year: 'numeric' });
}

export function formatByteSize(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function describeMessageStatus(status: number, fromMe: boolean): string {
  switch (status) {
    case 0:
      return fromMe ? 'Aguardando envio (0)' : 'Recebida (0)';
    case 4:
      return 'Enviada ao servidor (4)';
    case 5:
      return 'Entregue no dispositivo (5)';
    case 6:
      return 'Evento do sistema (6)';
    case 8:
      return 'Reproduzida pelo destinatario (8)';
    case 13:
      return 'Lida pelo destinatario (13)';
    default:
      return `Status (${status})`;
  }
}
