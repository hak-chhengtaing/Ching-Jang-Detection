import React, { useEffect, useState } from 'react';
import type { ApiAvailabilityStatus, Language } from '../shared/types';
import { TRANSLATIONS } from '../shared/i18n';

interface PublicApiStatus {
  name: string;
  keyRequired: boolean;
  configured: boolean;
  status: ApiAvailabilityStatus;
  statusReason: string;
  lastCheckedAt: string | null;
}

interface ApiStatusStripProps {
  language: Language;
}

function getStatusColor(status: ApiAvailabilityStatus): string {
  switch (status) {
    case 'Available':
      return 'text-emerald-700 bg-emerald-50 border-emerald-200';
    case 'Unavailable':
      return 'text-slate-600 bg-slate-100 border-slate-200';
    case 'Error':
      return 'text-red-700 bg-red-50 border-red-200';
    case 'Checking':
    default:
      return 'text-amber-700 bg-amber-50 border-amber-200';
  }
}

export const ApiStatusStrip: React.FC<ApiStatusStripProps> = ({ language }) => {
  const t = TRANSLATIONS[language];
  const [services, setServices] = useState<PublicApiStatus[]>([]);
  const [fetchError, setFetchError] = useState(false);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const res = await fetch('/api/telemetry/status');
        if (!res.ok) throw new Error('Status fetch failed');
        const json = (await res.json()) as { services?: PublicApiStatus[] };
        if (active && Array.isArray(json.services)) {
          setServices(json.services);
          setFetchError(false);
        }
      } catch {
        if (active) setFetchError(true);
      }
    };
    void load();
    const timer = setInterval(() => void load(), 15_000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  if (fetchError || services.length === 0) {
    return null;
  }

  return (
    <section
      aria-label={t.apiStatusSectionTitle}
      data-testid="api-status-strip"
      className="bg-white border border-slate-200 rounded-xl px-4 py-3 flex flex-wrap items-center gap-2.5 text-xs"
    >
      <span className="font-semibold text-slate-700 mr-1">{t.apiStatusSectionTitle}:</span>
      {services.map((svc) => (
        <div
          key={svc.name}
          title={svc.statusReason}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border ${getStatusColor(svc.status)}`}
        >
          <span className="font-medium">{svc.name}</span>
          <span aria-hidden="true">·</span>
          <span>{t.apiStatuses[svc.status]}</span>
        </div>
      ))}
    </section>
  );
};
