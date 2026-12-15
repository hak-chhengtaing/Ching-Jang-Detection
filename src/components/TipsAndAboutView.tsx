import React from 'react';
import { BookOpen, ShieldCheck } from 'lucide-react';
import type { Language } from '../shared/types';
import { TRANSLATIONS } from '../shared/i18n';

interface TipsAndAboutViewProps {
  mode: 'tips' | 'about';
  language: Language;
  onChangeLanguage: (lang: Language) => void;
}

export const TipsAndAboutView: React.FC<TipsAndAboutViewProps> = ({
  mode,
  language,
  onChangeLanguage,
}) => {
  const t = TRANSLATIONS[language];

  if (mode === 'tips') {
    return (
      <section aria-label="Security tips" className="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-sky-700" aria-hidden="true" />
            <h1 className="text-xl font-semibold text-slate-900">{t.menuItems.tips}</h1>
          </div>
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
            <button
              type="button"
              onClick={() => onChangeLanguage('en')}
              className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                language === 'en' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
              }`}
            >
              English
            </button>
            <button
              type="button"
              onClick={() => onChangeLanguage('km')}
              className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                language === 'km' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
              }`}
            >
              ភាសាខ្មែរ
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {t.securityTips.map((tip, index) => (
            <article key={tip.title} className="border border-slate-200 rounded-lg p-5 space-y-2">
              <p className="text-xs font-mono text-slate-500">0{index + 1}.</p>
              <h2 className="text-base font-semibold text-slate-900">{tip.title}</h2>
              <p className="text-sm text-slate-600 leading-relaxed">{tip.summary}</p>
              <p className="text-xs font-medium text-sky-800 pt-1">{tip.action}</p>
            </article>
          ))}
        </div>
      </section>
    );
  }

  return (
    <section aria-label="About Ching Jang Detection" className="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
      <div className="border-b border-slate-200 pb-4 space-y-1">
        <div className="flex items-center gap-2.5">
          <BookOpen className="w-5 h-5 text-sky-700" aria-hidden="true" />
          <h1 className="text-xl font-semibold text-slate-900">{t.menuItems.about}</h1>
        </div>
        <p className="text-sm text-slate-600">
          {t.brandName} · {t.tagline} · {t.description}
        </p>
      </div>

      <div className="divide-y divide-slate-200">
        {t.aboutSections.map((sec) => (
          <div key={sec.title} className="py-5 first:pt-0 last:pb-0 space-y-1.5">
            <h2 className="text-base font-semibold text-slate-900">{sec.title}</h2>
            <p className="text-sm text-slate-600 leading-relaxed max-w-3xl">{sec.body}</p>
          </div>
        ))}
      </div>

      <div className="border-t border-slate-200 pt-5 space-y-2">
        <h2 className="text-sm font-semibold text-slate-900">
          {language === 'km' ? 'គោលការណ៍ផ្តល់ពិន្ទុហានិភ័យ (0–100)' : 'Risk Score Brackets (0–100)'}
        </h2>
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
          <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
            <span className="font-mono font-semibold text-slate-900">0–20</span>
            <p className="text-emerald-700 font-medium mt-1">{t.riskLevels.LOW}</p>
          </div>
          <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
            <span className="font-mono font-semibold text-slate-900">21–40</span>
            <p className="text-amber-700 font-medium mt-1">{t.riskLevels.POTENTIALLY_SUSPICIOUS}</p>
          </div>
          <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
            <span className="font-mono font-semibold text-slate-900">41–60</span>
            <p className="text-orange-700 font-medium mt-1">{t.riskLevels.MEDIUM}</p>
          </div>
          <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
            <span className="font-mono font-semibold text-slate-900">61–80</span>
            <p className="text-red-700 font-medium mt-1">{t.riskLevels.HIGH}</p>
          </div>
          <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
            <span className="font-mono font-semibold text-slate-900">81–100</span>
            <p className="text-red-800 font-medium mt-1">{t.riskLevels.CRITICAL}</p>
          </div>
        </div>
      </div>
    </section>
  );
};
