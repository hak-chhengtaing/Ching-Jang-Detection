import React, { useState } from 'react';
import { Loader2, Lock, Mail, UserPlus, LogIn } from 'lucide-react';
import type { Language } from '../shared/types';
import { TRANSLATIONS } from '../shared/i18n';

interface AuthFormCardProps {
  language: Language;
  initialMode?: 'login' | 'register';
  loading?: boolean;
  errorMessage?: string | null;
  onModeChange?: (mode: 'login' | 'register') => void;
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (name: string, email: string, password: string) => Promise<void>;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const AuthFormCard: React.FC<AuthFormCardProps> = ({
  language,
  initialMode = 'login',
  loading = false,
  errorMessage = null,
  onModeChange,
  onLogin,
  onRegister,
}) => {
  const t = TRANSLATIONS[language];
  const a = t.auth;
  const [mode, setMode] = useState<'login' | 'register'>(initialMode);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  const switchMode = (nextMode: 'login' | 'register') => {
    setMode(nextMode);
    setLocalError(null);
    onModeChange?.(nextMode);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loading) return;
    setLocalError(null);

    const trimmedEmail = email.trim();
    if (mode === 'register' && !name.trim()) {
      setLocalError(a.errNameRequired);
      return;
    }
    if (!EMAIL_RE.test(trimmedEmail)) {
      setLocalError(a.errInvalidEmail);
      return;
    }
    if (password.length < 6) {
      setLocalError(a.errPasswordLength);
      return;
    }
    if (mode === 'register' && password !== confirmPassword) {
      setLocalError(a.errPasswordMismatch);
      return;
    }

    if (mode === 'login') {
      await onLogin(trimmedEmail, password);
    } else {
      await onRegister(name.trim(), trimmedEmail, password);
    }
  };

  const activeError = localError || errorMessage;

  return (
    <div className="w-full max-w-md mx-auto text-left space-y-4">
      {/* Login / Register Mode Switcher */}
      <div
        role="tablist"
        aria-label="Authentication mode"
        className="grid grid-cols-2 gap-1 p-1 bg-slate-100 rounded-lg"
      >
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'login'}
          onClick={() => switchMode('login')}
          className={`px-3 py-2 text-xs font-medium rounded-md transition-colors ${
            mode === 'login'
              ? 'bg-white text-slate-900 shadow-xs'
              : 'text-slate-600 hover:text-slate-900'
          }`}
        >
          {a.loginTab}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'register'}
          onClick={() => switchMode('register')}
          className={`px-3 py-2 text-xs font-medium rounded-md transition-colors ${
            mode === 'register'
              ? 'bg-white text-slate-900 shadow-xs'
              : 'text-slate-600 hover:text-slate-900'
          }`}
        >
          {a.registerTab}
        </button>
      </div>

      <form onSubmit={(e) => void handleSubmit(e)} noValidate className="space-y-3.5">
        {mode === 'register' && (
          <div className="space-y-1">
            <label htmlFor={`auth-name-${initialMode}`} className="block text-xs font-medium text-slate-700">
              {a.fullNameLabel}
            </label>
            <input
              id={`auth-name-${initialMode}`}
              type="text"
              autoComplete="name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={a.fullNamePlaceholder}
              disabled={loading}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600 disabled:bg-slate-50"
            />
          </div>
        )}

        <div className="space-y-1">
          <label htmlFor={`auth-email-${initialMode}`} className="block text-xs font-medium text-slate-700">
            {a.emailLabel}
          </label>
          <div className="relative">
            <Mail
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              id={`auth-email-${initialMode}`}
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder={a.emailPlaceholder}
              disabled={loading}
              className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600 disabled:bg-slate-50"
            />
          </div>
        </div>

        <div className="space-y-1">
          <label htmlFor={`auth-password-${initialMode}`} className="block text-xs font-medium text-slate-700">
            {a.passwordLabel}
          </label>
          <div className="relative">
            <Lock
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              id={`auth-password-${initialMode}`}
              type="password"
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={a.passwordPlaceholder}
              disabled={loading}
              className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600 disabled:bg-slate-50"
            />
          </div>
        </div>

        {mode === 'register' && (
          <div className="space-y-1">
            <label htmlFor={`auth-confirm-${initialMode}`} className="block text-xs font-medium text-slate-700">
              {a.confirmPasswordLabel}
            </label>
            <div className="relative">
              <Lock
                className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                id={`auth-confirm-${initialMode}`}
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder={a.confirmPasswordPlaceholder}
                disabled={loading}
                className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600 disabled:bg-slate-50"
              />
            </div>
          </div>
        )}

        {activeError && (
          <p role="alert" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg p-2.5">
            {activeError}
          </p>
        )}

        <button
          type="submit"
          disabled={loading}
          className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-sky-700 hover:bg-sky-800 disabled:opacity-60 disabled:cursor-not-allowed rounded-lg transition-colors"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin shrink-0" aria-hidden="true" />
              <span>{mode === 'login' ? t.signingInLabel : t.registeringLabel}</span>
            </>
          ) : mode === 'login' ? (
            <>
              <LogIn className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{a.submitLogin}</span>
            </>
          ) : (
            <>
              <UserPlus className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{a.submitRegister}</span>
            </>
          )}
        </button>

        <div className="text-center pt-1">
          <button
            type="button"
            disabled={loading}
            onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
            className="text-xs font-medium text-sky-700 hover:underline disabled:opacity-50"
          >
            {mode === 'login' ? a.switchToRegister : a.switchToLogin}
          </button>
        </div>
      </form>
    </div>
  );
};
