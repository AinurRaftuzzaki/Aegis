'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { logoutUser } from './api-client';

export interface SessionUser {
  id: string;
  email: string;
}

export type LockReason = 'manual' | 'idle' | null;

const DEFAULT_IDLE_TIMEOUT_SECONDS = 300; // 5 minutes

interface VaultSessionContextValue {
  user: SessionUser | null;
  encryptionKey: CryptoKey | null;
  isUnlocked: boolean;
  lockReason: LockReason;
  idleTimeoutSeconds: number;
  idleSecondsRemaining: number;
  setIdleTimeoutSeconds: (seconds: number) => void;
  setUnlockedSession: (user: SessionUser, encryptionKey: CryptoKey) => void;
  clearSession: () => void;
  lock: (reason?: LockReason) => void;
  logout: () => Promise<void>;
}

const VaultSessionContext = createContext<VaultSessionContextValue | null>(null);

export function VaultSessionProvider({ children }: { children: ReactNode }) {
  // Key and user state live strictly in React memory — never in localStorage/sessionStorage.
  const [user, setUser] = useState<SessionUser | null>(null);
  const [encryptionKey, setEncryptionKey] = useState<CryptoKey | null>(null);
  const [lockReason, setLockReason] = useState<LockReason>(null);
  const [idleTimeoutSeconds, setIdleTimeoutSecondsState] = useState<number>(
    DEFAULT_IDLE_TIMEOUT_SECONDS,
  );
  const [idleSecondsRemaining, setIdleSecondsRemaining] = useState<number>(
    DEFAULT_IDLE_TIMEOUT_SECONDS,
  );
  const lastActivityRef = useRef<number>(Date.now());

  const isUnlocked = encryptionKey !== null && user !== null;

  const setUnlockedSession = useCallback(
    (nextUser: SessionUser, nextKey: CryptoKey) => {
      setUser(nextUser);
      setEncryptionKey(nextKey);
      setLockReason(null);
      lastActivityRef.current = Date.now();
      setIdleSecondsRemaining(idleTimeoutSeconds);
    },
    [idleTimeoutSeconds],
  );

  const lock = useCallback((reason: LockReason = 'manual') => {
    setEncryptionKey(null);
    setLockReason(reason);
  }, []);

  const clearSession = useCallback(() => {
    setEncryptionKey(null);
    setUser(null);
    setLockReason(null);
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutUser();
    } finally {
      clearSession();
    }
  }, [clearSession]);

  const setIdleTimeoutSeconds = useCallback((seconds: number) => {
    setIdleTimeoutSecondsState(seconds);
    lastActivityRef.current = Date.now();
    setIdleSecondsRemaining(seconds);
  }, []);

  // Track user activity & enforce idle auto-lock while vault is unlocked
  useEffect(() => {
    if (!isUnlocked) return;

    const resetActivity = () => {
      lastActivityRef.current = Date.now();
    };

    const events: Array<keyof WindowEventMap> = [
      'mousemove',
      'keydown',
      'pointerdown',
      'scroll',
      'touchstart',
    ];
    for (const evt of events) {
      window.addEventListener(evt, resetActivity, { passive: true });
    }

    const interval = setInterval(() => {
      const elapsedSeconds = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const remaining = Math.max(0, idleTimeoutSeconds - elapsedSeconds);
      setIdleSecondsRemaining(remaining);
      if (remaining === 0) {
        lock('idle');
      }
    }, 1000);

    return () => {
      clearInterval(interval);
      for (const evt of events) {
        window.removeEventListener(evt, resetActivity);
      }
    };
  }, [isUnlocked, idleTimeoutSeconds, lock]);

  // Clear in-memory key reference if the tab is closing/unloading.
  useEffect(() => {
    const handlePageHide = () => {
      setEncryptionKey(null);
    };
    window.addEventListener('pagehide', handlePageHide);
    return () => {
      window.removeEventListener('pagehide', handlePageHide);
    };
  }, []);

  const value = useMemo<VaultSessionContextValue>(
    () => ({
      user,
      encryptionKey,
      isUnlocked,
      lockReason,
      idleTimeoutSeconds,
      idleSecondsRemaining,
      setIdleTimeoutSeconds,
      setUnlockedSession,
      clearSession,
      lock,
      logout,
    }),
    [
      user,
      encryptionKey,
      isUnlocked,
      lockReason,
      idleTimeoutSeconds,
      idleSecondsRemaining,
      setIdleTimeoutSeconds,
      setUnlockedSession,
      clearSession,
      lock,
      logout,
    ],
  );

  return <VaultSessionContext.Provider value={value}>{children}</VaultSessionContext.Provider>;
}

export function useVaultSession(): VaultSessionContextValue {
  const ctx = useContext(VaultSessionContext);
  if (!ctx) {
    throw new Error('useVaultSession must be used inside VaultSessionProvider');
  }
  return ctx;
}
