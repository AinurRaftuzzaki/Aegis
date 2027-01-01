'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { logoutUser } from './api-client';

export interface SessionUser {
  id: string;
  email: string;
}

interface VaultSessionContextValue {
  user: SessionUser | null;
  encryptionKey: CryptoKey | null;
  isUnlocked: boolean;
  setUnlockedSession: (user: SessionUser, encryptionKey: CryptoKey) => void;
  lock: () => void;
  logout: () => Promise<void>;
}

const VaultSessionContext = createContext<VaultSessionContextValue | null>(null);

export function VaultSessionProvider({ children }: { children: ReactNode }) {
  // Key and user state live strictly in React memory — never in localStorage/sessionStorage.
  const [user, setUser] = useState<SessionUser | null>(null);
  const [encryptionKey, setEncryptionKey] = useState<CryptoKey | null>(null);

  const setUnlockedSession = useCallback((nextUser: SessionUser, nextKey: CryptoKey) => {
    setUser(nextUser);
    setEncryptionKey(nextKey);
  }, []);

  const lock = useCallback(() => {
    setEncryptionKey(null);
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutUser();
    } finally {
      setEncryptionKey(null);
      setUser(null);
    }
  }, []);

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
      isUnlocked: encryptionKey !== null && user !== null,
      setUnlockedSession,
      lock,
      logout,
    }),
    [user, encryptionKey, setUnlockedSession, lock, logout],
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
