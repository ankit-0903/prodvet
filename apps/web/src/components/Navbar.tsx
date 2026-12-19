"use client";

import Image from "next/image";
import Link from "next/link";
import { useEffect, useState } from "react";
import {
  fetchCurrentUser,
  getGitHubLoginUrl,
  logoutUser,
  type UserProfile,
} from "../lib/api";

export function Navbar() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [signingOut, setSigningOut] = useState(false);
  const [signOutError, setSignOutError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchCurrentUser()
      .then((current) => {
        if (active) setUser(current);
      })
      .catch(() => {
        if (active) setUser(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  async function handleLogout() {
    setSignOutError(null);
    setSigningOut(true);
    try {
      await logoutUser();
      setUser(null);
      window.location.href = "/";
    } catch (err) {
      setSignOutError(
        err instanceof Error ? err.message : "Sign out failed. Please try again.",
      );
      setSigningOut(false);
    }
  }

  return (
    <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
        <div className="flex items-center gap-6">
          <Link
            href="/"
            className="text-base font-semibold tracking-tight text-slate-100"
          >
            Prod<span className="text-emerald-400">Vet</span>
          </Link>
          <nav className="flex items-center gap-4 text-sm text-slate-400">
            <Link href="/dashboard" className="transition hover:text-slate-100">
              Dashboard
            </Link>
          </nav>
        </div>

        <div className="flex flex-col items-end gap-1">
          <div className="flex items-center gap-3">
            {loading ? (
              <span className="h-8 w-28 animate-pulse rounded-lg bg-slate-800" />
            ) : user ? (
              <>
                <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900 px-3 py-1 text-xs text-slate-200">
                  {user.avatarUrl ? (
                    <Image
                      src={user.avatarUrl}
                      alt={user.username}
                      width={20}
                      height={20}
                      className="rounded-full"
                    />
                  ) : (
                    <span className="flex h-5 w-5 items-center justify-center rounded-full bg-emerald-500/20 text-[10px] font-semibold text-emerald-300">
                      {user.username.slice(0, 1).toUpperCase()}
                    </span>
                  )}
                  <span>@{user.username}</span>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  disabled={signingOut}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white disabled:opacity-50"
                >
                  {signingOut ? "Signing out..." : "Sign out"}
                </button>
              </>
            ) : (
              <a
                href={getGitHubLoginUrl()}
                className="rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
              >
                Sign in with GitHub
              </a>
            )}
          </div>
          {signOutError ? (
            <p className="text-[11px] text-rose-400" role="alert">
              {signOutError}
            </p>
          ) : null}
        </div>
      </div>
    </header>
  );
}
