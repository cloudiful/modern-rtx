/**
 * Light / dark / system theme.
 *
 * The palette itself lives in `assets/css/main.css` (`.dark`); this hook only
 * decides which class `<html>` carries. The stored mode is read again by the
 * inline boot script in `index.html`, so the first paint already has the right
 * palette.
 */

import { useCallback, useEffect, useState } from 'react'

/** The three selectable modes. */
export type ThemeMode = 'light' | 'dark' | 'system'

/** Namespaced preference key. */
export const THEME_STORAGE_KEY = 'modern-rtx.theme.v1'

const DARK_QUERY = '(prefers-color-scheme: dark)'

function isThemeMode(value: unknown): value is ThemeMode {
  return value === 'light' || value === 'dark' || value === 'system'
}

/** The stored mode, or `system` when nothing valid is stored. */
export function readStoredTheme(): ThemeMode {
  try {
    const value = globalThis.localStorage?.getItem(THEME_STORAGE_KEY)
    return isThemeMode(value) ? value : 'system'
  } catch {
    return 'system'
  }
}

/** Whether the operating system currently asks for a dark palette. */
export function systemPrefersDark(): boolean {
  try {
    return (
      typeof globalThis.matchMedia === 'function' && globalThis.matchMedia(DARK_QUERY).matches
    )
  } catch {
    return false
  }
}

/** The palette a mode resolves to right now. */
export function resolveTheme(mode: ThemeMode): 'light' | 'dark' {
  if (mode === 'system') return systemPrefersDark() ? 'dark' : 'light'
  return mode
}

/**
 * Apply a mode to the document root.
 *
 * `color-scheme` makes native controls (inputs, scrollbars) follow the palette
 * too, instead of staying light inside a dark page.
 */
export function applyTheme(mode: ThemeMode): void {
  const dark = resolveTheme(mode) === 'dark'
  const root = globalThis.document?.documentElement
  if (!root) return
  root.classList.toggle('dark', dark)
  root.style.colorScheme = dark ? 'dark' : 'light'
}

/** Current mode plus a setter that persists the choice. */
export function useTheme(): { mode: ThemeMode; setMode: (mode: ThemeMode) => void } {
  const [mode, setModeState] = useState<ThemeMode>(readStoredTheme)

  useEffect(() => {
    applyTheme(mode)
    if (mode !== 'system') return
    if (typeof globalThis.matchMedia !== 'function') return
    const query = globalThis.matchMedia(DARK_QUERY)
    const onChange = (): void => applyTheme('system')
    query.addEventListener?.('change', onChange)
    return () => query.removeEventListener?.('change', onChange)
  }, [mode])

  const setMode = useCallback((next: ThemeMode): void => {
    setModeState(next)
    try {
      globalThis.localStorage?.setItem(THEME_STORAGE_KEY, next)
    } catch {
      // A full or unavailable store must not break the toggle.
    }
  }, [])

  return { mode, setMode }
}
