import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { ThemeToggle } from './ThemeToggle'
import { THEME_STORAGE_KEY, readStoredTheme } from '@/useTheme'

const DARK_QUERY = '(prefers-color-scheme: dark)'

let listeners: Set<() => void>
let systemDark: boolean

function installMatchMedia(): void {
  window.matchMedia = ((query: string) => ({
    matches: query === DARK_QUERY ? systemDark : false,
    media: query,
    onchange: null,
    addEventListener: (_event: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_event: string, listener: () => void) => listeners.delete(listener),
    addListener: (listener: () => void) => listeners.add(listener),
    removeListener: (listener: () => void) => listeners.delete(listener),
    dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
}

beforeEach(() => {
  localStorage.clear()
  document.documentElement.classList.remove('dark')
  listeners = new Set()
  systemDark = false
  installMatchMedia()
})

afterEach(() => {
  cleanup()
  localStorage.clear()
  document.documentElement.classList.remove('dark')
})

describe('theme', () => {
  it('defaults to system', () => {
    expect(readStoredTheme()).toBe('system')
    render(<ThemeToggle />)
    expect(screen.getByTestId('theme-system')).toHaveAttribute('aria-pressed', 'true')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
  })

  it('follows prefers-color-scheme under system and reacts to changes', () => {
    systemDark = true
    render(<ThemeToggle />)
    expect(document.documentElement.classList.contains('dark')).toBe(true)

    act(() => {
      systemDark = false
      for (const listener of listeners) listener()
    })
    expect(document.documentElement.classList.contains('dark')).toBe(false)
  })

  it('choosing dark adds the class and persists the choice', () => {
    render(<ThemeToggle />)
    fireEvent.click(screen.getByTestId('theme-dark'))

    expect(document.documentElement.classList.contains('dark')).toBe(true)
    expect(document.documentElement.style.colorScheme).toBe('dark')
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')
    expect(screen.getByTestId('theme-dark')).toHaveAttribute('aria-pressed', 'true')
  })

  it('applies a stored choice on boot', () => {
    localStorage.setItem(THEME_STORAGE_KEY, 'dark')
    render(<ThemeToggle />)

    expect(document.documentElement.classList.contains('dark')).toBe(true)
    expect(screen.getByTestId('theme-dark')).toHaveAttribute('aria-pressed', 'true')
  })

  it('ignores an unknown stored value and stays on system', () => {
    localStorage.setItem(THEME_STORAGE_KEY, 'purple')
    expect(readStoredTheme()).toBe('system')
  })
})
