import { Monitor, Moon, Sun, type LucideIcon } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { themeCopy } from '@/copy'
import { useTheme, type ThemeMode } from '@/useTheme'

const OPTIONS: Array<{ mode: ThemeMode; label: string; Icon: LucideIcon }> = [
  { mode: 'light', label: themeCopy.light, Icon: Sun },
  { mode: 'dark', label: themeCopy.dark, Icon: Moon },
  { mode: 'system', label: themeCopy.system, Icon: Monitor },
]

/** Three compact icon buttons; the current mode is pressed. */
export function ThemeToggle({ showLabels = false }: { showLabels?: boolean }) {
  const { mode, setMode } = useTheme()

  return (
    <div
      className="flex flex-wrap items-center gap-1"
      role="group"
      aria-label={themeCopy.label}
      data-testid="theme-toggle"
    >
      {OPTIONS.map(({ mode: option, label, Icon }) => (
        <Button
          key={option}
          type="button"
          size={showLabels ? 'sm' : 'icon'}
          variant={mode === option ? 'secondary' : 'ghost'}
          className={showLabels ? '' : 'size-7'}
          aria-label={label}
          aria-pressed={mode === option}
          hint={showLabels ? undefined : label}
          data-testid={`theme-${option}`}
          onClick={() => setMode(option)}
        >
          <Icon className="size-4" aria-hidden="true" />
          {showLabels && label}
        </Button>
      ))}
    </div>
  )
}
