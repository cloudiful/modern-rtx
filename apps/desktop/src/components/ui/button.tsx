import { createContext, useContext, type ComponentProps } from 'react'
import { Tooltip, TooltipContent, TooltipTrigger } from '@cloudiful/ui/tooltip'
import { Button as SharedButton } from '@cloudiful/ui/controls'
import { cn } from 'cn'

const sizes = {
  default: 'h-8 gap-1.5 px-2.5 text-sm',
  xs: 'h-6 gap-1 px-2 text-xs',
  sm: 'h-7 gap-1 px-2.5 text-[0.8rem]',
  icon: 'size-8 p-0',
  'icon-xs': 'size-6 p-0',
  'icon-sm': 'size-7 p-0',
}

export const IconHelp = createContext(false)

export function Button({ size = 'default', className, hint, ...props }: ComponentProps<typeof SharedButton> & {
  size?: keyof typeof sizes
  hint?: string
}) {
  const showHint = useContext(IconHelp) && hint && !props.disabled && !props.loading
  const button = (
    <SharedButton
      title={showHint ? undefined : hint}
      {...props}
      className={cn('shrink-0 whitespace-nowrap [&_svg]:shrink-0 [&_svg:not([class*="size-"])]:size-4', sizes[size], className)}
    />
  )
  if (!showHint) return button
  return (
    <Tooltip>
      <TooltipTrigger asChild>{button}</TooltipTrigger>
      <TooltipContent collisionPadding={8}>{hint}</TooltipContent>
    </Tooltip>
  )
}
