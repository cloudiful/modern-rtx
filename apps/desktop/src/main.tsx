import { StrictMode } from 'react'
import { TooltipProvider } from '@cloudiful/ui/tooltip'
import { IconHelp } from './components/ui/button'
import { createRoot } from 'react-dom/client'

import './assets/css/main.css'
import { App } from './App'
import { chatService } from './hooks/useChatService'

const container = document.getElementById('root')
if (!container) {
  throw new Error('missing #root container')
}

// Revalidate any persisted session before the first paint; `restore` sets the
// `restoring` flag synchronously, so the sign-in form never flashes for a user
// who is still signed in.
void chatService.restore()

createRoot(container).render(
  <StrictMode>
    <TooltipProvider>
      <IconHelp value={true}>
        <App />
      </IconHelp>
    </TooltipProvider>
  </StrictMode>,
)
