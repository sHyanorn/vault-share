import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import { takeInvitation } from './account/invitation.ts'
import App from './App.tsx'
import { sweepDownloads } from './share/kept.ts'

takeInvitation()
sweepDownloads()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
