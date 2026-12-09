import { useState } from 'react'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { devMockCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import { injectDevIncoming, setDevAttachmentFault, setDevConnection, setDevDirectory, setDevFault, type DevAttachmentFault, type DevDirectoryScenario, type DevMockInfo, type DevTextFault } from '@/services/devMock'

/**
 * Signed-in controls of the dev mock: inject a simulated peer message and
 * toggle the simulated connection state.
 *
 * Every request is authenticated with the caller's own session token. The
 * controls exist only when the server identified itself as the mock.
 */
export function DevMockControls({
  info,
  snapshot,
}: {
  info: DevMockInfo
  snapshot: ChatSnapshot
}) {
  const session = snapshot.session
  const me = session?.user.user_id
  const peers = info.accounts.filter((entry) => entry.user_id !== me)
  const [peer, setPeer] = useState(peers[0]?.user_id ?? '')
  const [text, setText] = useState('来自模拟对端的消息')
  const [status, setStatus] = useState('')
  const [busy, setBusy] = useState(false)
  const [scenario, setScenario] = useState<DevDirectoryScenario>('seeded')
  const [members, setMembers] = useState('300')
  const [departments, setDepartments] = useState('40')
  const [fault, setFault] = useState<DevTextFault | 'none'>('none')
  const [attachmentFault, setAttachmentFault] = useState<DevAttachmentFault | 'none'>('none')

  if (!session) return null

  async function inject(withImage: boolean, withFile = false): Promise<void> {
    if (busy || !peer) return
    setBusy(true)
    try {
      await injectDevIncoming(session!.endpoint, session!.token, {
        peer,
        text: text.trim() || (withImage ? '模拟图片' : withFile ? '模拟文件' : '模拟文本'),
        with_image: withImage,
        with_file: withFile,
      })
      setStatus(devMockCopy.injected)
      chatService.refreshSidebar()
    } catch {
      setStatus(devMockCopy.injectFailed)
    } finally {
      setBusy(false)
    }
  }

  async function toggleConnection(): Promise<void> {
    if (busy) return
    setBusy(true)
    try {
      await setDevConnection(session!.endpoint, session!.token, !snapshot.sessionConnected)
      chatService.refreshConnection()
      setStatus(
        snapshot.sessionConnected ? devMockCopy.disconnected : devMockCopy.connected,
      )
    } catch {
      setStatus(devMockCopy.connectionFailed)
    } finally {
      setBusy(false)
    }
  }

  async function applyDirectory(): Promise<void> {
    if (busy) return
    setBusy(true)
    try {
      await setDevDirectory(session!.endpoint, session!.token, {
        scenario,
        members: Number(members) || undefined,
        departments: Number(departments) || undefined,
      })
      setStatus(devMockCopy.directoryApplied)
      chatService.refreshSidebar()
    } catch {
      setStatus(devMockCopy.directoryFailed)
    } finally {
      setBusy(false)
    }
  }

  async function applyFault(): Promise<void> {
    if (busy) return
    setBusy(true)
    try {
      await setDevFault(
        session!.endpoint,
        session!.token,
        fault === 'none' ? null : fault,
      )
      setStatus(devMockCopy.faultApplied)
    } catch {
      setStatus(devMockCopy.faultFailed)
    } finally {
      setBusy(false)
    }
  }

  async function applyAttachmentFault(): Promise<void> {
    if (busy) return
    setBusy(true)
    try {
      await setDevAttachmentFault(
        session!.endpoint,
        session!.token,
        attachmentFault === 'none' ? null : attachmentFault,
      )
      setStatus(devMockCopy.attachmentFaultApplied)
    } catch {
      setStatus(devMockCopy.attachmentFaultFailed)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section
      className="flex min-w-0 flex-col gap-4 [&_select]:max-w-full"
      data-testid="dev-mock-controls"
      aria-label="DEV MOCK controls"
    >
      <div className="flex min-w-0 flex-col gap-2">
        <h3 className="text-xs font-medium text-muted-foreground">{devMockCopy.groupMessage}</h3>
        <div className="flex min-w-0 flex-wrap items-end gap-3">
          <div className="flex flex-col gap-1">
            <Label htmlFor="dev-peer">{devMockCopy.peerLabel}</Label>
            <select
              id="dev-peer"
              data-testid="dev-peer-picker"
              className="h-9 rounded-md border bg-transparent px-2 text-sm"
              value={peer}
              onChange={(event) => setPeer(event.target.value)}
            >
              {peers.map((entry) => (
                <option key={entry.user_id} value={entry.user_id}>
                  {entry.display_name} ({entry.user_id})
                </option>
              ))}
            </select>
          </div>
          <div className="flex min-w-48 flex-1 flex-col gap-1">
            <Label htmlFor="dev-text">{devMockCopy.textLabel}</Label>
            <Input
              id="dev-text"
              data-testid="dev-incoming-text"
              value={text}
              onChange={(event) => setText(event.target.value)}
            />
          </div>
        </div>
        <div className="flex min-w-0 flex-wrap gap-2">
          <Button
            data-testid="dev-inject-text"
            type="button"
            disabled={busy}
            onClick={() => void inject(false)}
          >
            {devMockCopy.injectText}
          </Button>
          <Button
            data-testid="dev-inject-image"
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={() => void inject(true)}
          >
            {devMockCopy.injectImage}
          </Button>
          <Button
            data-testid="dev-inject-file"
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={() => void inject(false, true)}
          >
            {devMockCopy.injectFile}
          </Button>
          <Button
            data-testid="dev-toggle-connection"
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => void toggleConnection()}
          >
            {snapshot.sessionConnected ? devMockCopy.disconnect : devMockCopy.connect}
          </Button>
        </div>
      </div>

      <div className="flex min-w-0 flex-col gap-2 border-t pt-3">
        <h3 className="text-xs font-medium text-muted-foreground">{devMockCopy.groupDirectory}</h3>
        <div className="flex min-w-0 flex-wrap items-end gap-3">
          <div className="flex flex-col gap-1">
            <Label htmlFor="dev-directory-scenario">{devMockCopy.directoryLabel}</Label>
            <select
              id="dev-directory-scenario"
              data-testid="dev-directory-scenario"
              className="h-9 rounded-md border bg-transparent px-2 text-sm"
              value={scenario}
              onChange={(event) => setScenario(event.target.value as DevDirectoryScenario)}
            >
              {(Object.keys(devMockCopy.directoryScenarios) as DevDirectoryScenario[]).map(
                (value) => (
                  <option key={value} value={value}>
                    {devMockCopy.directoryScenarios[value]}
                  </option>
                ),
              )}
            </select>
          </div>
          <div className="flex w-24 flex-col gap-1">
            <Label htmlFor="dev-directory-members">{devMockCopy.directoryMembers}</Label>
            <Input
              id="dev-directory-members"
              data-testid="dev-directory-members"
              inputMode="numeric"
              value={members}
              onChange={(event) => setMembers(event.target.value)}
            />
          </div>
          <div className="flex w-24 flex-col gap-1">
            <Label htmlFor="dev-directory-departments">{devMockCopy.directoryDepartments}</Label>
            <Input
              id="dev-directory-departments"
              data-testid="dev-directory-departments"
              inputMode="numeric"
              value={departments}
              onChange={(event) => setDepartments(event.target.value)}
            />
          </div>
        </div>
        <div className="flex min-w-0 flex-wrap gap-2">
          <Button
            data-testid="dev-directory-apply"
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={() => void applyDirectory()}
          >
            {devMockCopy.directoryApply}
          </Button>
        </div>
      </div>

      <div className="flex min-w-0 flex-col gap-2 border-t pt-3">
        <h3 className="text-xs font-medium text-muted-foreground">{devMockCopy.groupFaults}</h3>
        <div className="flex min-w-0 flex-wrap items-end gap-3">
          <div className="flex flex-col gap-1">
            <Label htmlFor="dev-fault">{devMockCopy.faultLabel}</Label>
            <select
              id="dev-fault"
              data-testid="dev-fault"
              className="h-9 rounded-md border bg-transparent px-2 text-sm"
              value={fault}
              onChange={(event) => setFault(event.target.value as DevTextFault | 'none')}
            >
              {(Object.keys(devMockCopy.faults) as Array<DevTextFault | 'none'>).map((value) => (
                <option key={value} value={value}>
                  {devMockCopy.faults[value]}
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-col gap-1">
            <Label htmlFor="dev-attachment-fault">{devMockCopy.attachmentFaultLabel}</Label>
            <select
              id="dev-attachment-fault"
              data-testid="dev-attachment-fault"
              className="h-9 rounded-md border bg-transparent px-2 text-sm"
              value={attachmentFault}
              onChange={(event) =>
                setAttachmentFault(event.target.value as DevAttachmentFault | 'none')
              }
            >
              {(Object.keys(devMockCopy.attachmentFaults) as Array<DevAttachmentFault | 'none'>).map(
                (value) => (
                  <option key={value} value={value}>
                    {devMockCopy.attachmentFaults[value]}
                  </option>
                ),
              )}
            </select>
          </div>
        </div>
        <div className="flex min-w-0 flex-wrap gap-2">
          <Button
            data-testid="dev-fault-apply"
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => void applyFault()}
          >
            {devMockCopy.faultApply}
          </Button>
          <Button
            data-testid="dev-attachment-fault-apply"
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => void applyAttachmentFault()}
          >
            {devMockCopy.attachmentFaultApply}
          </Button>
        </div>
      </div>

      <p className="text-xs text-muted-foreground" data-testid="dev-receipt-scope">
        {devMockCopy.receiptScope}
      </p>
      <span className="text-xs text-muted-foreground" data-testid="dev-mock-status">
        {status}
      </span>
    </section>
  )
}
