import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { Composer } from './Composer'
import { chatService } from '@/hooks/useChatService'

const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])

function imageFile(name = 'shot.png', type = 'image/png', bytes = PNG): File {
  const file = new File([bytes], name, { type })
  // jsdom's File has no arrayBuffer in some versions; the component only needs
  // the bytes it can read.
  Object.defineProperty(file, 'arrayBuffer', {
    value: async () =>
      bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  })
  return file
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('Composer image sending', () => {
  it('sends a selected image as standard base64 without text', async () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile()] },
    })
    expect(screen.getByTestId('composer-image-selected')).toHaveTextContent('shot.png')

    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() =>
      expect(send).toHaveBeenCalledWith('', { data_base64: 'iVBORw0KGgo=' }, undefined, undefined),
    )
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()
  })

  it('sends text and an image together and keeps the text in the request', async () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-input'), { target: { value: '看图' } })
    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile()] },
    })
    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() =>
      expect(send).toHaveBeenCalledWith(
        '看图',
        { data_base64: 'iVBORw0KGgo=' },
        undefined,
        undefined,
      ),
    )
  })

  it('rejects an unsupported media type before sending', () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile('notes.txt', 'text/plain', new Uint8Array([1]))] },
    })
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('仅支持')
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()
    expect(screen.getByTestId('send-button')).toBeDisabled()
    expect(send).not.toHaveBeenCalled()
  })

  it('rejects an image over the 8 MB limit', () => {
    render(<Composer disabled={false} />)
    const tooLarge = imageFile('big.png', 'image/png', new Uint8Array(8 * 1024 * 1024 + 1))

    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [tooLarge] },
    })

    expect(screen.getByTestId('composer-hint')).toHaveTextContent('8 MB')
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()
  })

  it('keeps the image when the server read fails', async () => {
    const send = vi.spyOn(chatService, 'send').mockRejectedValue(new Error('network'))
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile()] },
    })
    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() => expect(send).toHaveBeenCalled())
    expect(screen.getByTestId('composer-image-selected')).toBeInTheDocument()
  })
})

/**
 * Dispatches one paste carrying the given clipboard shape.
 *
 * jsdom 30 has no `DataTransfer`, so the clipboard is a plain object defined on
 * the event. React reads `clipboardData` off the native event, which is exactly
 * the property a real paste carries.
 */
function paste(
  node: HTMLElement,
  { files = [], text = '' }: { files?: File[]; text?: string },
): Event {
  const event = new Event('paste', { bubbles: true, cancelable: true })
  Object.defineProperty(event, 'clipboardData', {
    value: {
      items: files.map((file) => ({
        kind: 'file',
        type: file.type,
        getAsFile: () => file,
      })),
      getData: (type: string) => (type === 'text/plain' ? text : ''),
    },
  })
  fireEvent(node, event)
  return event
}

describe('Composer clipboard paste', () => {
  it('attaches a pasted clipboard image and claims the paste', async () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    const event = paste(screen.getByTestId('composer-input'), {
      files: [imageFile('', 'image/png')],
      text: '',
    })

    expect(event.defaultPrevented).toBe(true)
    expect(screen.getByTestId('composer-image-selected')).toHaveTextContent('剪贴板图片')
    fireEvent.click(screen.getByTestId('send-button'))
    await waitFor(() =>
      expect(send).toHaveBeenCalledWith('', { data_base64: 'iVBORw0KGgo=' }, undefined, undefined),
    )
  })

  it('keeps the ordinary text paste when the clipboard carries text and an image', async () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    const event = paste(screen.getByTestId('composer-input'), {
      files: [imageFile('shot.png')],
      text: '图文一起',
    })

    // The browser still inserts the text; only the image side is handled here.
    expect(event.defaultPrevented).toBe(false)
    expect(screen.getByTestId('composer-image-selected')).toHaveTextContent('shot.png')
    fireEvent.change(screen.getByTestId('composer-input'), { target: { value: '图文一起' } })
    fireEvent.click(screen.getByTestId('send-button'))
    await waitFor(() =>
      expect(send).toHaveBeenCalledWith(
        '图文一起',
        { data_base64: 'iVBORw0KGgo=' },
        undefined,
        undefined,
      ),
    )
  })

  it('leaves a plain text paste completely untouched', () => {
    render(<Composer disabled={false} />)

    const event = paste(screen.getByTestId('composer-input'), { text: '只有文字' })

    expect(event.defaultPrevented).toBe(false)
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()
    expect(screen.getByTestId('send-button')).toBeDisabled()
  })

  it('refuses a second pasted image instead of silently replacing the first', () => {
    render(<Composer disabled={false} />)
    const input = screen.getByTestId('composer-input')

    paste(input, { files: [imageFile('first.png')] })
    const second = paste(input, { files: [imageFile('second.png')] })

    expect(second.defaultPrevented).toBe(true)
    expect(screen.getByTestId('composer-image-selected')).toHaveTextContent('first.png')
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('已附带一张图片')
  })

  it('rejects an unsupported pasted type and an oversized one', () => {
    render(<Composer disabled={false} />)
    const input = screen.getByTestId('composer-input')

    paste(input, { files: [imageFile('notes.txt', 'text/plain', new Uint8Array([1]))] })
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('仅支持')
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()

    paste(input, {
      files: [imageFile('big.png', 'image/png', new Uint8Array(8 * 1024 * 1024 + 1))],
    })
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('8 MB')
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()
  })

  it('ignores a paste while the composer is disabled', () => {
    render(<Composer disabled hint="未选择会话" />)

    const event = paste(screen.getByTestId('composer-input'), { files: [imageFile()] })

    expect(event.defaultPrevented).toBe(false)
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('未选择会话')
  })

  it('sends once when the user presses send twice while the first send is in flight', async () => {
    let resolve: ((accepted: boolean) => void) | undefined
    const send = vi.spyOn(chatService, 'send').mockImplementation(
      () => new Promise<boolean>((done) => (resolve = done)),
    )
    render(<Composer disabled={false} />)

    paste(screen.getByTestId('composer-input'), { files: [imageFile()] })
    fireEvent.click(screen.getByTestId('send-button'))
    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() => expect(send).toHaveBeenCalledTimes(1))
    expect(screen.getByTestId('send-button')).toBeDisabled()
    resolve?.(true)
    await waitFor(() => expect(screen.queryByTestId('composer-image-selected')).toBeNull())
  })
})

describe('Composer async send safety', () => {
  it('keeps text typed while an image send is in flight', async () => {
    let resolve: ((accepted: boolean) => void) | undefined
    const send = vi.spyOn(chatService, 'send').mockImplementation(
      () => new Promise<boolean>((done) => (resolve = done)),
    )
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-input'), { target: { value: '看图' } })
    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile()] },
    })
    fireEvent.click(screen.getByTestId('send-button'))
    await waitFor(() => expect(send).toHaveBeenCalledTimes(1))

    // The user keeps typing while the base64 encode and the request are in
    // flight; only the text that was sent may be cleared.
    fireEvent.change(screen.getByTestId('composer-input'), {
      target: { value: '看图，补充一句' },
    })
    resolve?.(true)

    await waitFor(() => expect(screen.queryByTestId('composer-image-selected')).toBeNull())
    expect(screen.getByTestId('composer-input')).toHaveValue('看图，补充一句')
  })

  it('does not send when the conversation changed while the image was read', async () => {
    vi.spyOn(chatService, 'currentTarget').mockReturnValue({ token: 'session-old', peer: 'lisi' })
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(false)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-input'), { target: { value: '给旧会话' } })
    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile()] },
    })
    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() => expect(send).toHaveBeenCalled())
    expect(send).toHaveBeenCalledWith(
      '给旧会话',
      { data_base64: 'iVBORw0KGgo=' },
      undefined,
      { token: 'session-old', peer: 'lisi' },
    )
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('会话已切换')
    expect(screen.getByTestId('composer-image-selected')).toBeInTheDocument()
    expect(screen.getByTestId('composer-input')).toHaveValue('给旧会话')
  })
})

describe('Composer presentation', () => {
  it('keeps the editor, the attachments and the send control in one bordered box', () => {
    render(<Composer disabled={false} />)

    const form = screen.getByTestId('composer-form')
    expect(form).toHaveClass('rounded-2xl', 'border')
    expect(form.contains(screen.getByTestId('composer-input'))).toBe(true)
    expect(form.contains(screen.getByTestId('pick-image-button'))).toBe(true)
    expect(form.contains(screen.getByTestId('pick-file-button'))).toBe(true)
    expect(form.contains(screen.getByTestId('send-button'))).toBe(true)
    // The editor is tall enough for a few lines, not a single strip.
    const input = screen.getByTestId('composer-input')
    expect(input).toHaveClass('min-h-20')
    // The box around it draws the border; the editor itself has none.
    expect(input).toHaveClass('border-0')
  })

  it('shows where the keyboard is, in the editor and around the box', () => {
    render(<Composer disabled={false} />)

    const form = screen.getByTestId('composer-form')
    const input = screen.getByTestId('composer-input')

    // The editor keeps a visible focus ring instead of suppressing it.
    expect(input).toHaveClass('focus-visible:ring-2')
    expect(input).not.toHaveClass('focus-visible:ring-0')
    // The box around it reacts to the focus inside it.
    expect(form).toHaveClass('focus-within:border-ring')
    expect(form).toHaveClass('focus-within:ring-2')
  })

  it('puts the attachment controls and the send control in one toolbar row', () => {
    render(<Composer disabled={false} />)

    const send = screen.getByTestId('send-button')
    const pickImage = screen.getByTestId('pick-image-button')
    const pickFile = screen.getByTestId('pick-file-button')

    const toolbar = send.parentElement as HTMLElement
    expect(toolbar.contains(pickImage)).toBe(true)
    expect(toolbar.contains(pickFile)).toBe(true)
    expect(toolbar).toHaveClass('flex', 'items-center', 'justify-between')
  })

  it('shows a selected image inside the editor box with a removable attachment', async () => {
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile('shot.png')] },
    })

    const preview = screen.getByTestId('composer-image-selected')
    expect(screen.getByTestId('composer-form').contains(preview)).toBe(true)
    expect(preview).toHaveTextContent('shot.png')
    expect(screen.getByTestId('composer-image-preview')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('composer-image-remove'))
    expect(screen.queryByTestId('composer-image-selected')).toBeNull()
  })

  it('names a selected file inside the editor box and lets it be removed', () => {
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile('report.pdf', 'application/pdf', new Uint8Array([1, 2, 3]))] },
    })

    const preview = screen.getByTestId('composer-file-selected')
    expect(screen.getByTestId('composer-form').contains(preview)).toBe(true)
    expect(preview).toHaveTextContent('report.pdf')
    expect(preview.querySelector('img')).toBeNull()

    fireEvent.click(screen.getByTestId('composer-file-remove'))
    expect(screen.queryByTestId('composer-file-selected')).toBeNull()
  })

  it('keeps the image preview a thumbnail rather than a full-size picture', () => {
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile('shot.png')] },
    })

    expect(screen.getByTestId('composer-image-preview')).toHaveClass('size-12', 'object-cover')
  })
})

describe('Composer file sending', () => {
  it('sends a selected ordinary file with its name and bytes', async () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile('report.pdf', 'application/pdf', new Uint8Array([1, 2, 3]))] },
    })
    expect(screen.getByTestId('composer-file-selected')).toHaveTextContent('report.pdf')

    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() =>
      expect(send).toHaveBeenCalledWith(
        '',
        undefined,
        { file_name: 'report.pdf', data_base64: 'AQID' },
        undefined,
      ),
    )
    expect(screen.queryByTestId('composer-file-selected')).toBeNull()
  })

  it('sends text and a file together and keeps the text in the request', async () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-input'), { target: { value: '请查收' } })
    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile('a.txt', 'text/plain', new Uint8Array([9]))] },
    })
    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() =>
      expect(send).toHaveBeenCalledWith(
        '请查收',
        undefined,
        { file_name: 'a.txt', data_base64: 'CQ==' },
        undefined,
      ),
    )
  })

  it('rejects a file over the 16 MB limit and an empty file', () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile('big.bin', '', new Uint8Array(16 * 1024 * 1024 + 1))] },
    })
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('16 MB')
    expect(screen.queryByTestId('composer-file-selected')).toBeNull()
    expect(send).not.toHaveBeenCalled()

    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile('empty.bin', '', new Uint8Array(0))] },
    })
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('不能发送空文件')
    expect(screen.queryByTestId('composer-file-selected')).toBeNull()
  })

  it('sends a file whose name is exactly the upload codec bound', () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    const exact = 'a'.repeat(123) + '.txt' // 127 UTF-16 code units
    expect(exact).toHaveLength(127)
    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile(exact, 'text/plain', new Uint8Array([1]))] },
    })
    expect(screen.getByTestId('composer-file-selected')).toHaveTextContent(exact)
    expect(send).not.toHaveBeenCalled()
  })

  it('refuses a file name above the upload codec bound', () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    const over = 'a'.repeat(124) + '.txt' // 128 code units
    expect(over).toHaveLength(128)
    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile(over, 'text/plain', new Uint8Array([1]))] },
    })
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('127')
    expect(screen.queryByTestId('composer-file-selected')).toBeNull()
    expect(send).not.toHaveBeenCalled()
  })

  it('refuses to send an image and a file together', async () => {
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(true)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-image-input'), {
      target: { files: [imageFile()] },
    })
    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile('a.txt', 'text/plain', new Uint8Array([1]))] },
    })
    fireEvent.click(screen.getByTestId('send-button'))

    expect(send).not.toHaveBeenCalled()
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('一次只能发送一个附件')
    expect(screen.getByTestId('composer-image-selected')).toBeInTheDocument()
    expect(screen.getByTestId('composer-file-selected')).toBeInTheDocument()
  })

  it('does not send when the conversation changed while the file was read', async () => {
    vi.spyOn(chatService, 'currentTarget').mockReturnValue({ token: 'session-old', peer: 'lisi' })
    const send = vi.spyOn(chatService, 'send').mockResolvedValue(false)
    render(<Composer disabled={false} />)

    fireEvent.change(screen.getByTestId('composer-input'), { target: { value: '给旧会话' } })
    fireEvent.change(screen.getByTestId('composer-file-input'), {
      target: { files: [imageFile('b.txt', 'text/plain', new Uint8Array([1]))] },
    })
    fireEvent.click(screen.getByTestId('send-button'))

    await waitFor(() => expect(send).toHaveBeenCalled())
    expect(send).toHaveBeenCalledWith(
      '给旧会话',
      undefined,
      { file_name: 'b.txt', data_base64: 'AQ==' },
      { token: 'session-old', peer: 'lisi' },
    )
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('会话已切换')
    expect(screen.getByTestId('composer-file-selected')).toBeInTheDocument()
    expect(screen.getByTestId('composer-input')).toHaveValue('给旧会话')
  })
})
