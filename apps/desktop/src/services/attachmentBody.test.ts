import { describe, expect, it } from 'vitest'

import { displayBody } from './attachmentBody'

const FILE = { file_name: '季度报告 2026.pdf' }

function fileSpan(name: string, caption = ''): string {
  return `\u0018附件: ${name}\u0019${caption}`
}

function imageSpan(name: string, caption = ''): string {
  return `\u0018图片: ${name}\u0019${caption}`
}

describe('displayBody', () => {
  it('removes the matched leading file placeholder and keeps the caption', () => {
    expect(displayBody({ body: fileSpan(FILE.file_name, '请查收'), file: FILE })).toBe('请查收')
  })

  it('keeps the caption and surrounding whitespace exactly', () => {
    const caption = '  第一行\n第二行  '
    expect(displayBody({ body: fileSpan(FILE.file_name, caption), file: FILE })).toBe(caption)
  })

  it('matches an inbound path by its basename', () => {
    for (const name of [
      'C:\\docs\\季度报告 2026.pdf',
      '/home/peer/季度报告 2026.pdf',
      'a/b\\季度报告 2026.pdf',
    ]) {
      expect(displayBody({ body: fileSpan(name, 'see'), file: FILE })).toBe('see')
    }
  })

  it('keeps a span whose name differs from the stored name', () => {
    for (const name of ['other.pdf', '季度报告 2026.pdf.bak', '季度报告 2026.PDF', '']) {
      const body = fileSpan(name, 'caption')
      expect(displayBody({ body, file: FILE })).toBe(body)
    }
  })

  it('never trims or case-folds the stored name', () => {
    const stored = { file_name: ' report.pdf' }
    const matching = fileSpan(' report.pdf', 'ok')
    expect(displayBody({ body: matching, file: stored })).toBe('ok')
    const lookalike = fileSpan('report.pdf', 'no')
    expect(displayBody({ body: lookalike, file: stored })).toBe(lookalike)
  })

  it('removes an image placeholder on the label and non-empty name alone', () => {
    expect(
      displayBody({
        body: imageSpan('{b4d9c4c0-0000-4000-8000-000000000000}.png', '看图'),
        image: { content_type: 'image/png', byte_len: 4 },
      }),
    ).toBe('看图')
    const emptyName = imageSpan('', 'no')
    expect(
      displayBody({ body: emptyName, image: { content_type: 'image/png', byte_len: 4 } }),
    ).toBe(emptyName)
  })

  it('keeps a span of the wrong kind or without attachment metadata', () => {
    for (const body of [fileSpan(FILE.file_name, 'x'), imageSpan('a.png', 'x')]) {
      expect(displayBody({ body })).toBe(body)
      expect(displayBody({ body, image: null, file: null })).toBe(body)
    }
    const fileAsImage = fileSpan(FILE.file_name, 'x')
    expect(displayBody({ body: fileAsImage, image: { content_type: 'image/png' } })).toBe(
      fileAsImage,
    )
    const imageAsFile = imageSpan('a.png', 'x')
    expect(displayBody({ body: imageAsFile, file: FILE })).toBe(imageAsFile)
  })

  it('removes a matched span that has no caption', () => {
    expect(displayBody({ body: fileSpan(FILE.file_name), file: FILE })).toBe('')
  })

  it('keeps malformed and unrelated marker text', () => {
    for (const body of [
      '\u0018附件: 季度报告 2026.pdf',
      '\u0018附件: \u0019',
      '前文 \u0018附件: 季度报告 2026.pdf\u0019 caption',
      '\u0018附件：季度报告 2026.pdf\u0019 halfwidth colon',
      '\u0018图片: 季度报告 2026.pdf\u0019\u0018附件: 季度报告 2026.pdf\u0019',
    ]) {
      expect(displayBody({ body, file: FILE })).toBe(body)
    }
  })

  it('keeps a span whose name hides a control character or a nested marker', () => {
    const image = { content_type: 'image/png', byte_len: 4 }
    for (const body of [
      fileSpan('\u0007C:\\docs\\季度报告 2026.pdf', 'cap'),
      fileSpan('\u0085C:\\docs\\季度报告 2026.pdf', 'cap'),
      fileSpan('C:\\docs\\\u0018附件: 季度报告 2026.pdf', 'cap'),
      fileSpan('季度报告 2026.\u0000pdf', 'cap'),
      fileSpan('报告\u007f.pdf', 'cap'),
      fileSpan('报告\u0080.pdf', 'cap'),
      fileSpan('报告\u009f.pdf', 'cap'),
    ]) {
      expect(displayBody({ body, file: FILE })).toBe(body)
    }
    for (const body of [
      imageSpan('\u0007{a.png', 'cap'),
      imageSpan('a\u0018b.png', 'cap'),
      imageSpan('a\u001fb.png', 'cap'),
      imageSpan('a\u0085b.png', 'cap'),
      imageSpan('a\u009fb.png', 'cap'),
    ]) {
      expect(displayBody({ body, image })).toBe(body)
    }
  })

  it('still removes a valid name and preserves control characters after it', () => {
    const caption = 'caption\u0007\u0085\u0018not a span'
    expect(displayBody({ body: fileSpan(FILE.file_name, caption), file: FILE })).toBe(caption)
    expect(
      displayBody({
        body: imageSpan('{b4d9c4c0-0000-4000-8000-000000000000}.png', caption),
        image: { content_type: 'image/png', byte_len: 4 },
      }),
    ).toBe(caption)
  })

  it('accepts the boundary just above the control ranges', () => {
    expect(
      displayBody({
        body: imageSpan('\u00a0{a.png', 'ok'),
        image: { content_type: 'image/png', byte_len: 4 },
      }),
    ).toBe('ok')
    const stored = { file_name: '报告\u00a02026.pdf' }
    expect(displayBody({ body: fileSpan(stored.file_name, 'ok'), file: stored })).toBe('ok')
  })

  it('removes only the leading placeholder when a second one follows', () => {
    const second = fileSpan(FILE.file_name, '')
    expect(displayBody({ body: fileSpan(FILE.file_name, `caption ${second}`), file: FILE })).toBe(
      `caption ${second}`,
    )
  })

  it('returns a body without any placeholder unchanged', () => {
    for (const body of ['', 'plain text', '\u0019 stray close', '正文 \u0018 not a span']) {
      expect(displayBody({ body, file: FILE })).toBe(body)
    }
  })
})
