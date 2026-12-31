// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { PassThrough } from 'node:stream'

import { Box, renderSync } from '@hermes/ink'
import React from 'react'
import { describe, expect, it } from 'vitest'

import { Md } from '../components/markdown.js'
import { parseStreamingCodeTail, splitStableBlocks, StreamingMd } from '../components/streamingMarkdown.js'
import { boundedLiveRenderText, splitBoundedLiveBanner, stripAnsi } from '../lib/text.js'
import { DEFAULT_THEME } from '../theme.js'

const BEL = String.fromCharCode(7)
const ESC = String.fromCharCode(27)
const CSI_RE = new RegExp(`${ESC}\\[[0-?]*[ -/]*[@-~]`, 'g')
const OSC_RE = new RegExp(`${ESC}\\][\\s\\S]*?(?:${BEL}|${ESC}\\\\)`, 'g')

const toPlainLines = (raw: string) =>
  raw
    .replace(OSC_RE, '')
    .split('\n')
    .map(line => stripAnsi(line).replace(CSI_RE, '').trimEnd())
    .filter((line, i, arr) => i < arr.length - 1 || line.length > 0)

const renderNode = (node: React.ReactNode, columns = 100) => {
  const stdout = Object.assign(new PassThrough(), { columns, isTTY: false, rows: 400 })
  const stdin = Object.assign(new PassThrough(), { isTTY: false })
  const stderr = Object.assign(new PassThrough(), { isTTY: false })
  let output = ''

  stdout.on('data', chunk => {
    output += chunk.toString()
  })

  const instance = renderSync(node, {
    patchConsole: false,
    stderr: stderr as NodeJS.WriteStream,
    stdin: stdin as NodeJS.ReadStream,
    stdout: stdout as NodeJS.WriteStream
  })

  const lines = toPlainLines(output)
  instance.unmount()
  instance.cleanup()

  return lines
}

describe('splitBoundedLiveBanner and boundedLiveRenderText', () => {
  it('returns null banner for normal text and malformed banner lines', () => {
    expect(splitBoundedLiveBanner('plain paragraph')).toEqual({ banner: null, body: 'plain paragraph' })
    expect(splitBoundedLiveBanner('[showing live tail; omitted 5 lines]')).toEqual({
      banner: null,
      body: '[showing live tail; omitted 5 lines]'
    })
    expect(splitBoundedLiveBanner('[showing live tail; omitted 5 lines\nbody')).toEqual({
      banner: null,
      body: '[showing live tail; omitted 5 lines\nbody'
    })
    expect(splitBoundedLiveBanner('[showing live tail; omitted 5] extra\nbody')).toEqual({
      banner: null,
      body: '[showing live tail; omitted 5] extra\nbody'
    })
  })

  it('splits line+char and char-only banners produced by boundedLiveRenderText', () => {
    const lineBounded = boundedLiveRenderText(['a', 'b', 'c', 'd'].join('\n'), { maxChars: 100, maxLines: 2 })
    const splitLines = splitBoundedLiveBanner(lineBounded)

    expect(splitLines.banner).toContain('[showing live tail; omitted 2 lines')
    expect(splitLines.body).toBe('c\nd')

    const charBounded = boundedLiveRenderText('abcdefghij', { maxChars: 4, maxLines: 10 })
    const splitChars = splitBoundedLiveBanner(charBounded)

    expect(splitChars.banner).toBe('[showing live tail; omitted 6 chars]')
    expect(splitChars.body).toBe('ghij')
  })

  it('handles zero line budget and short text within budget', () => {
    expect(boundedLiveRenderText('short\ntext', { maxChars: 100, maxLines: 2 })).toBe('short\ntext')
    expect(boundedLiveRenderText('a\nb', { maxChars: 100, maxLines: 0 })).toContain('[showing live tail; omitted')
  })
})

describe('splitStableBlocks', () => {
  it('returns empty blocks when no blank line exists', () => {
    expect(splitStableBlocks('single paragraph\nnext line')).toEqual({
      blocks: [],
      tail: 'single paragraph\nnext line'
    })
  })

  it('keys duplicate blocks uniquely and skips blank-only chunks', () => {
    const text = '\n\n---\n\nalpha\n\n---\n\n\n---\n\ntail'
    const { blocks, tail } = splitStableBlocks(text)

    expect(blocks).toEqual([
      { block: '---\n\n', key: '---\n\n' },
      { block: 'alpha\n\n', key: 'alpha\n\n' },
      { block: '---\n\n', key: '---\n\n#2' },
      { block: '---\n\n', key: '---\n\n#3' }
    ])
    expect(tail).toBe('tail')
  })

  it('never splits blank lines inside fenced code or display math blocks', () => {
    const text = 'intro\n\n```ts\na()\n\nb()\n```\n\n$$\nx\n\ny\n$$\n\n\\[\nz\n\nw'
    const { blocks, tail } = splitStableBlocks(text)

    expect(blocks.map(b => b.block)).toEqual(['intro\n\n', '```ts\na()\n\nb()\n```\n\n', '$$\nx\n\ny\n$$\n\n'])
    expect(tail).toBe('\\[\nz\n\nw')
  })
})

describe('parseStreamingCodeTail', () => {
  it('returns null for empty, plain prose, nested markdown fences, and closed fences with trailing content', () => {
    expect(parseStreamingCodeTail('')).toBeNull()
    expect(parseStreamingCodeTail('just prose')).toBeNull()
    expect(parseStreamingCodeTail('```md\n# heading')).toBeNull()
    expect(parseStreamingCodeTail('```markdown\n# heading')).toBeNull()
    expect(parseStreamingCodeTail('```ts\nconst x = 1\n```\n')).toBeNull()
    expect(parseStreamingCodeTail('```ts\nconst x = 1\n```\nafter')).toBeNull()
    expect(parseStreamingCodeTail('```ts\n```\nafter')).toBeNull()
    expect(parseStreamingCodeTail('~~~py\nx = 1\n~~~\nafter')).toBeNull()
  })

  it('parses open backtick, tilde, 4-backtick, header-only, and final-line closed fences', () => {
    expect(parseStreamingCodeTail('```ts')).toEqual({ lang: 'ts', lines: [] })
    expect(parseStreamingCodeTail('```ts\n')).toEqual({ lang: 'ts', lines: [''] })
    expect(parseStreamingCodeTail('```ts\nconst x = 1\nconst y = 2')).toEqual({
      lang: 'ts',
      lines: ['const x = 1', 'const y = 2']
    })
    expect(parseStreamingCodeTail('```ts\nconst x = 1\n```')).toEqual({
      lang: 'ts',
      lines: ['const x = 1']
    })
    expect(parseStreamingCodeTail('~~~python\nx = 1\ny = 2')).toEqual({
      lang: 'python',
      lines: ['x = 1', 'y = 2']
    })
    expect(parseStreamingCodeTail('````ts\n```\nstill code')).toEqual({
      lang: 'ts',
      lines: ['```', 'still code']
    })
  })
})

describe('StreamingMd rendering and parity', () => {
  it('transitions cleanly from single paragraph to multiple blocks across rerenders', () => {
    const stdout = Object.assign(new PassThrough(), { columns: 80, isTTY: false, rows: 40 })
    const stdin = Object.assign(new PassThrough(), { isTTY: false })
    const stderr = Object.assign(new PassThrough(), { isTTY: false })
    const frames: string[] = []

    stdout.on('data', chunk => {
      frames.push(chunk.toString())
    })

    const element = (text: string) =>
      React.createElement(Box, { width: 80 }, React.createElement(StreamingMd, { t: DEFAULT_THEME, text }))

    const instance = renderSync(element('first paragraph'), {
      patchConsole: false,
      stderr: stderr as NodeJS.WriteStream,
      stdin: stdin as NodeJS.ReadStream,
      stdout: stdout as NodeJS.WriteStream
    })

    try {
      instance.rerender(element('first paragraph\n\nsecond paragraph'))
      instance.rerender(element('first paragraph\n\nsecond paragraph\n\n'))
    } finally {
      instance.unmount()
      instance.cleanup()
    }

    const joined = frames.map(f => toPlainLines(f).join('\n')).join('\n')

    expect(joined).toContain('first paragraph')
    expect(joined).toContain('second paragraph')
  })

  it('streams a 320-line bounded live tail with decoupled omission banner and exact tail content', () => {
    const full = Array.from(
      { length: 320 },
      (_, i) => `Paragraph line ${i}: discussing **performance** with \`token_${i}\`.\n`
    ).join('\n')

    const step1 = boundedLiveRenderText(full.slice(0, Math.floor(full.length * 0.85)))
    const step2 = boundedLiveRenderText(full)

    const out1 = renderNode(React.createElement(StreamingMd, { t: DEFAULT_THEME, text: step1 }))
    const out2 = renderNode(React.createElement(StreamingMd, { t: DEFAULT_THEME, text: step2 }))

    expect(out1[0]).toMatch(/^\[showing live tail; omitted \d+ lines \/ /)
    expect(out2[0]).toMatch(/^\[showing live tail; omitted \d+ lines \/ /)
    expect(out2[0]).not.toBe(out1[0])
    expect(out2.some(line => line.includes('Paragraph line 319:'))).toBe(true)

    const emptyBodyBanner = '[showing live tail; omitted 10 lines / 500 chars]\n'
    const bannerOnly = renderNode(React.createElement(StreamingMd, { t: DEFAULT_THEME, text: emptyBodyBanner }))

    expect(bannerOnly).toEqual(['[showing live tail; omitted 10 lines / 500 chars]'])
  })

  it('matches <Md> for 180-line open fenced TypeScript code, diff, plain, emoji, and nested markdown fences', () => {
    const codeBody = Array.from({ length: 180 }, (_, i) => `export const item${i}: number = ${i} // comment ${i}`).join(
      '\n'
    )

    const openTs = `Intro text\n\n\`\`\`typescript\n${codeBody}`

    const streamingTs = renderNode(React.createElement(StreamingMd, { t: DEFAULT_THEME, text: openTs }))
    const staticTs = renderNode(React.createElement(Md, { t: DEFAULT_THEME, text: openTs }))

    expect(streamingTs).toEqual(staticTs)
    expect(streamingTs.some(line => line.includes('─ typescript'))).toBe(true)
    expect(streamingTs.some(line => line.includes('export const item179: number = 179'))).toBe(true)

    const diffSample = '```diff\n@@ -1,2 +1,2 @@\n-old line\n+new line\n context\nplain'

    expect(renderNode(React.createElement(StreamingMd, { t: DEFAULT_THEME, text: diffSample }))).toEqual(
      renderNode(React.createElement(Md, { t: DEFAULT_THEME, text: diffSample }))
    )

    const plainFence = '```\nwarning \u26a0 plain text'

    expect(renderNode(React.createElement(StreamingMd, { t: DEFAULT_THEME, text: plainFence }))).toEqual(
      renderNode(React.createElement(Md, { t: DEFAULT_THEME, text: plainFence }))
    )

    const nestedMd = '```markdown\n# Nested Heading\n\n- bullet item'

    expect(renderNode(React.createElement(StreamingMd, { t: DEFAULT_THEME, text: nestedMd }))).toEqual(
      renderNode(React.createElement(Md, { t: DEFAULT_THEME, text: nestedMd }))
    )
  })
})
