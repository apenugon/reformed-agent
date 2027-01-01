// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { Box } from '@hermes/ink'
import React from 'react'
import { describe, expect, it } from 'vitest'

import { renderToScreen } from '../../packages/hermes-ink/src/ink/render-to-screen.js'
import { cellAt, type Screen } from '../../packages/hermes-ink/src/ink/screen.js'
import { Md, renderHighlightedCode, stripInlineMarkup } from '../components/markdown.js'
import { DARK_THEME, LIGHT_THEME } from '../theme.js'

function screenLines(screen: Screen, height: number): string[] {
  const lines: string[] = []

  for (let y = 0; y < height; y++) {
    let row = ''

    for (let x = 0; x < screen.width; x++) {
      row += cellAt(screen, x, y).char
    }

    lines.push(row.trimEnd())
  }

  return lines
}

function findHyperlink(screen: Screen, height: number, url: string): boolean {
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < screen.width; x++) {
      if (cellAt(screen, x, y).hyperlink === url) {
        return true
      }
    }
  }

  return false
}

function withHyperlinksEnabled<T>(fn: () => T): T {
  const prev = process.env.TERM_PROGRAM
  process.env.TERM_PROGRAM = 'kitty'

  try {
    return fn()
  } finally {
    if (prev === undefined) {
      delete process.env.TERM_PROGRAM
    } else {
      process.env.TERM_PROGRAM = prev
    }
  }
}

const CODE_SAMPLE = [
  '```typescript',
  '// first comment line',
  '// second comment line',
  'export const n = 42;',
  '',
  'const longStr = "a long string literal with spaces that triggers token fallback";',
  '// trailing comment',
  '```',
  '',
  '```diff',
  '@@ -1 +1 @@',
  '-old',
  '+new',
  ' ctx',
  '```',
  '',
  '```txt',
  'plain code line',
  '```',
  '',
  '```ts',
  '',
  '',
  '```'
].join('\n')

const PROSE_SAMPLE = [
  '',
  'First plain paragraph without formatting triggers.',
  '',
  'Second plain paragraph.',
  'Third adjacent plain line.',
  '',
  '# Heading with *italic* and `code`',
  '',
  'Setext heading with **bold**',
  '===',
  '',
  'Plain after heading.',
  '',
  'Paragraph with **nested $\\boxed{x+1}$**, __ubold__, _uital_, ~~del~~, ==mark==, [^fn], x^2^, CO~2~.',
  '',
  'Images ![alt](https://example.com/a.png), empty ![](https://example.com/b.png), <https://auto.example>, bare https://bare.example/p, and https://clean.example and \\(\\pi\\).',
  '',
  'Trigger chars without matches: foo_bar_baz costs $5 yay ~!.',
  '',
  '- [x] done task',
  '- [ ] open task',
  '1. numbered item',
  '',
  '> quote line',
  '>> nested quote',
  '',
  'Term',
  ': definition body',
  '',
  '[^fn]: footnote text',
  '  continuation line',
  '',
  'MEDIA:/tmp/chart.png',
  '',
  '---',
  '',
  '$$x + y = z$$',
  '',
  '$$',
  'a + b',
  '$$',
  '',
  '```markdown',
  'nested markdown line',
  '```',
  '',
  '<details>',
  '<summary>Section title</summary>',
  '<div>',
  '</details>',
  '',
  '$$unclosed math fallback line',
  ''
].join('\n')

describe('Md code block batching and fallback rendering', () => {
  it('renders highlighted, diff, plain, and empty code blocks intact', () => {
    const { height, screen } = renderToScreen(React.createElement(Md, { t: DARK_THEME, text: CODE_SAMPLE }), 60)
    const lines = screenLines(screen, height)

    expect(lines.some(l => l.includes('─ typescript'))).toBe(true)
    expect(lines.some(l => l.includes('// first comment line'))).toBe(true)
    expect(lines.some(l => l.includes('export const n = 42;'))).toBe(true)
    expect(lines.some(l => l.includes('triggers token fallback'))).toBe(true)
    expect(lines.some(l => l.includes('+new'))).toBe(true)
    expect(lines.some(l => l.includes('plain code line'))).toBe(true)
  })

  it('exercises truecolor batching and wrappable-token fallback regardless of host TTY', () => {
    const block = [
      '// comment line',
      'export const n = 42;',
      '',
      'const longStr = "a long string literal with spaces";',
      '// second comment'
    ]

    const nodes = renderHighlightedCode(block, 'ts', DARK_THEME, 3)
    const tc = renderToScreen(React.createElement(Box, { flexDirection: 'column' }, nodes), 60)
    const lines = screenLines(tc.screen, tc.height)

    expect(lines).toContain('// comment line')
    expect(lines).toContain('export const n = 42;')
    expect(lines.some(l => l.includes('long string literal'))).toBe(true)
    expect(lines).toContain('// second comment')
  })
})

describe('Md table rendering and link preservation', () => {
  it('renders aligned tables with inline markdown, links, math, and uneven/single rows', () => {
    const md = [
      '| Service | Status | Link | Math | Extra |',
      '| --- | --- | --- | --- | --- |',
      '| **api** | `ok` | [runbook](https://example.com/rb) | $\\alpha$ | plain |',
      '| worker | ~~down~~ | <mailto:ops@example.com> | ==hi== | H~2~O |',
      '| short | x |',
      '',
      '| Solo | Header |'
    ].join('\n')

    const { height, screen } = withHyperlinksEnabled(() =>
      renderToScreen(React.createElement(Md, { t: DARK_THEME, text: md }), 120)
    )

    const lines = screenLines(screen, height)

    expect(lines.some(l => l.includes('Service') && l.includes('Status'))).toBe(true)
    expect(lines.some(l => l.includes('───────'))).toBe(true)
    expect(lines.some(l => l.includes('api') && l.includes('ok') && l.includes('runbook') && l.includes('α'))).toBe(
      true
    )
    expect(lines.some(l => l.includes('worker') && l.includes('ops@example.com') && l.includes('H_2O'))).toBe(true)
    expect(lines.some(l => l.includes('Solo') && l.includes('Header'))).toBe(true)
    expect(findHyperlink(screen, height, 'https://example.com/rb')).toBe(true)
    expect(findHyperlink(screen, height, 'mailto:ops@example.com')).toBe(true)
  })
})

describe('Md plain prose batching and inline coverage', () => {
  it('batches plain paragraphs while preserving gaps, compact mode, and all inline patterns', () => {
    const normal = withHyperlinksEnabled(() =>
      renderToScreen(React.createElement(Md, { t: DARK_THEME, text: PROSE_SAMPLE }), 100)
    )

    const compact = renderToScreen(React.createElement(Md, { compact: true, t: LIGHT_THEME, text: PROSE_SAMPLE }), 100)
    const lines = screenLines(normal.screen, normal.height)

    expect(normal.height).toBeGreaterThan(compact.height)
    expect(lines[0]).toContain('First plain paragraph')
    expect(lines[1]).toBe('')
    expect(lines[2]).toContain('Second plain paragraph.')
    expect(lines[3]).toContain('Third adjacent plain line.')
    expect(lines.some(l => l.includes('[image: alt] https://example.com/a.png'))).toBe(true)
    expect(lines.some(l => l.includes('foo_bar_baz costs $5 yay ~!.'))).toBe(true)
    expect(lines.some(l => l.includes('☑ done task'))).toBe(true)
    expect(lines.some(l => l.includes('☐ open task'))).toBe(true)
    expect(lines.some(l => l.includes('$$unclosed math fallback line'))).toBe(true)
    expect(findHyperlink(normal.screen, normal.height, 'https://auto.example')).toBe(true)
    expect(findHyperlink(normal.screen, normal.height, 'https://bare.example/p')).toBe(true)
    expect(findHyperlink(normal.screen, normal.height, 'https://clean.example')).toBe(true)
  })

  it('fast-paths plain strings in stripInlineMarkup without altering formatted strings', () => {
    expect(stripInlineMarkup('Plain sentence: 100% clean.')).toBe('Plain sentence: 100% clean.')
    expect(stripInlineMarkup('**bold** and [link](https://example.com)')).toBe('bold and link')
  })
})
