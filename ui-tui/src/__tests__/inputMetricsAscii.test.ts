// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { stringWidth } from '@hermes/ink'
import { describe, expect, it } from 'vitest'

import { cursorLayout, inputVisualHeight, offsetFromPosition } from '../lib/inputMetrics.js'

const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' })

interface OraclePart {
  end: number
  index: number
  segment: string
  width: number
}

const oracleParts = (sourceLine: string): OraclePart[] =>
  [...segmenter.segment(sourceLine)].map(({ index, segment }) => ({
    end: index + segment.length,
    index,
    segment,
    width: Math.max(1, stringWidth(segment))
  }))

const oracleWrapLine = (
  sourceLine: string,
  sourceLineStart: number,
  width: number,
  lines: Array<{ end: number; start: number }>
) => {
  const parts = oracleParts(sourceLine)

  if (!parts.length) {
    lines.push({ end: sourceLineStart, start: sourceLineStart })

    return
  }

  let lineStartPart = 0
  let lineStartOffset = sourceLineStart
  let column = 0
  let breakPart: null | number = null
  let i = 0

  const cutAt = (nextPart: number, nextOffset: number) => {
    lines.push({ end: nextOffset, start: lineStartOffset })
    lineStartPart = nextPart
    lineStartOffset = nextOffset
    column = 0
    breakPart = null
    i = lineStartPart
  }

  while (i < parts.length) {
    const part = parts[i]!

    if (column + part.width > width && i > lineStartPart) {
      const useBreak = breakPart !== null && breakPart > lineStartPart
      const nextOffset = useBreak ? sourceLineStart + parts[breakPart! - 1]!.end : sourceLineStart + part.index
      cutAt(useBreak ? breakPart! : i, nextOffset)

      continue
    }

    column += part.width

    if (/\s/.test(part.segment)) {
      breakPart = i + 1
    }

    i += 1

    const canWrapWord =
      column >= width &&
      i < parts.length &&
      breakPart !== null &&
      breakPart > lineStartPart &&
      !/\s/.test(parts[i]!.segment)

    if (canWrapWord) {
      cutAt(breakPart, sourceLineStart + parts[breakPart - 1]!.end)
    }
  }

  lines.push({ end: sourceLineStart + sourceLine.length, start: lineStartOffset })
}

const oracleVisualLines = (value: string, cols: number) => {
  const width = Math.max(1, cols)
  const lines: Array<{ end: number; start: number }> = []
  let sourceLineStart = 0

  for (const sourceLine of value.split('\n')) {
    oracleWrapLine(sourceLine, sourceLineStart, width, lines)
    sourceLineStart += sourceLine.length + 1
  }

  return lines.length ? lines : [{ end: 0, start: 0 }]
}

const oracleCursorLayout = (value: string, cursor: number, cols: number) => {
  const pos = Math.max(0, Math.min(cursor, value.length))
  const w = Math.max(1, cols)
  const lines = oracleVisualLines(value, w)
  let lineIndex = 0

  for (let i = 0; i < lines.length; i++) {
    if (lines[i]!.start <= pos) {
      lineIndex = i
    } else {
      break
    }
  }

  const line = lines[lineIndex]!
  let column = 0

  for (const { segment } of segmenter.segment(value.slice(line.start, Math.min(pos, line.end)))) {
    column += Math.max(1, stringWidth(segment))
  }

  if (column >= w) {
    lineIndex++
    column = 0
  }

  return { column, line: lineIndex }
}

const oracleOffsetFromPosition = (value: string, row: number, col: number, cols: number) => {
  if (!value.length) {
    return 0
  }

  const lines = oracleVisualLines(value, cols)
  const target = lines[Math.max(0, Math.min(lines.length - 1, Math.floor(row)))]!
  const targetCol = Math.max(0, Math.floor(col))
  let column = 0

  for (const { index, segment } of segmenter.segment(value.slice(target.start, target.end))) {
    const w = Math.max(1, stringWidth(segment))

    if (targetCol <= column + Math.max(0, w - 1)) {
      return target.start + index
    }

    column += w
  }

  return target.end
}

const assertFullParity = (value: string, cols: number, cursors: number[]) => {
  expect(inputVisualHeight(value, cols)).toBe(oracleCursorLayout(value, value.length, cols).line + 1)

  for (const cursor of cursors) {
    expect(cursorLayout(value, cursor, cols)).toEqual(oracleCursorLayout(value, cursor, cols))
  }

  const height = inputVisualHeight(value, cols)

  for (const row of [-1, 0, Math.floor(height / 2), height - 1, height + 2]) {
    for (const col of [-2, 0, 1, Math.floor(cols / 2), Math.max(0, cols - 1), cols + 5]) {
      expect(offsetFromPosition(value, row, col, cols)).toBe(oracleOffsetFromPosition(value, row, col, cols))
    }
  }
}

describe('inputMetrics ASCII fast path parity', () => {
  it('matches Intl.Segmenter + stringWidth on boundary and wrapping edge cases', () => {
    const cases: Array<[string, number]> = [
      ['', 10],
      ['a', 1],
      ['a b c', 1],
      ['a b c', 0],
      ['\n', 8],
      ['\n\n\n', 8],
      ['abc\n', 8],
      ['\nabc', 8],
      ['hello wo', 8],
      ['hello wo ', 8],
      ['hello world', 8],
      ['abcdefghij', 8],
      ['   leading   multi   spaces   end   ', 10],
      ['superlongunbreakabletoken followed by short words', 12]
    ]

    for (const [text, cols] of cases) {
      const cursors = [
        -5,
        0,
        1,
        Math.floor(text.length / 2),
        Math.max(0, text.length - 1),
        text.length,
        text.length + 5
      ]

      assertFullParity(text, cols, cursors)
    }

    expect(offsetFromPosition('hello world', 0, Number.NaN, 8)).toBe(6)
  })

  it('matches oracle on 2,000-char and 5,000-char printable-ASCII prompts', () => {
    const unit = 'analyze this long prompt with words and numbers 0123456789 and symbols !@#%^&*() '
    const p2000 = unit.repeat(Math.ceil(2000 / unit.length)).slice(0, 2000)
    const p5000 = `${p2000}\n\n${unit.repeat(Math.ceil(3000 / unit.length)).slice(0, 2998)}`

    assertFullParity(p2000, 80, [0, 79, 80, 500, 1000, 1999, 2000])
    assertFullParity(p5000, 114, [0, 113, 114, 2000, 2001, 2002, 3500, 4999, 5000])
  })

  it('falls back cleanly for CJK, emoji/ZWJ, combining marks, surrogates, CRLF, tabs, and control chars', () => {
    const unicodeCases: Array<[string, number]> = [
      ['你好世界 hello 世界宽字符测试', 10],
      ['emoji 👨‍👩‍👧‍👦 heart ❤️‍🔥 flags 🇦🇺🚀 end', 12],
      ['combining cafe\u0301 re\u0301sume\u0301 wrap', 10],
      ['surrogates 😀🎉🚀✨😀🎉🚀✨', 7],
      ['first line\r\nsecond line\r\nthird', 10],
      ['col1\tcol2\tcol3 wrapped text', 10],
      ['bell\x07and\x7fdel control chars', 12],
      ['non\u00a0breaking\u00a0space wrap test', 10]
    ]

    for (const [text, cols] of unicodeCases) {
      const cursors = [0, 1, 4, Math.floor(text.length / 2), text.length]
      assertFullParity(text, cols, cursors)
    }
  })
})
