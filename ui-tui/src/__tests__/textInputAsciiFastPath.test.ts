// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { describe, expect, it } from 'vitest'

import { lineNav, nextPos, prevPos, renderWithCursor, snapPos } from '../components/textInput.js'

const ESC = '\x1b'
const INV = `${ESC}[7m`
const INV_OFF = `${ESC}[27m`
const invert = (s: string) => INV + s + INV_OFF
const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' })

const CORPORA = [
  '',
  'hello world',
  'line1\nline2\n\nline4',
  'crlf\r\nline2\r\nend',
  'cr\ronly',
  'tab\there',
  '日本語テスト\n漢字',
  'a👨‍👩‍👧‍👦b👍🏽c🇦🇺d',
  'cafe\u0301 na\u0069\u0308ve',
  'mix ASCII + 👨‍👩‍👧‍👦 + \r\n + e\u0301 + 日本語'
]

function refStops(s: string): number[] {
  const stops = [0]

  for (const { index } of segmenter.segment(s)) {
    if (index > 0) {
      stops.push(index)
    }
  }

  if (stops.at(-1) !== s.length) {
    stops.push(s.length)
  }

  return stops
}

function refSnapPos(s: string, p: number): number {
  const pos = Math.max(0, Math.min(p, s.length))
  let last = 0

  for (const stop of refStops(s)) {
    if (stop > pos) {
      break
    }

    last = stop
  }

  return last
}

function refPrevPos(s: string, p: number): number {
  const pos = refSnapPos(s, p)
  let prev = 0

  for (const stop of refStops(s)) {
    if (stop >= pos) {
      return prev
    }

    prev = stop
  }

  return prev
}

function refNextPos(s: string, p: number): number {
  const pos = refSnapPos(s, p)

  for (const stop of refStops(s)) {
    if (stop > pos) {
      return stop
    }
  }

  return s.length
}

function refRenderWithCursor(value: string, cursor: number): string {
  const pos = Math.max(0, Math.min(cursor, value.length))
  let out = ''
  let done = false

  for (const { index, segment } of segmenter.segment(value)) {
    if (!done && index >= pos) {
      done = true

      if (index === pos && segment !== '\n') {
        out += invert(segment)

        continue
      }

      out += invert(' ')
    }

    out += segment
  }

  return done ? out : out + invert(' ')
}

describe('textInput ASCII fast path parity', () => {
  it.each(CORPORA)('matches Intl.Segmenter at every offset for %j', text => {
    for (let p = -2; p <= text.length + 2; p++) {
      expect(snapPos(text, p)).toBe(refSnapPos(text, p))
      expect(prevPos(text, p)).toBe(refPrevPos(text, p))
      expect(nextPos(text, p)).toBe(refNextPos(text, p))
      expect(renderWithCursor(text, p)).toBe(refRenderWithCursor(text, p))
    }

    if (text.length >= 2) {
      expect(snapPos(text, 1.5)).toBe(refSnapPos(text, 1.5))
      expect(renderWithCursor(text, 1.5)).toBe(refRenderWithCursor(text, 1.5))
    }
  })
})

describe('textInput CRLF and grapheme boundaries', () => {
  it('keeps CRLF (\\r\\n) on Intl.Segmenter as a single grapheme cluster', () => {
    const crlf = 'a\r\nb'

    expect(snapPos(crlf, 2)).toBe(1)
    expect(nextPos(crlf, 1)).toBe(3)
    expect(prevPos(crlf, 3)).toBe(1)
    expect(renderWithCursor(crlf, 1)).toBe(`a${invert('\r\n')}b`)
    expect(renderWithCursor(crlf, 2)).toBe(`a\r\n${invert(' ')}b`)
  })

  it('handles ZWJ emoji, combining marks, and lineNav across ASCII and Unicode', () => {
    const zwj = 'a👨‍👩‍👧‍👦b'

    expect(nextPos(zwj, 1)).toBe(zwj.length - 1)
    expect(prevPos(zwj, zwj.length - 1)).toBe(1)
    expect(snapPos(zwj, 4)).toBe(1)
    expect(renderWithCursor(zwj, 4)).toBe(`a👨‍👩‍👧‍👦${invert(' ')}b`)

    const combining = 'e\u0301x'

    expect(nextPos(combining, 0)).toBe(2)
    expect(prevPos(combining, 2)).toBe(0)
    expect(snapPos(combining, 1)).toBe(0)

    expect(lineNav('alpha\nbeta', 8, -1)).toBe(2)
    expect(lineNav('alpha\nbeta', 2, 1)).toBe(8)
    expect(lineNav('日本語\nabcdef', 5, -1)).toBe(1)
  })
})
