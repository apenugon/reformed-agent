// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { describe, expect, it } from 'vitest'

import { colorize } from '../../packages/hermes-ink/src/ink/colorize.js'
import {
  detectColorLevel,
  foregroundSgrPair,
  highlightCodeLine,
  highlightLine,
  shouldUseRichEightBitDowngrade
} from '../lib/syntax.js'
import { DARK_THEME, LIGHT_THEME, type Theme } from '../theme.js'

const ESC = '\x1b'

describe('highlightLine token coalescing', () => {
  it('merges consecutive uncolored runs and adjacent same-color tokens', () => {
    expect(highlightLine('foo + bar * baz', 'ts', DARK_THEME)).toEqual([['', 'foo + bar * baz']])
    expect(highlightLine('', 'ts', DARK_THEME)).toEqual([])
    expect(highlightLine(`'a'"b"`, 'ts', DARK_THEME)).toEqual([[DARK_THEME.color.accent, `'a'"b"`]])

    const sameColorTheme: Theme = {
      ...DARK_THEME,
      color: { ...DARK_THEME.color, accent: DARK_THEME.color.border, text: DARK_THEME.color.border }
    }

    expect(highlightLine(`const x = 'hi' + 42`, 'ts', sameColorTheme)).toEqual([
      [DARK_THEME.color.border, 'const'],
      ['', ' x = '],
      [DARK_THEME.color.border, `'hi'`],
      ['', ' + '],
      [DARK_THEME.color.border, '42']
    ])
  })

  it('preserves unknown languages and whole-line comments', () => {
    expect(highlightLine('plain code', 'unknown-lang', DARK_THEME)).toEqual([['', 'plain code']])
    expect(highlightLine('  -- sql comment', 'sql', DARK_THEME)).toEqual([[DARK_THEME.color.muted, '  -- sql comment']])
  })
})

describe('detectColorLevel flags and env overrides', () => {
  it('honors CLI color flags before the -- terminator', () => {
    expect(detectColorLevel({}, ['node', '--no-color'], true, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({}, ['node', '--color=never'], true, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({}, ['node', '--color'], false, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({}, ['node', '--color=truecolor'], false, 'linux', '6.0.0')).toBe(3)
    expect(detectColorLevel({}, ['node', '--color=256'], false, 'linux', '6.0.0')).toBe(2)
    expect(detectColorLevel({}, ['node', '--', '--color=256'], false, 'linux', '6.0.0')).toBe(0)
  })

  it('honors FORCE_COLOR values and TTY / dumb / TF_BUILD checks', () => {
    expect(detectColorLevel({ FORCE_COLOR: '0' }, [], true, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({ FORCE_COLOR: undefined }, [], false, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ FORCE_COLOR: 'false' }, [], true, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({ FORCE_COLOR: 'true' }, [], false, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ FORCE_COLOR: '' }, [], false, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ FORCE_COLOR: 'abc' }, [], false, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({ FORCE_COLOR: '9' }, [], false, 'linux', '6.0.0')).toBe(3)
    expect(detectColorLevel({ AGENT_NAME: 'a', TF_BUILD: '1' }, [], false, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({}, [], false, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({ FORCE_COLOR: '2', TERM: 'dumb' }, [], true, 'linux', '6.0.0')).toBe(2)
    expect(detectColorLevel({ TERM: 'dumb' }, [], true, 'linux', '6.0.0')).toBe(0)
  })
})

describe('detectColorLevel platforms and CI', () => {
  it('detects win32, CI, and TeamCity levels', () => {
    expect(detectColorLevel({}, [], true, 'win32', '10.0.22631')).toBe(3)
    expect(detectColorLevel({}, [], true, 'win32', '10.0.10586')).toBe(2)
    expect(detectColorLevel({}, [], true, 'win32', '6.1.7601')).toBe(1)
    expect(detectColorLevel({ CI: '1', GITHUB_ACTIONS: '1' }, [], true, 'linux', '6.0.0')).toBe(3)
    expect(detectColorLevel({ CI: '1', TRAVIS: '1' }, [], true, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ CI: '1', CI_NAME: 'codeship' }, [], true, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ CI: '1' }, [], true, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({ TEAMCITY_VERSION: '9.1.0' }, [], true, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ TEAMCITY_VERSION: '8.0.0' }, [], true, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({ TEAMCITY_VERSION: undefined }, [], true, 'linux', '6.0.0')).toBe(0)
  })
})

describe('detectColorLevel terminals and overrides', () => {
  it('detects TERM, TERM_PROGRAM, vscode boost, and TMUX clamp', () => {
    expect(detectColorLevel({ COLORTERM: 'truecolor' }, [], true, 'linux', '6.0.0')).toBe(3)
    expect(detectColorLevel({ TERM: 'xterm-kitty' }, [], true, 'linux', '6.0.0')).toBe(3)
    expect(
      detectColorLevel({ TERM_PROGRAM: 'iTerm.app', TERM_PROGRAM_VERSION: '3.4.0' }, [], true, 'darwin', '23.0.0')
    ).toBe(3)
    expect(
      detectColorLevel({ TERM_PROGRAM: 'iTerm.app', TERM_PROGRAM_VERSION: '2.9.0' }, [], true, 'darwin', '23.0.0')
    ).toBe(2)
    expect(detectColorLevel({ TERM_PROGRAM: 'iTerm.app' }, [], true, 'darwin', '23.0.0')).toBe(2)
    expect(detectColorLevel({ TERM_PROGRAM: 'Apple_Terminal' }, [], true, 'darwin', '23.0.0')).toBe(2)
    expect(detectColorLevel({ TERM: 'xterm-256color' }, [], true, 'linux', '6.0.0')).toBe(2)
    expect(detectColorLevel({ TERM: 'xterm' }, [], true, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ COLORTERM: 'yes' }, [], true, 'linux', '6.0.0')).toBe(1)
    expect(detectColorLevel({ TERM: 'unknown' }, [], true, 'linux', '6.0.0')).toBe(0)
    expect(detectColorLevel({ TERM: 'xterm-256color', TERM_PROGRAM: 'vscode' }, [], true, 'linux', '6.0.0')).toBe(3)
    expect(
      detectColorLevel(
        { TERM: 'xterm-256color', TERM_PROGRAM: 'vscode', TMUX: '/tmp/tmux' },
        [],
        true,
        'linux',
        '6.0.0'
      )
    ).toBe(2)
  })
})

describe('shouldUseRichEightBitDowngrade', () => {
  it('matches legacy Apple Terminal downgrade rules', () => {
    expect(shouldUseRichEightBitDowngrade({ TERM_PROGRAM: 'Apple_Terminal' }, 2)).toBe(true)
    expect(shouldUseRichEightBitDowngrade({ TERM_PROGRAM: 'Apple_Terminal' }, 3)).toBe(false)
    expect(shouldUseRichEightBitDowngrade({ TERM_PROGRAM: 'iTerm.app' }, 2)).toBe(false)
    expect(shouldUseRichEightBitDowngrade({ FORCE_COLOR: '2', TERM_PROGRAM: 'Apple_Terminal' }, 2)).toBe(false)
    expect(shouldUseRichEightBitDowngrade({ HERMES_TUI_TRUECOLOR: '1', TERM_PROGRAM: 'Apple_Terminal' }, 2)).toBe(false)
    expect(shouldUseRichEightBitDowngrade({ COLORTERM: 'truecolor', TERM_PROGRAM: 'Apple_Terminal' }, 2)).toBe(false)
  })
})

describe('foregroundSgrPair @hermes/ink parity', () => {
  it('matches @hermes/ink colorize() for the current process environment', () => {
    const colors = [
      DARK_THEME.color.accent,
      DARK_THEME.color.border,
      DARK_THEME.color.text,
      DARK_THEME.color.muted,
      LIGHT_THEME.color.accent,
      'ansi256(214)',
      'rgb(155, 119, 53)',
      'ansi:cyan',
      'ansi:redBright',
      '#f0a',
      'not-a-color'
    ]

    for (const color of colors) {
      const [open, close] = foregroundSgrPair(color)

      expect(`${open}X${close}`).toBe(colorize('X', color, 'foreground'))
    }
  })
})

describe('foregroundSgrPair format matrix', () => {
  it('formats named ANSI, ansi256, rgb, and level 0/1/2/3 hex colors', () => {
    expect(foregroundSgrPair('#FFD32A', 0, false)).toEqual(['', ''])
    expect(foregroundSgrPair('', 3, false)).toEqual(['', ''])
    expect(foregroundSgrPair('ansi:cyan', 1, false)).toEqual([`${ESC}[36m`, `${ESC}[39m`])
    expect(foregroundSgrPair('ansi:whiteBright', 3, false)).toEqual([`${ESC}[97m`, `${ESC}[39m`])
    expect(foregroundSgrPair('ansi:bogus', 3, false)).toEqual(['', ''])
    expect(foregroundSgrPair('ansi256(214)', 1, false)).toEqual([`${ESC}[38;5;214m`, `${ESC}[39m`])
    expect(foregroundSgrPair('ansi256(bad)', 3, false)).toEqual(['', ''])
    expect(foregroundSgrPair('#FFD32A', 3, false)).toEqual([`${ESC}[38;2;255;211;42m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#FFD32A', 2, false)).toEqual([`${ESC}[38;5;221m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#FFD32A', 1, false)).toEqual([`${ESC}[93m`, `${ESC}[39m`])
    expect(foregroundSgrPair('rgb(155, 119, 53)', 3, false)).toEqual([`${ESC}[38;2;155;119;53m`, `${ESC}[39m`])
    expect(foregroundSgrPair('rgb(205, 127, 50)', 2, true)).toEqual([`${ESC}[38;5;173m`, `${ESC}[39m`])
    expect(foregroundSgrPair('rgb(bad)', 3, false)).toEqual(['', ''])
    expect(foregroundSgrPair('unknown', 3, false)).toEqual(['', ''])
  })
})

describe('foregroundSgrPair grayscale and rich 8-bit math', () => {
  it('handles short/malformed hex, grayscale endpoints, and rich 8-bit saturation branches', () => {
    expect(foregroundSgrPair('#0f8', 3, false)).toEqual([`${ESC}[38;2;0;255;136m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#zzz', 3, false)).toEqual([`${ESC}[38;2;0;0;0m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#000000', 2, false)).toEqual([`${ESC}[38;5;16m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#000000', 1, false)).toEqual([`${ESC}[30m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#808080', 2, false)).toEqual([`${ESC}[38;5;244m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#808080', 1, false)).toEqual([`${ESC}[37m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#ffffff', 2, false)).toEqual([`${ESC}[38;5;231m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#FFD700', 2, true)).toEqual([`${ESC}[38;5;220m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#000000', 2, true)).toEqual([`${ESC}[38;5;16m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#ffffff', 2, true)).toEqual([`${ESC}[38;5;231m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#808080', 2, true)).toEqual([`${ESC}[38;5;244m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#c86464', 2, true)).toEqual([`${ESC}[38;5;167m`, `${ESC}[39m`])
    expect(foregroundSgrPair('#201050', 2, true)).toEqual([`${ESC}[38;5;17m`, `${ESC}[39m`])
  })
})

describe('highlightCodeLine routing', () => {
  it('handles empty, unknown, comment, no-color, plain, and short-token ANSI paths', () => {
    expect(highlightCodeLine('', 'ts', DARK_THEME, 3, false)).toEqual({ kind: 'empty' })
    expect(highlightCodeLine('raw text', 'zzz', DARK_THEME, 3, false)).toEqual({ kind: 'ansi', text: 'raw text' })
    expect(highlightCodeLine('// note', 'ts', DARK_THEME, 3, false)).toEqual({
      color: DARK_THEME.color.muted,
      kind: 'single',
      text: '// note'
    })
    expect(highlightCodeLine('const x = 1', 'ts', DARK_THEME, 0, false)).toEqual({ kind: 'ansi', text: 'const x = 1' })
    expect(highlightCodeLine('foo + bar', 'ts', DARK_THEME, 3, false)).toEqual({ kind: 'ansi', text: 'foo + bar' })
    expect(highlightCodeLine('const x = 42;', 'ts', DARK_THEME, 3, false).kind).toBe('ansi')
    expect(highlightCodeLine('const x = 42', 'ts', DARK_THEME, 3, false).kind).toBe('ansi')
    expect(highlightCodeLine('const a = "ok"', 'ts', DARK_THEME).kind).toBe('ansi')
    expect(highlightCodeLine('const a = "ok"', 'ts', DARK_THEME, 2, true).kind).toBe('ansi')
    expect(highlightCodeLine('return 7', 'ts', DARK_THEME).kind).toBe('ansi')
  })

  it('falls back to coalesced tokens for wrappable colored spans at 256-color and truecolor', () => {
    expect(
      highlightCodeLine('const s = "a very long string literal with spaces"', 'ts', DARK_THEME, 1, false).kind
    ).toBe('ansi')
    expect(highlightCodeLine(`const s = "hi${ESC}[39m"`, 'ts', DARK_THEME, 1, false).kind).toBe('tokens')
    expect(highlightCodeLine('const s = "two words"', 'ts', DARK_THEME, 3, false).kind).toBe('tokens')
    expect(highlightCodeLine('const s = "012345678901234567890"', 'ts', DARK_THEME, 2, false).kind).toBe('tokens')
    expect(highlightCodeLine('const s = "日本語"', 'ts', DARK_THEME, 3, false).kind).toBe('tokens')
    expect(highlightCodeLine(`const x = ${'a'.repeat(30)}"tok"`, 'ts', DARK_THEME, 3, false).kind).toBe('tokens')
  })
})
