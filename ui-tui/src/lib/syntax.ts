// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import os from 'node:os'
import tty from 'node:tty'

import type { Theme } from '../theme.js'

export type ColorLevel = 0 | 1 | 2 | 3

export type HighlightedLine =
  | { kind: 'ansi'; text: string }
  | { kind: 'empty' }
  | { kind: 'single'; color: string; text: string }
  | { kind: 'tokens'; tokens: Token[] }

export type Token = [string, string]

interface LangSpec {
  comment: null | string
  keywords: Set<string>
}

const KW = (s: string) => new Set(s.split(/\s+/).filter(Boolean))

const TS = KW(`
  abstract as async await break case catch class const continue debugger default delete do else enum export extends
  false finally for from function get if implements import in instanceof interface is let new null of package private
  protected public readonly return set static super switch this throw true try type typeof undefined var void while
  with yield
`)

const PY = KW(`
  False None True and as assert async await break class continue def del elif else except finally for from global if
  import in is lambda nonlocal not or pass raise return try while with yield
`)

const SH = KW(`
  if then else elif fi for in do done while until case esac function return break continue local export readonly
  declare typeset
`)

const GO = KW(`
  break case chan const continue default defer else fallthrough for func go goto if import interface map package range
  return select struct switch type var nil true false
`)

const RUST = KW(`
  as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut
  pub ref return self Self static struct super trait true type unsafe use where while yield
`)

const SQL = KW(`
  select from where and or not in is null as by group order limit offset insert into values update set delete create
  table drop alter add column primary key foreign references join left right inner outer on
`)

const LANGS: Record<string, LangSpec> = {
  go: { comment: '//', keywords: GO },
  json: { comment: null, keywords: KW('true false null') },
  py: { comment: '#', keywords: PY },
  rust: { comment: '//', keywords: RUST },
  sh: { comment: '#', keywords: SH },
  sql: { comment: '--', keywords: SQL },
  ts: { comment: '//', keywords: TS },
  yaml: { comment: '#', keywords: KW('true false null yes no on off') }
}

const ALIAS: Record<string, string> = {
  bash: 'sh',
  javascript: 'ts',
  js: 'ts',
  jsx: 'ts',
  python: 'py',
  rs: 'rust',
  shell: 'sh',
  tsx: 'ts',
  typescript: 'ts',
  yml: 'yaml',
  zsh: 'sh'
}

const resolve = (lang: string): LangSpec | null => LANGS[ALIAS[lang] ?? lang] ?? null

export const isHighlightable = (lang: string): boolean => resolve(lang) !== null

const TOKEN_RE = /'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`|\b\d+(?:\.\d+)?\b|[A-Za-z_$][\w$]*/g
const SGR_CLOSE = '\x1b[39m'
const EMPTY_SGR: readonly [string, string] = ['', '']
const SAFE_ASCII_WORD_RE = /^[\x21-\x7e]+$/
const MAX_SAFE_WRAP_TOKEN = 20
const MAX_SAFE_WRAP_WORD = 30

const ANSI_FG_CODE: Record<string, number> = {
  black: 30,
  blackBright: 90,
  blue: 34,
  blueBright: 94,
  cyan: 36,
  cyanBright: 96,
  green: 32,
  greenBright: 92,
  magenta: 35,
  magentaBright: 95,
  red: 31,
  redBright: 91,
  white: 37,
  whiteBright: 97,
  yellow: 33,
  yellowBright: 93
}

const RGB_RE = /^rgb\(\s?(\d+),\s?(\d+),\s?(\d+)\s?\)$/
const ANSI256_RE = /^ansi256\(\s?(\d+)\s?\)$/
const HEX_FULL_RE = /^#[0-9a-fA-F]{6}$/
const HEX_DIGITS_RE = /[a-f\d]{6}|[a-f\d]{3}/i
const TRUE_ENV_RE = /^(?:1|true|yes|on)$/i
const TRUECOLOR_ENV_RE = /^(?:truecolor|24bit)$/i
const TEAMCITY_COLOR_RE = /^(9\.(0*[1-9]\d*)\.|\d{2,}\.)/
const TERM_256_RE = /-256(color)?$/i
const TERM_BASIC_RE = /^screen|^xterm|^vt100|^vt220|^rxvt|color|ansi|cygwin|linux/i
const TRUECOLOR_TERMS = new Set(['wezterm', 'xterm-ghostty', 'xterm-kitty'])
const NO_COLOR_FLAGS = ['no-color', 'no-colors', 'color=false', 'color=never']
const YES_COLOR_FLAGS = ['color', 'colors', 'color=true', 'color=always']
const TRUECOLOR_FLAGS = ['color=16m', 'color=full', 'color=truecolor']
const CI_LEVEL_3 = ['CIRCLECI', 'GITEA_ACTIONS', 'GITHUB_ACTIONS']
const CI_LEVEL_1 = ['APPVEYOR', 'BUILDKITE', 'DRONE', 'GITLAB_CI', 'TRAVIS']

const trimEnv = (v: string | undefined): string => (v ?? '').trim()

const sixCubeChannel = (v: number): number => (v < 95 ? v / 95 : 1 + (v - 95) / 40)

function hasCliFlag(flag: string, argv: readonly string[]): boolean {
  const pos = argv.indexOf(`--${flag}`)
  const terminator = argv.indexOf('--')

  return pos !== -1 && (terminator === -1 || pos < terminator)
}

function parseFlagForceColor(argv: readonly string[]): number | undefined {
  if (NO_COLOR_FLAGS.some(flag => hasCliFlag(flag, argv))) {
    return 0
  }

  if (YES_COLOR_FLAGS.some(flag => hasCliFlag(flag, argv))) {
    return 1
  }

  return undefined
}

function parseEnvForceColor(env: NodeJS.ProcessEnv): number | undefined {
  if (!('FORCE_COLOR' in env)) {
    return undefined
  }

  const raw = env.FORCE_COLOR ?? ''

  if (raw === 'true' || raw.length === 0) {
    return 1
  }

  if (raw === 'false') {
    return 0
  }

  const parsed = Number.parseInt(raw, 10)

  return Number.isNaN(parsed) ? 0 : Math.max(0, Math.min(parsed, 3))
}

function detectCliColorDepth(argv: readonly string[]): ColorLevel | null {
  if (TRUECOLOR_FLAGS.some(flag => hasCliFlag(flag, argv))) {
    return 3
  }

  if (hasCliFlag('color=256', argv)) {
    return 2
  }

  return null
}

function detectWin32ColorLevel(osRelease: string): ColorLevel {
  const parts = osRelease.split('.')
  const major = Number(parts[0])
  const build = Number(parts[2])

  if (major >= 10 && build >= 10586) {
    return build >= 14931 ? 3 : 2
  }

  return 1
}

function detectCiOrTeamCityLevel(env: NodeJS.ProcessEnv, min: ColorLevel): ColorLevel | null {
  if ('CI' in env) {
    if (CI_LEVEL_3.some(key => key in env)) {
      return 3
    }

    if (CI_LEVEL_1.some(key => key in env) || env.CI_NAME === 'codeship') {
      return 1
    }

    return min
  }

  if ('TEAMCITY_VERSION' in env) {
    return TEAMCITY_COLOR_RE.test(env.TEAMCITY_VERSION ?? '') ? 1 : 0
  }

  return null
}

function detectTermProgramLevel(env: NodeJS.ProcessEnv): ColorLevel | null {
  if (env.TERM_PROGRAM === 'iTerm.app') {
    const version = Number.parseInt((env.TERM_PROGRAM_VERSION ?? '').split('.')[0]!, 10)

    return version >= 3 ? 3 : 2
  }

  if (env.TERM_PROGRAM === 'Apple_Terminal') {
    return 2
  }

  return null
}

function detectTermNameLevel(env: NodeJS.ProcessEnv, min: ColorLevel): ColorLevel {
  const term = env.TERM ?? ''

  if (env.COLORTERM === 'truecolor' || TRUECOLOR_TERMS.has(term)) {
    return 3
  }

  const termProgramLevel = detectTermProgramLevel(env)

  if (termProgramLevel !== null) {
    return termProgramLevel
  }

  if (TERM_256_RE.test(term)) {
    return 2
  }

  if (TERM_BASIC_RE.test(term) || 'COLORTERM' in env) {
    return 1
  }

  return min
}

function detectPlatformColorLevel(
  env: NodeJS.ProcessEnv,
  min: ColorLevel,
  platform: string,
  osRelease: string
): ColorLevel {
  if (env.TERM === 'dumb') {
    return min
  }

  if (platform === 'win32') {
    return detectWin32ColorLevel(osRelease)
  }

  return detectCiOrTeamCityLevel(env, min) ?? detectTermNameLevel(env, min)
}

function detectForcedColorLevel(env: NodeJS.ProcessEnv, argv: readonly string[]): ColorLevel | null {
  const forceColor = parseEnvForceColor(env) ?? parseFlagForceColor(argv)

  if (forceColor === 0) {
    return 0
  }

  return detectCliColorDepth(argv)
}

function detectRawColorLevel(
  env: NodeJS.ProcessEnv,
  argv: readonly string[],
  isTTY: boolean,
  platform: string,
  osRelease: string
): ColorLevel {
  const forced = detectForcedColorLevel(env, argv)

  if (forced !== null) {
    return forced
  }

  if ('TF_BUILD' in env && 'AGENT_NAME' in env) {
    return 1
  }

  const forceColor = parseEnvForceColor(env) ?? parseFlagForceColor(argv)

  if (!isTTY && forceColor === undefined) {
    return 0
  }

  return detectPlatformColorLevel(env, (forceColor ?? 0) as ColorLevel, platform, osRelease)
}

export function detectColorLevel(
  env: NodeJS.ProcessEnv = process.env,
  argv: readonly string[] = process.argv,
  isTTY: boolean = tty.isatty(1),
  platform: string = process.platform,
  osRelease: string = os.release()
): ColorLevel {
  let level = detectRawColorLevel(env, argv, isTTY, platform, osRelease)

  if (env.TERM_PROGRAM === 'vscode' && level === 2) {
    level = 3
  }

  if (env.TMUX && level > 2) {
    level = 2
  }

  return level
}

export function shouldUseRichEightBitDowngrade(env: NodeJS.ProcessEnv = process.env, level: ColorLevel = 2): boolean {
  if (level !== 2 || trimEnv(env.TERM_PROGRAM) !== 'Apple_Terminal' || 'FORCE_COLOR' in env) {
    return false
  }

  return !TRUE_ENV_RE.test(trimEnv(env.HERMES_TUI_TRUECOLOR)) && !TRUECOLOR_ENV_RE.test(trimEnv(env.COLORTERM))
}

function richEightBitColorNumber(red: number, green: number, blue: number): number {
  const rn = red / 255
  const gn = green / 255
  const bn = blue / 255
  const max = Math.max(rn, gn, bn)
  const min = Math.min(rn, gn, bn)
  const lightness = (max + min) / 2
  const saturation = max === min ? 0 : lightness > 0.5 ? (max - min) / (2 - max - min) : (max - min) / (max + min)

  if (saturation < 0.15) {
    const gray = Math.round(lightness * 25)

    return gray === 0 ? 16 : gray === 25 ? 231 : 231 + gray
  }

  return (
    16 + 36 * Math.round(sixCubeChannel(red)) + 6 * Math.round(sixCubeChannel(green)) + Math.round(sixCubeChannel(blue))
  )
}

function rgbToAnsi256(red: number, green: number, blue: number): number {
  if (red === green && green === blue) {
    if (red < 8) {
      return 16
    }

    if (red > 248) {
      return 231
    }

    return Math.round(((red - 8) / 247) * 24) + 232
  }

  return 16 + 36 * Math.round((red / 255) * 5) + 6 * Math.round((green / 255) * 5) + Math.round((blue / 255) * 5)
}

function ansi256ToUnitRgb(code: number): [number, number, number] {
  if (code >= 232) {
    const gray = ((code - 232) * 10 + 8) / 255

    return [gray, gray, gray]
  }

  const offset = code - 16
  const remainder = offset % 36

  return [Math.floor(offset / 36) / 5, Math.floor(remainder / 6) / 5, (remainder % 6) / 5]
}

function ansi256ToAnsi(code: number): number {
  const [red, green, blue] = ansi256ToUnitRgb(code)
  const value = Math.max(red, green, blue) * 2

  if (value === 0) {
    return 30
  }

  const result = 30 + ((Math.round(blue) << 2) | (Math.round(green) << 1) | Math.round(red))

  return value === 2 ? result + 60 : result
}

function hexToRgb(hex: string): [number, number, number] {
  const matches = HEX_DIGITS_RE.exec(hex)

  if (!matches) {
    return [0, 0, 0]
  }

  let digits = matches[0]

  if (digits.length === 3) {
    digits = digits[0]! + digits[0]! + digits[1]! + digits[1]! + digits[2]! + digits[2]!
  }

  const integer = Number.parseInt(digits, 16)

  return [(integer >> 16) & 0xff, (integer >> 8) & 0xff, integer & 0xff]
}

function rgbToSgrOpen(red: number, green: number, blue: number, level: ColorLevel, richEightBit: boolean): string {
  if (richEightBit) {
    return `\x1b[38;5;${richEightBitColorNumber(red, green, blue)}m`
  }

  if (level === 3) {
    return `\x1b[38;2;${red};${green};${blue}m`
  }

  const ansi256 = rgbToAnsi256(red, green, blue)

  return level === 2 ? `\x1b[38;5;${ansi256}m` : `\x1b[${ansi256ToAnsi(ansi256)}m`
}

function resolveNumericColorSgrOpen(color: string, level: ColorLevel, richEightBit: boolean): string {
  if (color.startsWith('ansi256')) {
    const matches = ANSI256_RE.exec(color)

    return matches ? `\x1b[38;5;${Number(matches[1])}m` : ''
  }

  if (color.startsWith('rgb')) {
    const matches = RGB_RE.exec(color)

    return matches ? rgbToSgrOpen(Number(matches[1]), Number(matches[2]), Number(matches[3]), level, richEightBit) : ''
  }

  return ''
}

function resolveColorSgrOpen(color: string, level: ColorLevel, richEightBit: boolean): string {
  if (color.startsWith('ansi:')) {
    const code = ANSI_FG_CODE[color.slice(5)]

    return code === undefined ? '' : `\x1b[${code}m`
  }

  if (color.startsWith('#')) {
    const [red, green, blue] = hexToRgb(color)

    return rgbToSgrOpen(red, green, blue, level, richEightBit && HEX_FULL_RE.test(color))
  }

  return resolveNumericColorSgrOpen(color, level, richEightBit)
}

const PROCESS_COLOR_LEVEL: ColorLevel = detectColorLevel()
const PROCESS_RICH_EIGHT_BIT = shouldUseRichEightBitDowngrade(process.env, PROCESS_COLOR_LEVEL)

export function foregroundSgrPair(
  color: string,
  level: ColorLevel = PROCESS_COLOR_LEVEL,
  richEightBit: boolean = PROCESS_RICH_EIGHT_BIT
): readonly [string, string] {
  if (level <= 0 || !color) {
    return EMPTY_SGR
  }

  const open = resolveColorSgrOpen(color, level, richEightBit)

  return open ? [open, SGR_CLOSE] : EMPTY_SGR
}

interface ThemeSyntaxSgr {
  accent: readonly [string, string]
  border: readonly [string, string]
  text: readonly [string, string]
}

const themeSgrCache = new WeakMap<Theme, Array<ThemeSyntaxSgr | undefined>>()

function resolveThemeSgr(t: Theme, level: ColorLevel, richEightBit: boolean): ThemeSyntaxSgr {
  const slot = (level << 1) | (richEightBit ? 1 : 0)
  let table = themeSgrCache.get(t)

  if (!table) {
    table = []
    themeSgrCache.set(t, table)
  }

  let entry = table[slot]

  if (!entry) {
    entry = {
      accent: foregroundSgrPair(t.color.accent, level, richEightBit),
      border: foregroundSgrPair(t.color.border, level, richEightBit),
      text: foregroundSgrPair(t.color.text, level, richEightBit)
    }
    table[slot] = entry
  }

  return entry
}

function pushToken(tokens: Token[], color: string, text: string): void {
  const prev = tokens[tokens.length - 1]

  if (prev && prev[0] === color) {
    prev[1] += text
  } else {
    tokens.push([color, text])
  }
}

function tokenColor(tok: string, spec: LangSpec, t: Theme): string {
  const ch = tok.charCodeAt(0)

  if (ch === 34 || ch === 39 || ch === 96) {
    return t.color.accent
  }

  if (ch >= 48 && ch <= 57) {
    return t.color.text
  }

  return spec.keywords.has(tok) ? t.color.border : ''
}

function enclosingWordFits(line: string, start: number, end: number): boolean {
  let lo = start
  const minLo = Math.max(0, start - MAX_SAFE_WRAP_WORD)

  while (lo > minLo && line.charCodeAt(lo - 1) > 32) {
    lo--
  }

  let hi = end
  const maxHi = Math.min(line.length, lo + MAX_SAFE_WRAP_WORD + 1)

  while (hi < maxHi && line.charCodeAt(hi) > 32) {
    hi++
  }

  return hi - lo <= MAX_SAFE_WRAP_WORD
}

function isWrapSafeColoredToken(line: string, start: number, tok: string, level: ColorLevel): boolean {
  if (tok.includes('\x1b')) {
    return false
  }

  if (level < 2) {
    return true
  }

  if (tok.length > MAX_SAFE_WRAP_TOKEN || !SAFE_ASCII_WORD_RE.test(tok)) {
    return false
  }

  return enclosingWordFits(line, start, start + tok.length)
}

function tokenSgrPair(tok: string, spec: LangSpec, sgr: ThemeSyntaxSgr): readonly [string, string] | null {
  const ch = tok.charCodeAt(0)

  if (ch === 34 || ch === 39 || ch === 96) {
    return sgr.accent
  }

  if (ch >= 48 && ch <= 57) {
    return sgr.text
  }

  return spec.keywords.has(tok) ? sgr.border : null
}

function formatHighlightedAnsi(
  line: string,
  spec: LangSpec,
  t: Theme,
  level: ColorLevel,
  richEightBit: boolean
): string | null {
  const sgr = resolveThemeSgr(t, level, richEightBit)
  TOKEN_RE.lastIndex = 0
  let match: RegExpExecArray | null
  let last = 0
  let out = ''

  while ((match = TOKEN_RE.exec(line)) !== null) {
    const tok = match[0]
    const pair = tokenSgrPair(tok, spec, sgr)

    if (!pair) {
      continue
    }

    const start = match.index

    if (!isWrapSafeColoredToken(line, start, tok, level)) {
      return null
    }

    if (start > last) {
      out += line.slice(last, start)
    }

    out += pair[0] + tok + pair[1]
    last = start + tok.length
  }

  if (last === 0) {
    return line
  }

  return last < line.length ? out + line.slice(last) : out
}

export function highlightCodeLine(
  line: string,
  lang: string,
  t: Theme,
  level: ColorLevel = PROCESS_COLOR_LEVEL,
  richEightBit: boolean = PROCESS_RICH_EIGHT_BIT
): HighlightedLine {
  if (!line) {
    return { kind: 'empty' }
  }

  const spec = resolve(lang)

  if (!spec) {
    return { kind: 'ansi', text: line }
  }

  if (spec.comment && line.trimStart().startsWith(spec.comment)) {
    return { color: t.color.muted, kind: 'single', text: line }
  }

  if (level <= 0) {
    return { kind: 'ansi', text: line }
  }

  const ansi = formatHighlightedAnsi(line, spec, t, level, richEightBit)

  return ansi !== null ? { kind: 'ansi', text: ansi } : { kind: 'tokens', tokens: highlightLine(line, lang, t) }
}

export function highlightLine(line: string, lang: string, t: Theme): Token[] {
  const spec = resolve(lang)

  if (!spec) {
    return [['', line]]
  }

  if (spec.comment && line.trimStart().startsWith(spec.comment)) {
    return [[t.color.muted, line]]
  }

  const tokens: Token[] = []
  TOKEN_RE.lastIndex = 0
  let match: RegExpExecArray | null
  let last = 0

  while ((match = TOKEN_RE.exec(line)) !== null) {
    const start = match.index
    const tok = match[0]

    if (start > last) {
      pushToken(tokens, '', line.slice(last, start))
    }

    pushToken(tokens, tokenColor(tok, spec, t), tok)
    last = start + tok.length
  }

  if (last < line.length) {
    pushToken(tokens, '', line.slice(last))
  }

  return tokens
}
