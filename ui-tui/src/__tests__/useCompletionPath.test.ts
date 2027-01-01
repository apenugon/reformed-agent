// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { PassThrough } from 'stream'

import { renderSync } from '@hermes/ink'
import React, { useEffect } from 'react'
import { describe, expect, it, vi } from 'vitest'

import type { CompletionItem } from '../app/interfaces.js'
import type { GatewayClient } from '../gatewayClient.js'
import { completionRequestForInput, extractTabPath, useCompletion } from '../hooks/useCompletion.js'

const REFERENCE_TAB_PATH_RE = /((?:["']?(?:[A-Za-z]:[\\/]|\.{1,2}\/|~\/|\/|@|[^"'`\s]+\/))[^\s]*)$/

const referenceExtract = (input: string): string | null => input.match(REFERENCE_TAB_PATH_RE)?.[1] ?? null

const PARITY_CASES: readonly string[] = [
  '',
  ' ',
  '\t\n\v\f\r',
  'hello',
  'hello world',
  'read ./file.ts ',
  'read\t./file.ts',
  'read\n../parent/file.ts',
  'read\v~/notes.md',
  'read\f/etc/hosts',
  'read\rsrc/index.ts',
  'read\u00a0./nbsp.ts',
  'read\u1680./ogham.ts',
  'read\u2000./enquad.ts',
  'read\u200a./hair.ts',
  'read\u2028./lsep.ts',
  'read\u2029./psep.ts',
  'read\u202f./nnbsp.ts',
  'read\u205f./mmsp.ts',
  'read\u3000./ideographic.ts',
  'read\ufeff./bom.ts',
  'trail\u1680',
  'trail\ufeff',
  '\x01abc/def',
  '\x08plain',
  '\x0eplain',
  'caf\u00e9/menu',
  '\u4e2d\u6587/file',
  '\u4e2d\u6587plain',
  '/',
  './',
  '../',
  '~/',
  '@',
  'foo/bar',
  'a/b/c',
  '"./quoted.ts"',
  "'../single.ts'",
  '`~/backtick.ts`',
  '""/double',
  "''/single",
  'a"/slash',
  'a"`/slash',
  '"foo"a/b',
  '"foo"bar',
  '""',
  '"',
  "'",
  '`',
  '@user',
  'hi @user',
  '"@user',
  "'@user",
  '`@user',
  'a@b',
  'a"@b',
  'a@b/c',
  'a"@b/c',
  'a`b@c',
  'C:\\',
  'C:\\Users\\name\\file.txt',
  'z:\\lower',
  'A:/forward',
  'a:/forward',
  '"C:\\quoted',
  "'C:\\single",
  '`C:\\backtick',
  'preC:\\drive',
  'pre"C:\\drive',
  "pre'C:\\drive",
  '1:\\notdrive',
  '@:\\atfirst',
  '[:\\bracket',
  '`:\\tick',
  '{\\brace',
  '{:\\bracecolon',
  '::\\colons',
  ':\\leading',
  'a :\\spaced',
  '1:\\2:\\none',
  '1:\\C:\\second',
  '1:\\a@b',
  'C:\\@after',
  'a@C:\\before',
  '":\\/slash',
  'C:\\"a/b',
  '"C:\\"a/b',
  'fooC:\\bar/baz',
  'fooC:\\"bar/baz',
  '{"key":"value","nested":{"port":8080,"host":"localhost"}}'
]

const generateCombinatorialCases = (): string[] => {
  const atoms = ['a', 'Z', '1', '[', '{', '"', "'", '`', '/', '\\', ':', '@', '.', '~', ' ', '\u1680', '\ufeff']
  const cases: string[] = []
  let seed = 0x12345678

  const nextInt = (bound: number): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0

    return seed % bound
  }

  for (let i = 0; i < 600; i++) {
    const length = 1 + nextInt(10)
    let sample = ''

    for (let j = 0; j < length; j++) {
      sample += atoms[nextInt(atoms.length)]
    }

    cases.push(sample)
  }

  return cases
}

describe('extractTabPath', () => {
  it('matches the reference TAB_PATH_RE across every edge case', () => {
    for (const sample of PARITY_CASES) {
      expect(extractTabPath(sample), JSON.stringify(sample)).toBe(referenceExtract(sample))
    }
  })

  it('matches the reference TAB_PATH_RE across combinatorial token shapes', () => {
    for (const sample of generateCombinatorialCases()) {
      expect(extractTabPath(sample), JSON.stringify(sample)).toBe(referenceExtract(sample))
    }
  })

  it('handles 50 KiB non-path pastes and 10 KiB minified JSON without backtracking', () => {
    const longToken = `hdr.${'abcdefghij0123456789-_'.repeat(2300)}.sig`
    const jsonEntries = Array.from({ length: 500 }, (_, i) => `"k${i}":"val_${i}:item"`).join(',')
    const minifiedJson = `{${jsonEntries}}`
    const longThenPath = `${longToken} src/hooks/useCompletion.ts`

    expect(longToken.length).toBeGreaterThan(50_000)
    expect(minifiedJson.length).toBeGreaterThan(10_000)
    expect(extractTabPath(longToken)).toBeNull()
    expect(extractTabPath(minifiedJson)).toBeNull()
    expect(extractTabPath(longThenPath)).toBe('src/hooks/useCompletion.ts')
  })
})

describe('completionRequestForInput path extraction integration', () => {
  it('returns null for /model and non-path inputs, and exact replaceFrom for Unicode-delimited paths', () => {
    expect(completionRequestForInput('/model')).toBeNull()
    expect(completionRequestForInput('/model foo')).toBeNull()
    expect(completionRequestForInput('plain prompt')).toBeNull()
    expect(completionRequestForInput('read ./file.ts ')).toBeNull()

    expect(completionRequestForInput('read\u1680./file.ts')).toEqual({
      method: 'complete.path',
      params: { word: './file.ts' },
      replaceFrom: 5
    })

    expect(completionRequestForInput('read\ufeff"C:\\work\\a.ts')).toEqual({
      method: 'complete.path',
      params: { word: '"C:\\work\\a.ts' },
      replaceFrom: 5
    })
  })

  it('falls back to unavailable meta when the gateway rejects with an empty Error message', async () => {
    const gw = { request: vi.fn(() => Promise.reject(new Error(''))) } as unknown as GatewayClient

    let settle: (rows: CompletionItem[]) => void = () => {}
    const settled = new Promise<CompletionItem[]>(resolve => (settle = resolve))

    const Probe = () => {
      const { completions } = useCompletion('read ./file.ts', false, gw)

      useEffect(() => {
        if (completions.length) {
          settle(completions)
        }
      }, [completions])

      return null
    }

    const [stdout, stdin, stderr] = [new PassThrough(), new PassThrough(), new PassThrough()]
    Object.assign(stdout, { columns: 80, isTTY: false, rows: 24 })

    const instance = renderSync(React.createElement(Probe), {
      patchConsole: false,
      stderr: stderr as unknown as NodeJS.WriteStream,
      stdin: stdin as unknown as NodeJS.ReadStream,
      stdout: stdout as unknown as NodeJS.WriteStream
    })

    const rows = await settled

    instance.unmount()
    instance.cleanup()

    expect(rows).toEqual([{ display: 'completion unavailable', meta: 'unavailable', text: '' }])
  })
})
