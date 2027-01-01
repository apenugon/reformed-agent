// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { useEffect, useRef, useState } from 'react'

import type { CompletionItem } from '../app/interfaces.js'
import { localSlashNames, withLocalSlashCompletions } from '../app/slash/registry.js'
import { looksLikeSlashCommand } from '../domain/slash.js'
import type { GatewayClient } from '../gatewayClient.js'
import type { CompletionResponse } from '../gatewayTypes.js'
import { asRpcResult } from '../lib/rpc.js'

const isWhitespaceAt = (input: string, index: number): boolean => {
  const code = input.charCodeAt(index)

  if (code <= 0x7f) {
    return code === 0x20 || (code >= 0x09 && code <= 0x0d)
  }

  return /\s/.test(input[index]!)
}

const isAsciiLetter = (code: number): boolean => {
  const lower = code | 0x20

  return lower >= 0x61 && lower <= 0x7a
}

const isQuoteOrBacktick = (code: number): boolean => code === 0x22 || code === 0x27 || code === 0x60

const findTrailingTokenStart = (input: string): number => {
  let index = input.length

  while (index > 0 && !isWhitespaceAt(input, index - 1)) {
    index--
  }

  return index
}

const findSlashPathStart = (input: string, tokenStart: number): number => {
  const slashIndex = input.indexOf('/', tokenStart)

  if (slashIndex === -1) {
    return input.length
  }

  let start = slashIndex

  while (start > tokenStart && !isQuoteOrBacktick(input.charCodeAt(start - 1))) {
    start--
  }

  return start
}

const findDriveBackslashStart = (input: string, tokenStart: number, limit: number): number => {
  let colonIndex = input.indexOf(':\\', tokenStart + 1)

  while (colonIndex !== -1 && colonIndex < limit) {
    if (isAsciiLetter(input.charCodeAt(colonIndex - 1))) {
      return colonIndex - 1
    }

    colonIndex = input.indexOf(':\\', colonIndex + 2)
  }

  return limit
}

const includeLeadingQuote = (input: string, tokenStart: number, coreStart: number): number => {
  if (coreStart <= tokenStart) {
    return coreStart
  }

  const prev = input.charCodeAt(coreStart - 1)

  return prev === 0x22 || prev === 0x27 ? coreStart - 1 : coreStart
}

export function extractTabPath(input: string): string | null {
  const tokenStart = findTrailingTokenStart(input)
  const len = input.length

  if (tokenStart === len) {
    return null
  }

  const slashStart = findSlashPathStart(input, tokenStart)

  if (slashStart === tokenStart) {
    return input.slice(tokenStart)
  }

  const atIndex = input.indexOf('@', tokenStart)
  const limit = Math.min(slashStart, atIndex === -1 ? len : atIndex)
  const coreStart = findDriveBackslashStart(input, tokenStart, limit)

  if (coreStart === len) {
    return null
  }

  return input.slice(includeLeadingQuote(input, tokenStart, coreStart))
}

export function completionRequestForInput(
  input: string
):
  | { method: 'complete.path'; params: { word: string }; replaceFrom: number }
  | { method: 'complete.slash'; params: { local_names: string[]; text: string }; replaceFrom: number }
  | null {
  const isSlashCommand = looksLikeSlashCommand(input)
  const pathWord = isSlashCommand ? null : extractTabPath(input)

  if (!isSlashCommand && !pathWord) {
    return null
  }

  // `/model` uses the two-step ModelPicker (real curated IDs).
  // Slash completion here only showed short aliases + vendor/family meta.
  if (isSlashCommand && /^\/model(?:\s|$)/.test(input)) {
    return null
  }

  if (isSlashCommand) {
    return { method: 'complete.slash', params: { local_names: localSlashNames, text: input }, replaceFrom: 1 }
  }

  return {
    method: 'complete.path',
    params: { word: pathWord! },
    replaceFrom: input.length - pathWord!.length
  }
}

export function useCompletion(input: string, blocked: boolean, gw: GatewayClient) {
  const [completions, setCompletions] = useState<CompletionItem[]>([])
  const [compIdx, setCompIdx] = useState(0)
  const [compReplace, setCompReplace] = useState(0)
  const ref = useRef('')

  useEffect(() => {
    const clear = () => {
      setCompletions(prev => (prev.length ? [] : prev))
      setCompIdx(prev => (prev ? 0 : prev))
      setCompReplace(prev => (prev ? 0 : prev))
    }

    if (blocked) {
      ref.current = ''
      clear()

      return
    }

    if (input === ref.current) {
      return
    }

    ref.current = input

    const request = completionRequestForInput(input)

    if (!request) {
      clear()

      return
    }

    const t = setTimeout(() => {
      if (ref.current !== input) {
        return
      }

      gw.request<CompletionResponse>(request.method, request.params)
        .then(raw => {
          if (ref.current !== input) {
            return
          }

          const r = asRpcResult<CompletionResponse>(raw)

          const items = r?.items ?? []
          setCompletions(request.method === 'complete.slash' ? withLocalSlashCompletions(input, items) : items)
          setCompIdx(0)
          setCompReplace(request.method === 'complete.slash' ? (r?.replace_from ?? 1) : request.replaceFrom)
        })
        .catch((e: unknown) => {
          if (ref.current !== input) {
            return
          }

          const items = [
            {
              text: '',
              display: 'completion unavailable',
              meta: e instanceof Error && e.message ? e.message : 'unavailable'
            }
          ]

          // The notice stays first: Enter sends what was typed, which may be a gateway name.
          setCompletions(
            request.method === 'complete.slash' ? [...items, ...withLocalSlashCompletions(input, [])] : items
          )
          setCompIdx(0)
          setCompReplace(request.replaceFrom)
        })
    }, 60)

    return () => clearTimeout(t)
  }, [blocked, gw, input])

  return { completions, compIdx, setCompIdx, compReplace }
}
