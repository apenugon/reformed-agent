// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { Box, Text } from '@hermes/ink'
import { memo, useMemo } from 'react'

import { ensureEmojiPresentation } from '../lib/emoji.js'
import { highlightLine, isHighlightable } from '../lib/syntax.js'
import { splitBoundedLiveBanner } from '../lib/text.js'
import type { Theme } from '../theme.js'

import { closesFence, FENCE_RE, Md } from './markdown.js'

interface FenceState {
  codeFence: string | undefined
  mathCloser: '$$' | '\\]' | null
}

export interface KeyedBlock {
  block: string
  key: string
}

export interface OpenCodeTail {
  lang: string
  lines: string[]
}

const advanceFenceState = (line: string, state: FenceState): void => {
  if (state.codeFence) {
    if (closesFence(line, state.codeFence)) {
      state.codeFence = undefined
    }
  } else if (state.mathCloser) {
    if (line.endsWith(state.mathCloser)) {
      state.mathCloser = null
    }
  } else if (line.startsWith('$$') && (line.length < 4 || !line.endsWith('$$'))) {
    state.mathCloser = '$$'
  } else if (line.startsWith('\\[') && !line.endsWith('\\]')) {
    state.mathCloser = '\\]'
  } else {
    state.codeFence = line.match(FENCE_RE)?.[1]
  }
}

// Split at the last blank line outside code or display maths. A later delta
// cannot change whether an earlier blank line was fenced. Scan each line once.
export const findStableBoundary = (text: string) => {
  const last = text.lastIndexOf('\n\n')
  let boundary = -1
  const state: FenceState = { codeFence: undefined, mathCloser: null }
  let start = 0

  while (start <= last) {
    const end = text.indexOf('\n', start)
    advanceFenceState(text.slice(start, end).trim(), state)

    if (!state.codeFence && !state.mathCloser && text[end + 1] === '\n') {
      boundary = end + 2
    }

    start = end + 1
  }

  return boundary
}

// Split stable prefix into independent top-level blocks at blank-line boundaries
// outside code/math fences so completing paragraph N never re-parses or re-renders
// paragraphs 0..N-1 and sliding live-tail windows reuse surviving block mounts.
export const splitStableBlocks = (text: string): { blocks: KeyedBlock[]; tail: string } => {
  const last = text.lastIndexOf('\n\n')

  if (last < 0) {
    return { blocks: [], tail: text }
  }

  const blocks: KeyedBlock[] = []
  const seen = new Map<string, number>()
  const state: FenceState = { codeFence: undefined, mathCloser: null }
  let blockStart = 0
  let start = 0

  while (start <= last) {
    const end = text.indexOf('\n', start)
    advanceFenceState(text.slice(start, end).trim(), state)

    if (!state.codeFence && !state.mathCloser && text[end + 1] === '\n') {
      const nextStart = end + 2
      const chunk = text.slice(blockStart, nextStart)

      if (chunk.trim()) {
        const n = (seen.get(chunk) ?? 0) + 1
        seen.set(chunk, n)
        blocks.push({ block: chunk, key: n === 1 ? chunk : `${chunk}#${n}` })
      }

      blockStart = nextStart
    }

    start = end + 1
  }

  return { blocks, tail: text.slice(blockStart) }
}

// Parse a tail that is a single open (or just-closed final-line) fenced code
// block so per-line memoisation avoids re-highlighting every prior line on
// every token delta. Nested markdown fences and closed blocks followed by more
// lines fall back to <Md> for exact parity.
export const parseStreamingCodeTail = (tail: string): null | OpenCodeTail => {
  if (!tail) {
    return null
  }

  const nl = tail.indexOf('\n')
  const header = nl < 0 ? tail : tail.slice(0, nl)
  const fence = header.match(FENCE_RE)

  if (!fence) {
    return null
  }

  const marker = fence[1]!
  const lang = fence[2]!.trim().toLowerCase()

  if (lang === 'md' || lang === 'markdown') {
    return null
  }

  if (nl < 0) {
    return { lang, lines: [] }
  }

  const lines = tail.slice(nl + 1).split('\n')

  for (let i = 0; i < lines.length; i++) {
    if (closesFence(lines[i]!, marker)) {
      if (i === lines.length - 1) {
        lines.pop()

        return { lang, lines }
      }

      return null
    }
  }

  return { lang, lines }
}

const HighlightedCodeLine = memo(function HighlightedCodeLine({
  highlighted,
  isDiff,
  lang,
  line,
  t
}: HighlightedCodeLineProps) {
  const rendered = ensureEmojiPresentation(line)

  if (highlighted) {
    return (
      <Text>
        {highlightLine(rendered, lang, t).map(([color, tok], kk) =>
          color ? (
            <Text color={color} key={kk}>
              {tok}
            </Text>
          ) : (
            <Text key={kk}>{tok}</Text>
          )
        )}
      </Text>
    )
  }

  const add = isDiff && rendered.startsWith('+')
  const del = isDiff && rendered.startsWith('-')
  const hunk = isDiff && rendered.startsWith('@@')

  return (
    <Text
      backgroundColor={add ? t.color.diffAdded : del ? t.color.diffRemoved : undefined}
      color={add ? t.color.diffAddedWord : del ? t.color.diffRemovedWord : hunk ? t.color.muted : undefined}
      dimColor={isDiff && !add && !del && !hunk && rendered.startsWith(' ')}
    >
      {rendered}
    </Text>
  )
})

const StreamingCodeTail = memo(function StreamingCodeTail({ lang, lines, t }: StreamingCodeTailProps) {
  const isDiff = lang === 'diff'
  const highlighted = !isDiff && isHighlightable(lang)
  const label = lang && !isDiff ? ensureEmojiPresentation(lang) : ''

  return (
    <Box flexDirection="column" paddingLeft={2}>
      {label ? <Text color={t.color.muted}>{'─ ' + label}</Text> : null}

      {lines.map((line, i) => (
        <HighlightedCodeLine highlighted={highlighted} isDiff={isDiff} key={i} lang={lang} line={line} t={t} />
      ))}
    </Box>
  )
})

export const StreamingMd = memo(function StreamingMd({ compact, t, text }: StreamingMdProps) {
  const { banner, body } = splitBoundedLiveBanner(text)
  const { blocks, tail } = useMemo(() => splitStableBlocks(body), [body])
  const codeTail = useMemo(() => parseStreamingCodeTail(tail), [tail])

  if (!banner && blocks.length === 0) {
    return codeTail ? (
      <StreamingCodeTail lang={codeTail.lang} lines={codeTail.lines} t={t} />
    ) : (
      <Md compact={compact} t={t} text={tail} />
    )
  }

  return (
    <Box flexDirection="column">
      {banner ? (
        <Text color={t.color.muted} wrap="wrap-trim">
          {banner}
        </Text>
      ) : null}

      {blocks.map(({ block, key }) => (
        <Md compact={compact} key={key} t={t} text={block} />
      ))}

      {tail ? (
        codeTail ? (
          <StreamingCodeTail lang={codeTail.lang} lines={codeTail.lines} t={t} />
        ) : (
          <Md compact={compact} t={t} text={tail} />
        )
      ) : null}
    </Box>
  )
})

interface HighlightedCodeLineProps {
  highlighted: boolean
  isDiff: boolean
  lang: string
  line: string
  t: Theme
}

interface StreamingCodeTailProps {
  lang: string
  lines: string[]
  t: Theme
}

interface StreamingMdProps {
  compact?: boolean
  t: Theme
  text: string
}
