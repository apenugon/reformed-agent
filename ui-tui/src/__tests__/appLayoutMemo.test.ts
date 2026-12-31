// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { PassThrough } from 'node:stream'

import { renderSync, type ScrollBoxHandle } from '@hermes/ink'
import React from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { GatewayProvider } from '../app/gatewayContext.js'
import type { AppLayoutComposerProps, AppLayoutProps, GatewayServices } from '../app/interfaces.js'
import { resetOverlayState } from '../app/overlayStore.js'
import { resetTurnState } from '../app/turnStore.js'
import { patchUiState, resetUiState } from '../app/uiStore.js'
import type * as AppChrome from '../components/appChrome.js'
import { AppLayout } from '../components/appLayout.js'
import { DEFAULT_VOICE_RECORD_KEY } from '../lib/platform.js'
import { DEFAULT_THEME } from '../theme.js'
import type { Msg } from '../types.js'

const statusRuleSpy = vi.hoisted(() => vi.fn())

vi.mock('../components/appChrome.js', async importOriginal => {
  const actual = await importOriginal<typeof AppChrome>()

  return {
    ...actual,
    StatusRule: (props: Parameters<typeof actual.StatusRule>[0]) => {
      statusRuleSpy(props.cols)

      return React.createElement(actual.StatusRule, props)
    }
  }
})

const noop = () => {}

const fakeGateway: GatewayServices = {
  gw: {
    drain: noop,
    kill: noop,
    off: noop,
    on: noop,
    request: async () => null,
    supports: () => true
  } as unknown as GatewayServices['gw'],
  rpc: async () => null
}

const makeScrollRef = (count: number): { current: ScrollBoxHandle } => ({
  current: {
    getLastManualScrollAt: () => 0,
    getPendingDelta: () => 0,
    getScrollHeight: () => count * 3,
    getScrollTop: () => 0,
    getViewportHeight: () => 34,
    getViewportTop: () => 0,
    isSticky: () => true,
    scrollBy: noop,
    scrollTo: noop,
    scrollToBottom: noop,
    setClampBounds: noop,
    subscribe: () => noop
  } as unknown as ScrollBoxHandle
})

const makeComposer = (text: string, cols: number): AppLayoutComposerProps => ({
  cols,
  compIdx: 0,
  completions: [],
  draft: { text },
  empty: text.length === 0,
  handleTextPaste: () => null,
  inputBuf: [],
  pagerPageSize: 10,
  queueEditIdx: null,
  queuedDisplay: [],
  submit: noop,
  updateInput: noop,
  voiceRecordKey: DEFAULT_VOICE_RECORD_KEY
})

const makeStaticProps = (rowCount: number, measureRef: (key: string) => () => void) => {
  const historyItems: Msg[] = Array.from({ length: rowCount }, (_, i) => ({
    role: i % 2 === 0 ? 'user' : 'assistant',
    text: i % 2 === 0 ? `Question ${i}` : `Answer ${i} with **bold** and \`code_${i}\``
  }))

  return {
    actions: {
      answerApproval: noop,
      answerClarify: noop,
      answerSecret: noop,
      answerSudo: noop,
      clearSelection: noop,
      onModelSelect: noop,
      resumeById: noop,
      setStickyPrompt: noop
    },
    mouseTracking: false,
    progress: { showProgressArea: false },
    status: {
      cwdLabel: '~/repo',
      goodVibesTick: 0,
      sessionStartedAt: 1_700_000_000_000,
      showStickyPrompt: false,
      statusColor: DEFAULT_THEME.color.ok,
      stickyPrompt: '',
      voiceLabel: ''
    },
    transcript: {
      historyItems,
      scrollRef: makeScrollRef(rowCount),
      virtualHistory: {
        bottomSpacer: 0,
        end: rowCount,
        measureRef,
        offsets: historyItems.map((_, i) => i * 3),
        start: 0,
        topSpacer: 0
      },
      virtualRows: historyItems.map((msg, index) => ({ index, key: `m${index}`, msg }))
    }
  } satisfies Omit<AppLayoutProps, 'composer'>
}

describe('AppLayout memo isolation across composer keystrokes', () => {
  beforeEach(() => {
    statusRuleSpy.mockClear()
    resetUiState()
    resetTurnState()
    resetOverlayState()
  })

  it.each(['bottom', 'top'] as const)(
    'skips TranscriptPane (500 rows) and StatusRulePane re-renders on keystrokes with statusBar=%s',
    statusBar => {
      patchUiState({ busy: false, sid: 's1', status: 'ready', statusBar, theme: DEFAULT_THEME })
      const stdout = Object.assign(new PassThrough(), { columns: 120, isTTY: true, rows: 42 })
      const stdin = Object.assign(new PassThrough(), { isTTY: true, ref: noop, setRawMode: noop, unref: noop })
      const stderr = Object.assign(new PassThrough(), { isTTY: false })
      const measureRef = vi.fn(() => noop)
      const staticProps = makeStaticProps(500, measureRef)

      const renderTree = (text: string, cols: number) =>
        React.createElement(
          GatewayProvider,
          { value: fakeGateway },
          React.createElement(AppLayout, { ...staticProps, composer: makeComposer(text, cols) })
        )

      const instance = renderSync(renderTree('initial prompt', 120), {
        patchConsole: false,
        stderr: stderr as NodeJS.WriteStream,
        stdin: stdin as NodeJS.ReadStream,
        stdout: stdout as NodeJS.WriteStream
      })

      try {
        expect(measureRef).toHaveBeenCalledTimes(500)
        expect(statusRuleSpy).toHaveBeenCalledTimes(1)
        expect(statusRuleSpy).toHaveBeenLastCalledWith(120)

        let text = 'initial prompt'

        for (let i = 0; i < 20; i++) {
          text += String.fromCharCode(97 + (i % 26))
          instance.rerender(renderTree(text, 120))
        }

        expect(measureRef).toHaveBeenCalledTimes(500)
        expect(statusRuleSpy).toHaveBeenCalledTimes(1)

        instance.rerender(renderTree(text, 100))

        expect(measureRef).toHaveBeenCalledTimes(1000)
        expect(statusRuleSpy).toHaveBeenCalledTimes(2)
        expect(statusRuleSpy).toHaveBeenLastCalledWith(100)
      } finally {
        instance.unmount()
        instance.cleanup()
      }
    }
  )
})
