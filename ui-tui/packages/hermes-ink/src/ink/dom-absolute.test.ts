// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import { describe, expect, it } from 'vitest'

import { appendChildNode, createNode, createTextNode, insertBeforeNode, removeChildNode, setStyle } from './dom.js'
import Output from './output.js'
import renderNodeToOutput, { resetScrollHint } from './render-node-to-output.js'
import { CharPool, createScreen, HyperlinkPool, StylePool } from './screen.js'
import applyStyles from './styles.js'

function applyBoxStyle(node: ReturnType<typeof createNode>, style: Parameters<typeof setStyle>[1]): void {
  setStyle(node, style)

  if (node.yogaNode) {
    applyStyles(node.yogaNode, style)
  }
}

function readRow(screen: ReturnType<typeof createScreen>, y: number, width: number): string {
  let out = ''

  for (let x = 0; x < width; x++) {
    out += screen.charPool.get(screen.cells[(y * screen.width + x) << 1]!)
  }

  return out
}

describe('DOMElement absoluteDescendants tracking', () => {
  it('tracks dynamic add, insertBefore, remove, reparent, style toggle, and text children accurately', () => {
    const root = createNode('ink-root')
    const branchA = createNode('ink-box')
    const branchB = createNode('ink-box')
    const mid = createNode('ink-box')
    const abs1 = createNode('ink-box')
    const abs2 = createNode('ink-box')
    const text = createTextNode('label')

    setStyle(abs1, { position: 'absolute' })
    setStyle(abs2, { position: 'absolute' })

    // Build nested subtree before attaching
    appendChildNode(mid, abs1)
    insertBeforeNode(mid, abs2, abs1)
    insertBeforeNode(mid, text, abs1)
    expect(mid.absoluteDescendants).toBe(2)

    // Attach subtree -> propagates to branchA and root
    appendChildNode(root, branchA)
    appendChildNode(root, branchB)
    appendChildNode(branchA, mid)
    expect(branchA.absoluteDescendants).toBe(2)
    expect(root.absoluteDescendants).toBe(2)
    expect(branchB.absoluteDescendants).toBe(0)

    // Reparent mid from branchA to branchB via insertBeforeNode
    const anchor = createNode('ink-box')
    appendChildNode(branchB, anchor)
    insertBeforeNode(branchB, mid, anchor)
    expect(branchA.absoluteDescendants).toBe(0)
    expect(branchB.absoluteDescendants).toBe(2)
    expect(root.absoluteDescendants).toBe(2)

    // Toggle position on attached element and on #text node
    setStyle(abs1, { position: 'relative' })
    expect(mid.absoluteDescendants).toBe(1)
    expect(branchB.absoluteDescendants).toBe(1)
    expect(root.absoluteDescendants).toBe(1)

    setStyle(abs1, { position: 'absolute' })
    expect(root.absoluteDescendants).toBe(2)

    setStyle(text, { position: 'absolute' })
    expect(root.absoluteDescendants).toBe(2)

    // Remove and double-remove must never underflow
    removeChildNode(mid, abs2)
    expect(mid.absoluteDescendants).toBe(1)
    expect(root.absoluteDescendants).toBe(1)

    removeChildNode(mid, abs2)
    expect(mid.absoluteDescendants).toBe(1)
    expect(root.absoluteDescendants).toBe(1)

    removeChildNode(branchB, mid)
    expect(branchB.absoluteDescendants).toBe(0)
    expect(root.absoluteDescendants).toBe(0)

    root.yogaNode?.freeRecursive()
    mid.yogaNode?.freeRecursive()
    abs2.yogaNode?.freeRecursive()
  })

  it('re-blits escaping nested absolute overlays on clean blit and skips when count is zero', () => {
    const sp = new StylePool()
    const cp = new CharPool()
    const hp = new HyperlinkPool()
    const root = createNode('ink-root')
    applyBoxStyle(root, { flexDirection: 'column', width: 20, height: 6 })

    const topBox = createNode('ink-box')
    applyBoxStyle(topBox, { width: 20, height: 3, overflow: 'hidden' })
    const topText = createNode('ink-text')
    const topLeaf = createTextNode('BACKGROUND')
    insertBeforeNode(topText, topLeaf, topLeaf)
    appendChildNode(topBox, topText)

    const footer = createNode('ink-box')
    applyBoxStyle(footer, { width: 20, height: 3 })
    const wrapper = createNode('ink-box')
    applyBoxStyle(wrapper, { width: 20, height: 3 })
    const overlay = createNode('ink-box')
    applyBoxStyle(overlay, { position: 'absolute', top: -2, left: 0, width: 7, height: 1 })
    const overlayText = createNode('ink-text')
    const overlayLeaf = createTextNode('OVERLAY')
    insertBeforeNode(overlayText, overlayLeaf, overlayLeaf)
    appendChildNode(overlay, overlayText)

    appendChildNode(wrapper, overlay)
    appendChildNode(footer, wrapper)
    appendChildNode(root, topBox)
    appendChildNode(root, footer)
    expect(footer.absoluteDescendants).toBe(1)
    expect(wrapper.absoluteDescendants).toBe(1)

    root.yogaNode!.calculateLayout(20, 6)

    // Frame 1: full render paints BACKGROUND on row 0 and OVERLAY at row 1 (y = 3 + (-2) = 1)
    const screen1 = createScreen(20, 6, sp, cp, hp)
    const out1 = new Output({ width: 20, height: 6, stylePool: sp, screen: screen1 })
    resetScrollHint()
    renderNodeToOutput(root, out1, { prevScreen: undefined })
    out1.get()
    expect(readRow(screen1, 1, 7)).toBe('OVERLAY')

    // Frame 2: dirty topBox (clipped), footer stays clean -> clean blit must still preserve OVERLAY!
    topBox.dirty = true
    const screen2 = createScreen(20, 6, sp, cp, hp)
    const out2 = new Output({ width: 20, height: 6, stylePool: sp, screen: screen2 })
    resetScrollHint()
    renderNodeToOutput(root, out2, { prevScreen: screen1 })
    out2.get()
    expect(readRow(screen2, 1, 7)).toBe('OVERLAY')

    // Frame 3: topBox clean too -> root clean blit with absoluteDescendants > 0 succeeds,
    // and removing overlay drops absoluteDescendants to 0 for O(1) clean blit.
    removeChildNode(wrapper, overlay)
    expect(footer.absoluteDescendants).toBe(0)
    expect(root.absoluteDescendants).toBe(0)
    root.yogaNode!.calculateLayout(20, 6)

    const screen3 = createScreen(20, 6, sp, cp, hp)
    const out3 = new Output({ width: 20, height: 6, stylePool: sp, screen: screen3 })
    resetScrollHint()
    renderNodeToOutput(root, out3, { prevScreen: screen2 })
    out3.get()

    // Now footer is clean with absoluteDescendants === 0 -> clean blit skips walk cleanly
    topBox.dirty = true
    const screen4 = createScreen(20, 6, sp, cp, hp)
    const out4 = new Output({ width: 20, height: 6, stylePool: sp, screen: screen4 })
    resetScrollHint()
    renderNodeToOutput(root, out4, { prevScreen: screen3 })
    out4.get()
    expect(readRow(screen4, 0, 10)).toBe('BACKGROUND')

    root.yogaNode?.freeRecursive()
    overlay.yogaNode?.freeRecursive()
  })
})
