// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

import assert from "node:assert/strict";
import test from "node:test";
import { history, openDesktop, outcome, session, settle } from "./shell.mjs";

const attached = "desktop://gateway-connected";
const stream = "desktop://chat-stream";
const closeRequest = "tauri://close-requested";
const text = (value) => [{ kind: "text", text: value }];

function withAsyncRaf(window) {
  let nextId = 1;
  const queued = new Map();
  let scheduled = 0;
  let cancelled = 0;
  window.requestAnimationFrame = (cb) => {
    scheduled += 1;
    const id = nextId++;
    queued.set(id, cb);
    return id;
  };
  window.cancelAnimationFrame = (id) => {
    if (queued.delete(id)) cancelled += 1;
  };
  return {
    queued,
    counts: () => ({ scheduled, cancelled, pending: queued.size }),
    flush() {
      const entries = [...queued.entries()];
      queued.clear();
      for (const [, cb] of entries) cb();
    },
  };
}

test("rapid deltas coalesce into one animation frame and skip unsent saves", async (t) => {
  let raf;
  const desktop = await openDesktop(t, {
    list_sessions: () => ({ sessions: [session("current")], next_offset: null }),
    load_unsent: () => ({ revision: 0, text: "", newChat: false, messages: [] }),
    save_unsent: () => {},
    finish_close: () => {},
  }, {
    before(window) {
      raf = withAsyncRaf(window);
    },
  });
  const { calls, emit, get } = desktop;
  emit(attached, outcome({
    sessions: [session("current")],
    active_session: history("current"),
  }));
  // Drain bootstrap first-frame callbacks.
  raf.flush();
  raf.flush();
  const baseScheduled = raf.counts().scheduled;
  const savesBefore = calls("save_unsent").length;

  for (let i = 1; i <= 200; i += 1) {
    emit(stream, {
      kind: "message_delta",
      session_id: "current",
      message_id: "reply",
      content: `chunk ${i}`,
      blocks: [],
    });
  }
  assert.equal(raf.counts().scheduled - baseScheduled, 1, "200 rapid deltas schedule 1 frame");
  assert.equal(raf.counts().pending, 1);
  assert.equal(calls("save_unsent").length, savesBefore, "pure deltas do not trigger unsent saves");

  raf.flush();
  assert.equal(raf.counts().pending, 0);
  assert.equal(get("chat-transcript").querySelector(".role-assistant p").textContent, "chunk 200");

  // Two distinct streaming messages in the same frame flush the first before queuing the second.
  emit(stream, {
    kind: "message_delta",
    session_id: "current",
    message_id: "reply",
    content: "chunk 201",
    blocks: [],
  });
  emit(stream, {
    kind: "message_delta",
    session_id: "current",
    message_id: "reply-2",
    content: "second reply",
    blocks: [],
  });
  assert.match(get("chat-transcript").textContent, /chunk 201/);
  raf.flush();
  assert.match(get("chat-transcript").textContent, /second reply/);
  assert.equal(calls("save_unsent").length, savesBefore);
});

test("terminal events, Stop, disconnect, session switch and close cancel pending frames cleanly", async (t) => {
  let raf;
  const saved = [];
  const desktop = await openDesktop(t, {
    list_sessions: () => ({ sessions: [session("current"), session("other")], next_offset: null }),
    load_session_history: ({ sessionId }) => history(sessionId),
    cancel_turn: ({ sessionId }) => ({ session_id: sessionId, cancelled: true }),
    load_unsent: () => ({ revision: 0, text: "", newChat: false, messages: [] }),
    save_unsent: (args) => saved.push(args),
    finish_close: () => {},
  }, {
    before(window) {
      raf = withAsyncRaf(window);
    },
  });
  const { calls, emit, get, window } = desktop;
  emit(attached, outcome({
    sessions: [session("current"), session("other")],
    active_session: history("current"),
  }));
  raf.flush();
  raf.flush();

  const sendDelta = (content, message_id = "r1") => emit(stream, {
    kind: "message_delta",
    session_id: "current",
    message_id,
    content,
    blocks: [],
  });

  // 1. Stop mid-stream flushes buffered delta immediately with zero leaked timers.
  sendDelta("before stop");
  assert.equal(raf.counts().pending, 1);
  get("chat-stop-btn").click();
  await settle();
  assert.equal(raf.counts().pending, 0);
  assert.match(get("chat-transcript").textContent, /before stop/);
  assert.ok(raf.counts().cancelled >= 1);

  // 2. message_complete cancels pending frame and renders final text synchronously.
  sendDelta("buffered before complete");
  assert.equal(raf.counts().pending, 1);
  emit(stream, {
    kind: "message_complete",
    session_id: "current",
    message_id: "r1",
    content: "final text",
    blocks: [],
    status: "complete",
    reply_saved: true,
    error: null,
    warning: null,
  });
  assert.equal(raf.counts().pending, 0);
  assert.match(get("chat-transcript").textContent, /final text/);

  // 3. Disconnect mid-stream cancels pending frame and marks reply Not finished.
  sendDelta("before disconnect", "r2");
  assert.equal(raf.counts().pending, 1);
  emit(stream, { kind: "gateway_disconnected" });
  assert.equal(raf.counts().pending, 0);
  assert.match(get("chat-transcript").textContent, /Not finished.*before disconnect/);

  // 4. Reconnect, stream, then switch to another session and New chat mid-stream.
  emit(attached, outcome({
    sessions: [session("current"), session("other")],
    active_session: history("current"),
  }));
  sendDelta("stale chat text", "r3");
  assert.equal(raf.counts().pending, 1);
  get("session-list").querySelectorAll("button")[1].click();
  await settle();
  assert.equal(raf.counts().pending, 0);
  assert.equal(get("workspace-heading").textContent, "other");
  assert.doesNotMatch(get("chat-transcript").textContent, /stale chat text/);

  // Reopen current, start streaming, click New chat mid-stream.
  get("session-list").querySelectorAll("button")[0].click();
  await settle();
  sendDelta("stale before new chat", "r3b");
  assert.equal(raf.counts().pending, 1);
  get("new-chat-btn").click();
  assert.equal(raf.counts().pending, 0);
  assert.equal(get("chat-transcript").hidden, true);

  // 5. Reopen current, then pagehide cancels pending frame and saves draft immediately.
  get("session-list").querySelectorAll("button")[0].click();
  await settle();
  get("chat-input").value = "draft on pagehide";
  sendDelta("mid stream pagehide", "r4");
  assert.equal(raf.counts().pending, 1);
  window.dispatchEvent(new window.Event("pagehide"));
  assert.equal(raf.counts().pending, 0);
  assert.equal(saved.at(-1).text, "draft on pagehide");

  // 6. Window close <300ms mid-stream cancels frame and saves latest draft before finish_close.
  get("chat-input").value = "draft before close";
  sendDelta("mid stream close", "r5");
  assert.equal(raf.counts().pending, 1);
  emit(closeRequest, null);
  await settle();
  assert.equal(raf.counts().pending, 0);
  assert.equal(saved.at(-1).text, "draft before close");
  assert.deepEqual(calls("finish_close"), [{}]);
});

test("missing requestAnimationFrame falls back cleanly to synchronous delta rendering", async (t) => {
  const desktop = await openDesktop(t, {
    list_sessions: () => ({ sessions: [session("current")], next_offset: null }),
  });
  desktop.window.requestAnimationFrame = undefined;
  desktop.emit(attached, outcome({
    sessions: [session("current")],
    active_session: history("current"),
  }));
  desktop.emit(stream, {
    kind: "message_delta",
    session_id: "current",
    message_id: "r1",
    content: "sync fallback",
    blocks: [],
  });
  assert.equal(desktop.get("chat-transcript").querySelector(".role-assistant p").textContent, "sync fallback");
});

test("tool call burst of 100 large outputs preserves unchanged rows and updates changed rows", async (t) => {
  const { emit, get } = await openDesktop(t, {
    list_sessions: () => ({ sessions: [session("current")], next_offset: null }),
  });
  emit(attached, outcome({
    sessions: [session("current")],
    active_session: history("current"),
  }));
  const payload = "line=ok bytes=1024\n".repeat(1024);
  const items = () => [...get("chat-transcript").querySelectorAll(".tool-calls li")];

  emit(stream, {
    kind: "tool_call", session_id: "current", message_id: "r1",
    tool_id: "tc-0", name: "terminal", context: "run 0", state: "running", result: "",
  });
  emit(stream, {
    kind: "tool_call", session_id: "current", message_id: "r1",
    tool_id: "tc-0", name: "terminal", context: "run 0", state: "done", result: payload,
  });
  const firstCompletedRow = items()[0];

  for (let i = 1; i < 100; i += 1) {
    emit(stream, {
      kind: "tool_call", session_id: "current", message_id: "r1",
      tool_id: `tc-${i}`, name: "terminal", context: `run ${i}`, state: "running", result: "",
    });
    emit(stream, {
      kind: "tool_call", session_id: "current", message_id: "r1",
      tool_id: `tc-${i}`, name: "terminal", context: `run ${i}`,
      state: i === 99 ? "failed" : "done", result: `${payload}#${i}`,
    });
  }
  assert.equal(items().length, 100);
  assert.equal(items()[0], firstCompletedRow, "earlier completed row DOM node stays untouched");
  assert.equal(
    get("chat-transcript").querySelector(".tool-calls summary").textContent,
    "Tool calls: first 100, 1 failed"
  );
  assert.match(items()[99].textContent, /terminal: Failed/);
});

test("streaming blocks reuse unchanged prefix DOM nodes and update tail blocks in place", async (t) => {
  const { emit, get } = await openDesktop(t, {
    list_sessions: () => ({ sessions: [session("current")], next_offset: null }),
  });
  emit(attached, outcome({
    sessions: [session("current")],
    active_session: history("current"),
  }));

  const makeBlocks = (tailCode, overrides = {}) => [
    overrides.heading ?? { kind: "heading", level: 2, children: text("Overview") },
    overrides.richPara ?? {
      kind: "paragraph",
      children: [
        { kind: "text", text: "See " },
        { kind: "strong", children: [{ kind: "emphasis", children: text("bold") }] },
        { kind: "code", text: "fn()" },
        { kind: "link", href: "https://example.com/", children: text("site") },
        { kind: "unsupported", text: "skip" },
      ],
    },
    overrides.quote ?? { kind: "blockquote", children: text("Note") },
    overrides.list ?? { kind: "list", ordered: true, start: 1, items: [text("One"), text("Two")] },
    overrides.table ?? {
      kind: "table",
      headers: [text("Col A"), text("Col B")],
      rows: [[text("R1A"), text("R1B")], [text("R2A"), text("R2B")]],
    },
    { kind: "thematic_break" },
    { kind: "unsupported", children: text("ignored") },
    overrides.tail ?? { kind: "code_block", language: "rust", code: tailCode },
  ];

  const sendBlocks = async (content, blocks) => {
    emit(stream, {
      kind: "message_delta",
      session_id: "current",
      message_id: "r1",
      content,
      blocks,
    });
    await settle();
  };

  // First delta creates all blocks.
  const firstBlocks = makeBlocks("let a = 1;");
  await sendBlocks("v1", firstBlocks);
  const prose = get("chat-transcript").querySelector(".role-assistant .prose");
  const initialNodes = [...prose.children];
  assert.equal(initialNodes.length, 7);

  // Identical blocks reference & identical cloned blocks preserve every DOM node.
  await sendBlocks("v1", firstBlocks);
  assert.deepEqual([...prose.children], initialNodes);
  await sendBlocks("v2", makeBlocks("let a = 1;"));
  assert.deepEqual([...prose.children], initialNodes);

  // Growing tail code_block updates text in place without replacing any DOM node.
  await sendBlocks("v3", makeBlocks("let a = 1;\nlet b = 2;"));
  assert.deepEqual([...prose.children], initialNodes);
  assert.equal(prose.querySelector("pre code").textContent, "let a = 1;\nlet b = 2;");

  // Appending a plain-text paragraph and growing it reuses all prior blocks and updates <p> in place.
  const withPara = (s) => [...makeBlocks("let a = 1;\nlet b = 2;"), { kind: "paragraph", children: text(s) }];
  await sendBlocks("v4", withPara("Hello"));
  const tailP = prose.lastElementChild;
  assert.deepEqual([...prose.children].slice(0, 7), initialNodes);
  await sendBlocks("v5", withPara("Hello world"));
  assert.equal(prose.lastElementChild, tailP, "plain-text tail paragraph updates in place");
  assert.equal(tailP.textContent, "Hello world");

  // Trigger divergence checks across inline/list/table/block comparators.
  await sendBlocks("v6", makeBlocks("x", {
    table: { headers: [text("Col A")], rows: [[text("R1A")]] },
  }));
  await sendBlocks("v7", makeBlocks("x", {
    table: { headers: [text("Col X"), text("Col B")], rows: [[text("R1A"), text("R1B")], [text("R2A"), text("R2B")]] },
  }));
  await sendBlocks("v8", makeBlocks("x", {
    table: { headers: [text("Col X"), text("Col B")], rows: [[text("R1A")], [text("R2A"), text("R2B")]] },
  }));
  await sendBlocks("v9", makeBlocks("x", {
    table: { headers: [text("Col X"), text("Col B")], rows: [[text("R1A")], [text("R2A"), text("CHANGED")]] },
  }));
  await sendBlocks("v10", makeBlocks("x", {
    list: { kind: "list", ordered: false, start: 1, items: [text("One"), text("Two")] },
  }));
  await sendBlocks("v11", makeBlocks("x", {
    list: { kind: "list", ordered: false, start: 1, items: [text("One"), text("Changed")] },
  }));
  await sendBlocks("v12", makeBlocks("x", {
    richPara: { kind: "paragraph", children: [{ kind: "code", text: "other()" }] },
  }));
  await sendBlocks("v13", makeBlocks("x", {
    richPara: { kind: "paragraph", children: [{ kind: "text", text: "diff" }] },
  }));
  await sendBlocks("v14", makeBlocks("x", {
    heading: { kind: "paragraph", children: text("Was heading") },
  }));
  assert.equal(prose.firstElementChild.tagName, "P");

  // Switch from structured blocks back to plain-text fallback during streaming.
  await sendBlocks("plain fallback", []);
  assert.equal(prose.children.length, 1);
  assert.equal(prose.firstElementChild.textContent, "plain fallback");
  // Same text again leaves DOM untouched.
  await sendBlocks("plain fallback", []);
  assert.equal(prose.firstElementChild.textContent, "plain fallback");
});

test("sidebar reuses keyed rows across reorders, updates and bounded date label cache", async (t) => {
  let listed = [
    { ...session("a", "Alpha"), preview: "first preview", started_at: 1767225600, source: "desktop" },
    { ...session("b", "Beta"), preview: "second preview", started_at: 1767225600, source: "cli" },
    { ...session("c", "Gamma"), preview: "third preview", started_at: 1767139200, source: "desktop" },
    { ...session("d", "Delta"), preview: "fourth preview", started_at: 1767052800, source: "cli" },
  ];
  const { emit, get, window } = await openDesktop(t, {
    list_sessions: () => ({ sessions: listed, next_offset: null }),
  });
  emit(attached, outcome({ sessions: listed, active_session: history("a") }));
  await settle();

  const buttons = () => [...get("session-list").querySelectorAll("button")];
  const before = new Map(buttons().map((btn) => [btn.dataset.sessionId, btn]));

  // Reorder [a, b, c, d] -> [b, a, d, c] and update metadata & search preview.
  listed = [
    { ...listed[1], title: "Beta Updated", source: "desktop" },
    listed[0],
    listed[3],
    listed[2],
  ];
  get("sessions-refresh-btn").click();
  await settle();
  const after = buttons();
  assert.deepEqual(after.map((btn) => btn.dataset.sessionId), ["b", "a", "d", "c"]);
  for (const btn of after) {
    assert.equal(btn, before.get(btn.dataset.sessionId), "reordered row reuses same DOM button");
  }
  assert.equal(after[0].querySelector(".session-item-title").textContent, "Beta Updated");

  // Search preview appears when match is in preview, then disappears when search clears.
  const search = get("sessions-search");
  search.value = "fourth";
  search.dispatchEvent(new window.Event("input"));
  assert.equal(buttons().length, 1);
  assert.equal(buttons()[0].children.length, 3);
  search.value = "";
  search.dispatchEvent(new window.Event("input"));
  assert.equal(buttons().length, 4);
  assert.equal(buttons()[2].children.length, 2);

  // Bounded date label cache handles >1,024 distinct days and formats identically to en-AU locale.
  const baseDay = new Date(2024, 0, 1, 12).getTime() / 1000;
  const manyDays = Array.from({ length: 1030 }, (_, i) => ({
    ...session(`day-${i}`, `Day ${i}`),
    started_at: baseDay + i * 86400,
    source: "",
  }));
  emit(attached, outcome({ sessions: manyDays }));
  // Click Load more repeatedly to render past 1,024 distinct dates.
  for (let i = 0; i < 21; i += 1) {
    get("sessions-load-more-btn").click();
  }
  const rendered = buttons();
  assert.equal(rendered.length, 1030);
  const expectedLast = `Started ${new Date((baseDay + 1029 * 86400) * 1000).toLocaleDateString("en-AU", {
    day: "numeric",
    month: "short",
    year: "numeric",
  })}`;
  assert.equal(rendered.at(-1).querySelector(".session-item-meta").textContent, expectedLast);
});
