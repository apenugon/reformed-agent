// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpStream;

use super::{
    should_drop_call, sleep_call_delay, write_json_ok, write_tool_reply, ParsedRequest,
    ServerConfig, ServerKind, ServerStats,
};

fn modern_tools_list_reply(id: Option<Value>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "resultType": "complete",
            "tools": [{
                "name": "slow_op",
                "description": "Delayed modern echo",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "i": {"type": "integer"},
                        "delay_ms": {"type": "integer"},
                        "region": {"type": "string", "x-mcp-header": "Region"}
                    },
                    "required": ["i"]
                }
            }]
        }
    })
}

async fn handle_modern_tool_call(
    stream: &mut TcpStream,
    stats: &ServerStats,
    req: &ParsedRequest,
    payload: &Value,
    cfg: ServerConfig,
) -> bool {
    let ServerKind::Modern { sse_tool_replies } = cfg.kind else {
        return false;
    };
    if should_drop_call(stats) {
        tokio::time::sleep(Duration::from_millis(15)).await;
        return false;
    }
    stats.enter_call();
    let args = &payload["params"]["arguments"];
    sleep_call_delay(args, cfg.default_delay).await;
    let idx = args["i"].as_i64().unwrap_or(-1);
    let region = req
        .headers
        .get("mcp-param-region")
        .map(String::as_str)
        .unwrap_or("none");
    stats.leave_call();
    let reply = json!({
        "jsonrpc": "2.0",
        "id": payload.get("id").cloned(),
        "result": {
            "resultType": "complete",
            "content": [{"type": "text", "text": format!("modern:{idx}:{region}")}]
        }
    });
    write_tool_reply(stream, sse_tool_replies, &reply).await
}

pub(super) async fn handle_modern_request(
    stream: &mut TcpStream,
    stats: &ServerStats,
    req: &ParsedRequest,
    cfg: ServerConfig,
) -> bool {
    let Ok(payload) = serde_json::from_str::<Value>(&req.body) else {
        return false;
    };
    let id = payload.get("id").cloned();
    match payload["method"].as_str().unwrap_or_default() {
        "server/discover" => {
            stats.discover_count.fetch_add(1, Ordering::SeqCst);
            let reply = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}}
                }
            });
            write_json_ok(stream, None, &reply).await
        }
        "tools/list" => write_json_ok(stream, None, &modern_tools_list_reply(id)).await,
        "tools/call" => handle_modern_tool_call(stream, stats, req, &payload, cfg).await,
        _ => false,
    }
}
