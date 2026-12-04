import asyncio
import json
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class ChatOutput:
    text: str
    reason: str


async def read_chat(
    url, payload, headers, *, connect, first, idle, total, transport=None
):
    parts = []
    loop = asyncio.get_running_loop()
    deadline = loop.time() + total
    next_progress = loop.time() + first
    reason = "early_end"
    try:
        async with asyncio.timeout_at(deadline):
            async with httpx.AsyncClient(
                transport=transport,
                follow_redirects=True,
                timeout=httpx.Timeout(
                    connect=connect, read=None, write=connect, pool=connect
                ),
            ) as client:
                request = client.build_request(
                    "POST", url, json={**payload, "stream": True}, headers=headers
                )
                async with asyncio.timeout_at(next_progress):
                    response = await client.send(request, stream=True)
                try:
                    response.raise_for_status()
                    lines = response.aiter_lines()
                    while True:
                        async with asyncio.timeout_at(next_progress):
                            line = await anext(lines)
                        if not line:
                            continue
                        item = json.loads(line)
                        if not isinstance(item, dict) or item.get("error"):
                            reason = "upstream_error"
                            break
                        message = item.get("message")
                        text = (
                            message.get("content")
                            if isinstance(message, dict)
                            else None
                        )
                        if isinstance(text, str) and text:
                            parts.append(text)
                            if text.strip():
                                next_progress = loop.time() + idle
                        if item.get("done"):
                            reason = (
                                "length"
                                if item.get("done_reason") == "length"
                                else "complete"
                            )
                            break
                finally:
                    await response.aclose()
    except TimeoutError:
        reason = (
            "deadline" if loop.time() >= deadline else "idle" if parts else "startup"
        )
    except StopAsyncIteration:
        reason = "early_end"
    except (httpx.HTTPError, ValueError):
        reason = "upstream_error"
    return ChatOutput("".join(parts), reason)
