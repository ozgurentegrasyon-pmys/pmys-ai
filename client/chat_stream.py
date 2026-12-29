import asyncio
import json
import re
from dataclasses import dataclass

import httpx


HTTP_FAILURES = {429: "busy", 503: "unavailable", 504: "deadline"}


@dataclass(frozen=True)
class ChatOutput:
    text: str
    reason: str


class VisibleText:
    tag = re.compile(r"<(/?)(think|analysis)(?=[\s/>])", re.IGNORECASE)
    prefixes = ("<think", "</think", "<analysis", "</analysis")

    def __init__(self):
        self.pending = ""
        self.depth = 0
        self.in_tag = False

    def feed(self, text):
        text = self.pending + text
        self.pending = ""
        output = []
        position = 0
        while position < len(text):
            if self.in_tag:
                end = text.find(">", position)
                if end == -1:
                    break
                self.in_tag = False
                position = end + 1
                continue
            start = text.find("<", position)
            if start == -1:
                if not self.depth:
                    output.append(text[position:])
                break
            if not self.depth:
                output.append(text[position:start])
            match = self.tag.match(text, start)
            if match:
                self.depth = max(0, self.depth - 1) if match[1] else self.depth + 1
                self.in_tag = True
                position = match.end()
            elif len(text) - start <= 10 and any(
                marker.startswith(text[start:].lower()) for marker in self.prefixes
            ):
                self.pending = text[start:]
                break
            else:
                if not self.depth:
                    output.append("<")
                position = start + 1
        return "".join(output)


async def ollama_frames(response):
    buffer = bytearray()
    count = 0
    async for chunk in response.aiter_bytes():
        count += len(chunk)
        if count > 4 * 1024 * 1024:
            raise ValueError("Chat stream exceeds limit")
        buffer.extend(chunk)
        while (end := buffer.find(b"\n")) >= 0:
            if end > 256 * 1024:
                raise ValueError("Chat frame exceeds limit")
            line = buffer[:end].strip()
            del buffer[: end + 1]
            if line:
                yield json.loads(line)
        if len(buffer) > 256 * 1024:
            raise ValueError("Chat frame exceeds limit")
    if buffer.strip():
        yield json.loads(buffer)


async def chat_events(url, payload, headers, *, connect, first, idle, total, transport=None):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + total
    progress = loop.time() + first
    visible = VisibleText()
    received = False
    reason = "early_end"
    try:
        async with httpx.AsyncClient(
            transport=transport,
            follow_redirects=True,
            timeout=httpx.Timeout(connect=connect, read=None, write=connect, pool=connect),
        ) as client:
            request = client.build_request(
                "POST", url, json={**payload, "stream": True}, headers=headers
            )
            async with asyncio.timeout_at(min(deadline, progress)):
                response = await client.send(request, stream=True)
            try:
                response.raise_for_status()
                frames = ollama_frames(response)
                try:
                    while True:
                        if loop.time() >= min(deadline, progress):
                            raise TimeoutError
                        async with asyncio.timeout_at(min(deadline, progress)):
                            item = await anext(frames)
                        if (
                            not isinstance(item, dict)
                            or item.get("error")
                            or type(item.get("done", False)) is not bool
                            or item.get("done_reason") not in (None, "", "stop", "length")
                        ):
                            reason = "upstream_error"
                            break
                        message = item.get("message", {})
                        if not isinstance(message, dict) or not isinstance(
                            message.get("content", ""), str
                        ):
                            reason = "upstream_error"
                            break
                        text = message.get("content")
                        if text:
                            part = visible.feed(text)
                            if part.strip():
                                received = True
                                progress = loop.time() + idle
                            if part:
                                yield "text", part
                        if item.get("done"):
                            reason = "length" if item.get("done_reason") == "length" else "complete"
                            break
                finally:
                    await frames.aclose()
            finally:
                await response.aclose()
    except TimeoutError:
        reason = "deadline" if loop.time() >= deadline else "idle" if received else "startup"
    except StopAsyncIteration:
        pass
    except httpx.HTTPStatusError as exc:
        reason = HTTP_FAILURES.get(exc.response.status_code, "upstream_error")
    except (httpx.HTTPError, ValueError, RecursionError):
        reason = "upstream_error"
    yield "end", reason


async def read_chat(url, payload, headers, **limits):
    parts = []
    async for event, value in chat_events(url, payload, headers, **limits):
        if event == "text":
            parts.append(value)
        else:
            reason = value
    return ChatOutput("".join(parts), reason)


def response_lines(events, unavailable):
    def frame(**data):
        return (json.dumps(data, ensure_ascii=False) + "\n").encode()

    async def next_event(task):
        if task is None:
            task = asyncio.create_task(anext(events))
        finished, _ = await asyncio.wait({task}, timeout=3)
        return (None, task.result()) if finished else (task, None)

    with asyncio.Runner() as runner:
        task = None
        usable = False
        try:
            yield b"\n"
            while True:
                task, event = runner.run(next_event(task))
                if event is None:
                    yield b"\n"
                    continue
                kind, value = event
                if kind == "text":
                    usable = usable or any(c.isalnum() for c in value)
                    yield frame(type="text", text=value)
                elif usable:
                    yield frame(type="done", partial=value != "complete", reason=value)
                    return
                else:
                    yield frame(type="error", error=str(unavailable(failure_message(value))))
                    return
        finally:
            if task is not None:
                task.cancel()

                async def finish():
                    await asyncio.gather(task, return_exceptions=True)

                runner.run(finish())
            runner.run(events.aclose())


def failure_message(reason):
    return {
        "busy": "Model şu anda yoğun. Biraz sonra yeniden deneyin.",
        "unavailable": "Model hizmeti şu anda kullanılamıyor. Biraz sonra yeniden deneyin.",
        "startup": "Model ilk metni bekleme süresi içinde göndermedi.",
        "deadline": "Toplam bekleme süresinde kullanılabilir model yanıtı alınamadı.",
        "upstream_error": "Model hizmetinden yanıt alınamadı.",
    }.get(reason, "Model kullanılabilir bir yanıt üretmedi.")
