import asyncio
from datetime import datetime, timezone
import json
from typing import Any


class EventBus:
    """Thread-safe async pub-sub fanout for Server-Sent Events (SSE)."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue[str]:
        if self._loop is None:
            try:
                self._loop = asyncio.get_running_loop()
            except RuntimeError:
                pass
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=100)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[str]) -> None:
        self._subscribers.discard(q)

    def publish(self, event_type: str, payload: dict[str, Any] | None = None) -> None:
        message = json.dumps(
            {
                "type": event_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": payload or {},
            }
        )
        formatted = f"event: {event_type}\ndata: {message}\n\n"

        def _dispatch() -> None:
            dead: list[asyncio.Queue[str]] = []
            for q in list(self._subscribers):
                try:
                    if q.full():
                        q.get_nowait()
                    q.put_nowait(formatted)
                except Exception:
                    dead.append(q)
            for d in dead:
                self._subscribers.discard(d)

        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(_dispatch)
        else:
            _dispatch()


event_bus = EventBus()
