"""Bounded, process-local delivery for non-tool observations."""

from collections import deque
from threading import Condition, Thread
from time import monotonic


def bounded_snapshot(payload, max_chars, *, model_type=()):
    """Detach supported text and record fields without invoking arbitrary serializers."""
    if type(payload) is str:
        return payload[:max_chars] if max_chars > 0 else None
    remaining_cells, remaining_chars = 128, max_chars

    def snapshot(value, depth):
        nonlocal remaining_cells, remaining_chars
        remaining_cells -= 1
        if depth >= 5 or remaining_cells < 0 or remaining_chars <= 0:
            return None
        if type(value) is str:
            text = value[:remaining_chars]
            remaining_chars -= len(text)
            return text
        if type(value) is int:
            return value if value.bit_length() <= 128 else None
        if type(value) in (float, bool) or value is None:
            return value
        if model_type and isinstance(value, model_type):
            value = object.__getattribute__(value, "__dict__")
        if type(value) is dict:
            copied = {}
            for key, item in value.items():
                remaining_cells -= 1
                if remaining_cells <= 1 or remaining_chars <= 0:
                    break
                if type(key) is str:
                    field = snapshot(key, depth + 1)
                    if field is not None:
                        copied[field] = snapshot(item, depth + 1)
            return copied
        if type(value) in (list, tuple):
            copied = []
            for item in value:
                if remaining_cells <= 0 or remaining_chars <= 0:
                    break
                copied.append(snapshot(item, depth + 1))
            return copied
        return None

    return snapshot(payload, 0)


class ObserveQueue:
    def __init__(self, capacity: int = 128, report=None):
        if capacity < 1:
            raise ValueError("Observe queue capacity must be positive")
        self._capacity = capacity
        self._pending = deque()
        self._ready = Condition()
        self._sent = 0
        self._dropped = 0
        self._failed = 0
        self._closing = False
        self._report = report
        self._thread = Thread(target=self._drain, name="agenticdome-observe", daemon=True)
        self._thread.start()

    def submit(self, evaluate, *args) -> None:
        """Queue an immutable, size-bounded snapshot with its evaluator."""
        with self._ready:
            if self._closing:
                self._dropped += 1
                return
            wake_worker = not self._pending
            if len(self._pending) == self._capacity:
                self._pending.popleft()
                self._dropped += 1
            self._pending.append((evaluate, args))
            if wake_worker:
                self._ready.notify()

    def counters(self) -> dict[str, int]:
        with self._ready:
            return {"sent": self._sent, "dropped": self._dropped, "failed": self._failed}

    def close(self, timeout: float = 0.25) -> None:
        with self._ready:
            self._closing = True
            self._ready.notify()
        self._thread.join(timeout=timeout)

    def _drain(self) -> None:
        next_report = 0.0
        changed = False
        while True:
            with self._ready:
                self._ready.wait_for(lambda: self._pending or self._closing, timeout=5 if changed else None)
                if not self._pending and self._closing:
                    return
                event = self._pending.popleft() if self._pending else None
            if event is not None:
                evaluate, args = event
                try:
                    evaluate(*args)
                except Exception:
                    with self._ready:
                        self._failed += 1
                else:
                    with self._ready:
                        self._sent += 1
                changed = self._report is not None
            if self._report is not None and changed and monotonic() >= next_report:
                changed = False
                next_report = monotonic() + 5
                try:
                    self._report()
                except Exception:
                    pass
