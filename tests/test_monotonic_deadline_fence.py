import time
from typing import Any

import pytest

from phoenix_os import (
    ComponentSpec,
    HookComponent,
    RuntimeDeadlineExceededError,
    RuntimeStartError,
    RuntimeState,
)
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["start", "stop", "rollback"])
async def test_clock_expiry_without_timer_callback(phase: str) -> None:
    calls = []

    def blocked(_: Any) -> None:
        time.sleep(0.06)

    def fail(_: Any) -> None:
        raise ValueError("fixture")

    if phase == "start":
        specs: Any = (
            ComponentSpec("slow", HookComponent(start=blocked)),
            ComponentSpec("next", HookComponent(start=lambda _: calls.append("next"))),
        )
    elif phase == "stop":
        specs = (
            ComponentSpec("next", HookComponent(stop=lambda _: calls.append("next"))),
            ComponentSpec("slow", HookComponent(stop=blocked)),
        )
    else:
        specs = (
            ComponentSpec("next", HookComponent(stop=lambda _: calls.append("next"))),
            ComponentSpec("slow", HookComponent(stop=blocked)),
            ComponentSpec("failure", HookComponent(start=fail)),
        )
    runtime, bus, caps = make_runtime(components=specs)
    if phase == "stop":
        await runtime.start()
    if phase == "rollback":
        with pytest.raises(RuntimeStartError) as exc:
            await runtime.start(rollback_deadline=0.02)
        assert isinstance(exc.value.rollback_failures[0].exception, ShutdownUnconfirmedError)
    else:
        with pytest.raises(RuntimeDeadlineExceededError):
            await getattr(runtime, phase)(deadline=0.02)
    assert runtime.state is RuntimeState.FAILED and not calls
    assert not bus.closed and not caps.closed
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]
