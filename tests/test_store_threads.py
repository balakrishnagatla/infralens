"""The MCP server runs tools on worker threads; the store must cope with that."""

import threading

from infralens.engine import Engine
from infralens.policy import Policy


def test_concurrent_scans_and_updates_from_many_threads():
    eng = Engine(Policy())
    errors: list[str] = []

    def work():
        try:
            for _ in range(3):
                eng.scan()
                eng.acknowledge(eng.store.list()[0]["id"])
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(eng.store.list()) == 10
