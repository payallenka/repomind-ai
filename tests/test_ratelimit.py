import pytest
from starlette.requests import Request

from repomind import ratelimit
from repomind.ratelimit import SlidingWindow, client_network


def request(peer, forwarded=None):
    headers = [(b"x-forwarded-for", forwarded.encode())] if forwarded else []
    return Request({"type": "http", "client": (peer, 1234), "headers": headers})


@pytest.mark.parametrize("peer,forwarded,hops,expected", [
    ("8.8.8.8", None, 0, "8.8.8.8"),
    ("8.8.8.8", "1.1.1.1", 0, "8.8.8.8"),              # header ignored unless a proxy is declared
    ("10.0.0.5", None, 0, None),                       # an undeclared proxy: do not lump everyone together
    ("127.0.0.1", "1.1.1.1", 0, None),
    ("10.0.0.5", "1.1.1.1", 1, "1.1.1.1"),
    ("10.0.0.5", "6.6.6.6, 1.1.1.1", 1, "1.1.1.1"),    # 6.6.6.6 was sent by the caller
    ("10.0.0.5", "1.1.1.1, 10.0.0.9", 2, "1.1.1.1"),
    ("10.0.0.5", "1.1.1.1", 2, None),
    ("10.0.0.5", "garbage", 1, None),
    ("2606:4700::1", None, 0, "2606:4700::/64"),
])
def test_client_network(peer, forwarded, hops, expected):
    assert client_network(request(peer, forwarded), hops) == expected


def test_window_expires_and_clears(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(ratelimit.time, "monotonic", lambda: now[0])
    w = SlidingWindow(limit=2, window_s=10)
    w.record("a")
    assert not w.exceeded("a")
    w.record("a")
    assert w.exceeded("a") and not w.exceeded("b")
    now[0] = 10.0
    assert not w.exceeded("a")
    w.record("a")
    w.record("a")
    w.clear("a")
    assert not w.exceeded("a")


def test_memory_is_bounded():
    w = SlidingWindow(limit=1, window_s=60, max_keys=100)
    for i in range(1000):
        w.record(str(i))
    assert len(w._events) == 100 and w.exceeded("999") and not w.exceeded("0")
