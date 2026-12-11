"""Context assembly: a small budget must be shared fairly between an agent's queries."""

from repomind.config import Settings
from repomind.intelligence import build_index
from repomind.knowledge import KnowledgeIndex


def build(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    return KnowledgeIndex(build_index(tmp_path, Settings()))


def test_every_query_is_represented_in_a_small_budget(tmp_path):
    files = {f"orders_{i}.py": f"def order_{i}(order):\n    return order.total * {i}\n" for i in range(12)}
    files["login.py"] = "def verify_password(password):\n    return hash(password)\n"
    kn = build(tmp_path, files)
    ctx = kn.context(["order total", "verify password"], 400)
    assert len(ctx) <= 400
    assert "orders_" in ctx and "verify_password" in ctx


def test_oversized_chunk_does_not_end_the_context(tmp_path):
    big = "def payment():\n" + "".join(f"    payment = {i}  # payment payment\n" for i in range(80))
    kn = build(tmp_path, {"big.py": big, "small.py": "def refund(payment):\n    return -payment\n"})
    ctx = kn.context(["payment"], 500)
    assert "small.py" in ctx and "big.py" not in ctx


def test_no_queries_gives_no_context(tmp_path):
    assert build(tmp_path, {"a.py": "x = 1\n"}).context([], 500) == ""
