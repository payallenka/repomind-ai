from app.db import notes_for_user


def test_unknown_user_has_no_notes():
    assert notes_for_user("nobody") == []
