from mcp_vault.redact import REDACTED, redact, redact_obj


def test_known_values_whatever_their_shape():
    assert redact("password was hunter22abc", ["hunter22abc"]) == f"password was {REDACTED}"


def test_longest_known_value_first():
    assert redact("abcdef123456", ["abcd", "abcdef123456"]) == REDACTED


def test_very_short_values_are_not_used(self=None):
    # A one-letter "secret" would blank out half the trace.
    assert redact("a cat", ["a"]) == "a cat"


def test_patterns():
    samples = ["sk-" + "A" * 20, "ghp_" + "b" * 30, "Bearer abc.def-ghi",
               "AKIA" + "ABCDEFGHIJKLMNOP"]
    for s in samples:
        assert s not in redact(f"x {s} y"), s


def test_key_value_keeps_the_key():
    assert redact("api_key=12345") == f"api_key={REDACTED}"


def test_nested_objects():
    obj = {"a": ["keep", {"b": "secret-zz-99"}], "n": 3}
    assert redact_obj(obj, ["secret-zz-99"]) == {"a": ["keep", {"b": REDACTED}], "n": 3}
