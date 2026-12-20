from app.main import _redact_sensitive_inputs


def test_nested_list_loc_redacts_whole_input():
    errors = [
        {
            "type": "string_too_short",
            "loc": ("body", "passwords", 0),
            "msg": "String should have at least 8 characters",
            "input": "s3cr3t!",
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert entry["input"] == "[redacted]"


def test_model_level_error_redacts_nested_sensitive_keys():
    errors = [
        {
            "type": "value_error",
            "loc": ("body",),
            "msg": "Value error, password too weak",
            "input": {"name": "example", "password": "hunter2"},
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert entry["input"]["password"] == "[redacted]"
    assert entry["input"]["name"] == "example"
    assert "hunter2" not in str(entry["msg"])


def test_model_level_error_scrubs_secret_from_msg_and_ctx():
    errors = [
        {
            "type": "value_error",
            "loc": ("body",),
            "msg": "Value error, rejected password hunter2 outright",
            "ctx": {"error": "password hunter2 is on the denylist"},
            "input": {"password": "hunter2"},
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert "hunter2" not in entry["msg"]
    assert "hunter2" not in str(entry["ctx"])
    assert "[redacted]" in entry["msg"]
    assert "[redacted]" in str(entry["ctx"])


def test_sensitive_scalar_input_redacts_and_scrubs_msg():
    errors = [
        {
            "type": "value_error",
            "loc": ("body", "api_key"),
            "msg": "api_key ak-123 is invalid",
            "input": "ak-123",
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert entry["input"] == "[redacted]"
    assert "ak-123" not in entry["msg"]


def test_ctx_sensitive_key_is_redacted():
    errors = [
        {
            "type": "value_error",
            "loc": ("body", "email"),
            "msg": "bad value",
            "ctx": {"password": "hunter2", "reason": "nope"},
            "input": "a@b.c",
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert entry["ctx"]["password"] == "[redacted]"
    assert entry["ctx"]["reason"] == "nope"


def test_unrelated_validation_errors_are_untouched():
    errors = [
        {
            "type": "missing",
            "loc": ("body", "email"),
            "msg": "Field required",
            "input": {"name": "example"},
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert entry["input"] == {"name": "example"}
    assert entry["msg"] == "Field required"


def test_list_input_under_sensitive_loc_scrubs_msg():
    errors = [
        {
            "type": "value_error",
            "loc": ("body", "password"),
            "msg": "Value error, too short: hunter2",
            "input": ["hunter2"],
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert entry["input"] == "[redacted]"
    assert "hunter2" not in entry["msg"]
    assert "[redacted]" in entry["msg"]


def test_dict_input_under_sensitive_loc_scrubs_msg():
    errors = [
        {
            "type": "value_error",
            "loc": ("body", "password"),
            "msg": "Value error, too short: hunter2",
            "input": {"value": "hunter2"},
        }
    ]
    [entry] = _redact_sensitive_inputs(errors)
    assert entry["input"] == "[redacted]"
    assert "hunter2" not in entry["msg"]
    assert "[redacted]" in entry["msg"]
