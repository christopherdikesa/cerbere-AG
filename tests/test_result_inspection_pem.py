from agentguard.result_inspection import inspect_result


def test_result_inspection_redacts_entire_pem_private_key_block():
    raw = "-----BEGIN PRIVATE KEY-----\nMIIE-private-key-material-that-must-not-remain\n-----END PRIVATE KEY-----"
    inspected = inspect_result(raw)
    assert "secret_exposure" in {finding.category for finding in inspected.findings}
    assert (
        "MIIE-private-key-material-that-must-not-remain" not in inspected.redacted_text
    )
    assert "[REDACTED" in inspected.redacted_text
