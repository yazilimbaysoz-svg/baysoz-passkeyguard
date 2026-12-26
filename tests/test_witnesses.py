from baysoz_passkeyguard.witnesses import run_witnesses


def test_witness_pack_passes():
    result = run_witnesses()
    assert result["ok"] is True
    assert result["failed"] == 0
    assert result["total"] >= 8


def test_witness_cases_have_expectations():
    result = run_witnesses()
    for case in result["results"]:
        assert case["expected"]
        assert case["ok"] is True
        assert case["missing"] == []
