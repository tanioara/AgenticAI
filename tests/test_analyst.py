from __future__ import annotations

from security.analyst import advise


def test_advise_connection_failure():
    # Simulate a target connection failure finding
    assessed = [
        {
            "id": "target",
            "category": "target",
            "check": "Target",
            "status": "fail",
            "title": "Could not connect to testphp.vulnweb.com",
            "detail": "ConnectTimeout: timed out",
            "severity": "high"
        }
    ]

    report = advise("testphp.vulnweb.com", assessed)
    assert report["grade"] == "N/A"
    assert report["posture"] == "Unable to connect"
    assert "could not be assessed due to a connection issue" in report["summary"]
    assert "Establish a stable connection to the site" in report["priorities"]
