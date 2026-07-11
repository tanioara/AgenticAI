from __future__ import annotations

from unittest.mock import MagicMock, patch
from security.scanner import _dns_checks


def test_dns_checks_success():
    # Mock httpx.Client response for MX, SPF, DMARC
    # Target: example.com
    
    mock_mx_response = MagicMock()
    mock_mx_response.status_code = 200
    mock_mx_response.json.return_value = {
        "Answer": [
            {"type": 15, "data": "10 mail.example.com."}
        ]
    }
    
    mock_txt_response = MagicMock()
    mock_txt_response.status_code = 200
    mock_txt_response.json.return_value = {
        "Answer": [
            {"type": 16, "data": '"v=spf1 include:_spf.example.com ~all"'}
        ]
    }
    
    mock_dmarc_response = MagicMock()
    mock_dmarc_response.status_code = 200
    mock_dmarc_response.json.return_value = {
        "Answer": [
            {"type": 16, "data": '"v=DMARC1; p=reject"'}
        ]
    }

    with patch("httpx.Client") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value.__enter__.return_value = mock_client
        
        # Sequentially return responses for MX, TXT (SPF), TXT (DMARC)
        mock_client.get.side_effect = [
            mock_mx_response,
            mock_txt_response,
            mock_dmarc_response
        ]
        
        findings = list(_dns_checks("example.com"))
        
        assert len(findings) == 3
        
        # 1. MX Checks
        assert findings[0]["id"] == "dns-mx"
        assert findings[0]["status"] == "pass"
        assert "mail.example.com." in findings[0]["evidence"]
        
        # 2. SPF Checks
        assert findings[1]["id"] == "spf"
        assert findings[1]["status"] == "pass"
        assert "v=spf1" in findings[1]["evidence"]
        
        # 3. DMARC Checks
        assert findings[2]["id"] == "dmarc"
        assert findings[2]["status"] == "pass"
        assert "v=DMARC1" in findings[2]["evidence"]


def test_dns_checks_missing_with_mx():
    mock_mx_response = MagicMock()
    mock_mx_response.status_code = 200
    mock_mx_response.json.return_value = {
        "Answer": [
            {"type": 15, "data": "10 mail.example.com."}
        ]
    }
    
    mock_txt_response = MagicMock()
    mock_txt_response.status_code = 200
    mock_txt_response.json.return_value = {"Answer": []}
    
    mock_dmarc_response = MagicMock()
    mock_dmarc_response.status_code = 200
    mock_dmarc_response.json.return_value = {"Answer": []}

    with patch("httpx.Client") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value.__enter__.return_value = mock_client
        
        mock_client.get.side_effect = [
            mock_mx_response,
            mock_txt_response,
            mock_dmarc_response
        ]
        
        findings = list(_dns_checks("example.com"))
        
        assert len(findings) == 3
        
        # MX passes
        assert findings[0]["id"] == "dns-mx"
        assert findings[0]["status"] == "pass"
        
        # SPF fails (because MX exists but SPF is missing)
        assert findings[1]["id"] == "spf"
        assert findings[1]["status"] == "fail"
        
        # DMARC fails (because MX exists but DMARC is missing)
        assert findings[2]["id"] == "dmarc"
        assert findings[2]["status"] == "fail"


def test_dns_checks_missing_without_mx():
    mock_mx_response = MagicMock()
    mock_mx_response.status_code = 200
    mock_mx_response.json.return_value = {"Answer": []}
    
    mock_txt_response = MagicMock()
    mock_txt_response.status_code = 200
    mock_txt_response.json.return_value = {"Answer": []}
    
    mock_dmarc_response = MagicMock()
    mock_dmarc_response.status_code = 200
    mock_dmarc_response.json.return_value = {"Answer": []}

    with patch("httpx.Client") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value.__enter__.return_value = mock_client
        
        mock_client.get.side_effect = [
            mock_mx_response,
            mock_txt_response,
            mock_dmarc_response
        ]
        
        findings = list(_dns_checks("example.com"))
        
        assert len(findings) == 3
        
        # MX is info (no records)
        assert findings[0]["id"] == "dns-mx"
        assert findings[0]["status"] == "info"
        
        # SPF warns (no MX, but missing SPF is still a warning)
        assert findings[1]["id"] == "spf"
        assert findings[1]["status"] == "warn"
        
        # DMARC warns
        assert findings[2]["id"] == "dmarc"
        assert findings[2]["status"] == "warn"
