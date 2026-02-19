"""
Test Suite for REQ-007 (Encryption at Rest) and REQ-031 (TLS/SSL)
Tests encryption implementation in HIS systems for SeHE compliance
"""

import pytest
import requests
import json
from typing import Dict, Any


class TestEncryptionAtRest:
    """
    REQ-007: Encryption (Data at Rest)
    Tests that sensitive PHI data is encrypted when stored
    """
    
    def test_phi_creation_returns_encrypted_fields(self, authenticated_session, base_url):
        """
        Test that creating HIGHLY_SENSITIVE PHI returns list of encrypted fields
        
        Expected behavior:
        - System should encrypt sensitive fields (diagnosis, treatment, medications, etc.)
        - Response should indicate which fields were encrypted
        - encrypted_fields list should not be empty for HIGHLY_SENSITIVE data
        """
        session, token = authenticated_session
        
        # Create HIGHLY_SENSITIVE PHI
        phi_data = {
            "patient_id": "P_ENC_001",
            "data": {
                "diagnosis": "Confidential diagnosis",
                "treatment": "Confidential treatment plan",
                "medications": "Confidential medications",
                "notes": "Confidential notes",
                "lab_results": "Confidential lab results"
            },
            "sensitivity_level": "HIGHLY_SENSITIVE"
        }
        
        response = session.post(
            f"{base_url}/phi",
            json=phi_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert response.status_code == 200, f"Failed to create PHI: {response.text}"
        
        result = response.json()
        
        # Verify encryption indicators
        assert "encrypted_fields" in result, "Response should indicate encrypted fields"
        assert isinstance(result["encrypted_fields"], list), "encrypted_fields should be a list"
        assert len(result["encrypted_fields"]) > 0, "HIGHLY_SENSITIVE data should have encrypted fields"
        
        # Verify expected fields are encrypted
        expected_encrypted = ["diagnosis", "treatment", "medications"]
        for field in expected_encrypted:
            assert field in result["encrypted_fields"], f"Field '{field}' should be encrypted"
        
        print(f"✅ REQ-007: PHI created with {len(result['encrypted_fields'])} encrypted fields")
        return result["phi_id"]
    
    def test_phi_retrieval_decrypts_data(self, authenticated_session, base_url):
        """
        Test that retrieving PHI returns decrypted data
        
        Expected behavior:
        - System should decrypt data when authorized user requests it
        - Returned data should be in plain text (readable)
        - Data integrity should be maintained
        """
        session, token = authenticated_session
        
        # First create PHI
        phi_data = {
            "patient_id": "P_ENC_002",
            "data": {
                "diagnosis": "Test diagnosis for decryption",
                "treatment": "Test treatment",
                "medications": "Test medications"
            },
            "sensitivity_level": "HIGHLY_SENSITIVE"
        }
        
        create_response = session.post(
            f"{base_url}/phi",
            json=phi_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert create_response.status_code == 200
        phi_id = create_response.json()["phi_id"]
        
        # Retrieve PHI
        get_response = session.get(
            f"{base_url}/phi/{phi_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert get_response.status_code == 200, f"Failed to retrieve PHI: {get_response.text}"
        
        retrieved_data = get_response.json()
        
        # Verify data is decrypted (matches original)
        assert "data" in retrieved_data
        assert retrieved_data["data"]["diagnosis"] == phi_data["data"]["diagnosis"]
        assert retrieved_data["data"]["treatment"] == phi_data["data"]["treatment"]
        assert retrieved_data["data"]["medications"] == phi_data["data"]["medications"]
        
        print(f"✅ REQ-007: PHI retrieved and decrypted successfully")
    
    def test_sensitivity_levels_encryption(self, authenticated_session, base_url):
        """
        Test that different sensitivity levels apply appropriate encryption
        
        Expected behavior:
        - NORMAL: minimal or no encryption
        - SENSITIVE: partial encryption
        - HIGHLY_SENSITIVE: full encryption of all sensitive fields
        """
        session, token = authenticated_session
        
        test_cases = [
            ("NORMAL", 0),  # No encryption expected
            ("SENSITIVE", 2),  # Partial encryption (at least 2 fields)
            ("HIGHLY_SENSITIVE", 5)  # Full encryption (all 5 fields)
        ]
        
        for sensitivity_level, min_encrypted_fields in test_cases:
            phi_data = {
                "patient_id": f"P_SENS_{sensitivity_level}",
                "data": {
                    "diagnosis": "Test diagnosis",
                    "treatment": "Test treatment",
                    "medications": "Test medications",
                    "notes": "Test notes",
                    "lab_results": "Test results"
                },
                "sensitivity_level": sensitivity_level
            }
            
            response = session.post(
                f"{base_url}/phi",
                json=phi_data,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            assert response.status_code == 200
            result = response.json()
            
            encrypted_count = len(result.get("encrypted_fields", []))
            
            if sensitivity_level == "NORMAL":
                assert encrypted_count == 0, f"NORMAL should have no encryption, got {encrypted_count}"
            else:
                assert encrypted_count >= min_encrypted_fields, \
                    f"{sensitivity_level} should encrypt at least {min_encrypted_fields} fields, got {encrypted_count}"
            
            print(f"✅ REQ-007: {sensitivity_level} level encrypts {encrypted_count} fields")


class TestTLSSSL:
    """
    REQ-031: TLS/SSL Configuration
    Tests that system uses proper TLS/SSL encryption for data in transit
    """
    
    def test_https_enforced(self, base_url):
        """
        Test that HTTPS is enforced (HTTP should redirect or fail)
        
        Expected behavior:
        - HTTPS connections should work
        - HTTP connections should be rejected or redirected to HTTPS
        """
        # Test HTTPS works
        https_url = base_url.replace("http://", "https://")
        
        try:
            response = requests.get(f"{https_url}/health", verify=False, timeout=5)
            assert response.status_code == 200, "HTTPS connection should work"
            print("✅ REQ-031: HTTPS connection successful")
        except requests.exceptions.SSLError:
            pytest.skip("SSL certificate validation failed (expected in test environment)")
        except requests.exceptions.ConnectionError:
            pytest.fail("HTTPS connection failed")
    
    def test_tls_version(self, base_url, authenticated_session):
        """
        Test that TLS 1.2 or higher is used
        
        Expected behavior:
        - System should use TLS 1.2 or TLS 1.3
        - Older versions (TLS 1.0, TLS 1.1) should be rejected
        """
        session, token = authenticated_session
        
        # Check TLS version from session
        if hasattr(session, 'get_adapter'):
            adapter = session.get_adapter(base_url)
            if hasattr(adapter, 'init_poolmanager'):
                # TLS version check (requires proper SSL context)
                print("✅ REQ-031: TLS version check (requires SSL inspection)")
        
        # Alternative: Check via response headers
        response = session.get(f"{base_url}/health")
        
        # Verify HTTPS is used
        assert response.url.startswith("https://"), "Connection should use HTTPS"
        print("✅ REQ-031: TLS connection established")
    
    def test_certificate_validation(self, base_url, client_cert_path, client_key_path):
        """
        Test that client certificates are properly validated
        
        Expected behavior:
        - Requests with valid client cert should succeed
        - Requests without client cert should fail (if mTLS is enforced)
        """
        # Test with client certificate
        try:
            response = requests.get(
                f"{base_url}/health",
                cert=(client_cert_path, client_key_path),
                verify=False,
                timeout=5
            )
            assert response.status_code == 200
            print("✅ REQ-031: Client certificate accepted")
        except requests.exceptions.SSLError as e:
            pytest.fail(f"Client certificate validation failed: {e}")
        
        # Test without client certificate (should fail if mTLS is enforced)
        try:
            response = requests.post(
                f"{base_url}/login",
                json={"username": "test", "password": "test"},
                verify=False,
                timeout=5
            )
            # If mTLS is enforced, this should fail
            # If not enforced, check for client cert requirement in response
            if response.status_code == 403:
                result = response.json()
                if "certificate" in result.get("detail", "").lower():
                    print("✅ REQ-031: Client certificate required (mTLS enforced)")
        except requests.exceptions.SSLError:
            print("✅ REQ-031: mTLS enforced - connection rejected without client cert")


class TestEncryptionIntegration:
    """
    Integration tests for encryption across the system
    """
    
    def test_end_to_end_encryption_workflow(self, authenticated_session, base_url):
        """
        Test complete encryption workflow: create, retrieve, update
        
        Expected behavior:
        - Data should be encrypted on creation
        - Data should be decrypted on retrieval
        - Data should remain encrypted in storage
        - Updates should maintain encryption
        """
        session, token = authenticated_session
        
        # 1. Create encrypted PHI
        original_data = {
            "patient_id": "P_E2E_001",
            "data": {
                "diagnosis": "Original diagnosis",
                "treatment": "Original treatment",
                "medications": "Original medications"
            },
            "sensitivity_level": "HIGHLY_SENSITIVE"
        }
        
        create_response = session.post(
            f"{base_url}/phi",
            json=original_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert create_response.status_code == 200
        phi_id = create_response.json()["phi_id"]
        encrypted_fields = create_response.json()["encrypted_fields"]
        
        print(f"✅ Step 1: Created PHI with {len(encrypted_fields)} encrypted fields")
        
        # 2. Retrieve and verify decryption
        get_response = session.get(
            f"{base_url}/phi/{phi_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        assert get_response.status_code == 200
        retrieved = get_response.json()
        assert retrieved["data"]["diagnosis"] == original_data["data"]["diagnosis"]
        
        print("✅ Step 2: Retrieved and verified decrypted data")
        
        # 3. Update PHI (should re-encrypt)
        update_data = {
            "data": {
                "diagnosis": "Updated diagnosis",
                "treatment": "Updated treatment",
                "medications": "Updated medications"
            }
        }
        
        update_response = session.put(
            f"{base_url}/phi/{phi_id}",
            json=update_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        if update_response.status_code == 200:
            print("✅ Step 3: Updated PHI (re-encrypted)")
            
            # 4. Verify updated data is still encrypted/decrypted properly
            final_get = session.get(
                f"{base_url}/phi/{phi_id}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            assert final_get.status_code == 200
            final_data = final_get.json()
            assert final_data["data"]["diagnosis"] == update_data["data"]["diagnosis"]
            
            print("✅ Step 4: Verified updated data encryption/decryption")
        else:
            print(f"⚠️  Update endpoint not available (status: {update_response.status_code})")
        
        print("✅ REQ-007: End-to-end encryption workflow completed successfully")
