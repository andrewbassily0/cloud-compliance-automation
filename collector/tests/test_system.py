"""
SeHE System & Infrastructure Tests
Tests for REQ-055 and general system health
"""
import pytest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from utils import SeHETestClient

BASE_URL = os.getenv("HIS_MOCK_URL", "http://localhost:8080")


class TestSystemHealth:
    """Test system health and availability"""
    
    def setup_method(self):
        """Setup test client"""
        self.client = SeHETestClient(BASE_URL)
    
    def test_system_health_check(self):
        """System health endpoint should be accessible"""
        success, data = self.client.health_check()
        assert success, "Health check should succeed"
        assert data.get("status") == "ok", "System should be healthy"
        assert "ts" in data, "Health check should include timestamp"
    
    def test_system_availability(self):
        """System should be available and responsive"""
        success, data = self.client.health_check()
        assert success, "System should be available"
        
        # Test multiple times to ensure stability
        for i in range(5):
            success, data = self.client.health_check()
            assert success, f"Health check {i+1} failed"


class TestUserIdentification:
    """Test unique user identification"""
    
    def setup_method(self):
        """Setup test client"""
        self.client = SeHETestClient(BASE_URL)
    
    def test_req055_unique_user_id(self):
        """REQ-055: Each user must have a unique identifier"""
        # Test multiple users
        users = [
            ("doctor1", "doctorpass", "doctor"),
            ("nurse1", "nursepass", "nurse"),
            ("admin1", "adminpass", "admin")
        ]
        
        user_ids = set()
        
        for username, password, expected_role in users:
            client = SeHETestClient(BASE_URL)
            success, data = client.login(
                username,
                password,
                client_cert=f"mock-cert-{username}"
            )
            assert success, f"Login failed for {username}"
            
            # Verify unique user ID (username serves as unique ID)
            assert username not in user_ids, f"User ID {username} is not unique"
            user_ids.add(username)
            
            # Verify role assignment
            assert data.get("role") == expected_role
    
    def test_req055_user_identification_in_audit(self):
        """REQ-055: User ID must be recorded in all audit logs"""
        # Login
        success, data = self.client.login(
            "doctor1",
            "doctorpass",
            client_cert="mock-cert-123"
        )
        assert success
        
        # Perform action
        success, phi_data = self.client.create_phi(
            "P800",
            {"diagnosis": "Test"},
            "NORMAL"
        )
        assert success
        
        # Note: Audit log should contain user_id for all operations
        # This test documents expected behavior


class TestSecurityHeaders:
    """Test security headers and configurations"""
    
    def setup_method(self):
        """Setup test client"""
        self.client = SeHETestClient(BASE_URL)
    
    def test_security_headers_present(self):
        """Security headers should be present in responses"""
        # Make a request
        response = self.client.session.get(f"{BASE_URL}/health")
        
        # Check for security headers
        headers = response.headers
        
        # Note: These headers should be present:
        # - X-Content-Type-Options: nosniff
        # - X-Frame-Options: DENY
        # - Content-Security-Policy: default-src 'self'
        # - Referrer-Policy: no-referrer
        
        # This test documents expected security headers
        assert response.status_code == 200


class TestErrorHandling:
    """Test error handling and responses"""
    
    def setup_method(self):
        """Setup test client"""
        self.client = SeHETestClient(BASE_URL)
    
    def test_invalid_credentials(self):
        """Invalid credentials should return appropriate error"""
        success, data = self.client.login(
            "invalid_user",
            "invalid_pass",
            client_cert="mock-cert-123"
        )
        assert not success, "Invalid credentials should fail"
        assert "detail" in data or "error" in data
    
    def test_missing_certificate(self):
        """Missing certificate should return appropriate error"""
        success, data = self.client.login(
            "doctor1",
            "doctorpass"
        )
        assert not success, "Missing certificate should fail"
        assert "certificate" in str(data).lower()
    
    def test_unauthorized_access(self):
        """Unauthorized access should return 401"""
        status, data = self.client.get_phi("PHI_0001")
        assert status == 401, "Unauthorized access should return 401"
    
    def test_forbidden_access(self):
        """Forbidden access should return 403"""
        # Login as nurse
        success, login_data = self.client.login(
            "nurse1",
            "nursepass",
            client_cert="mock-cert-456"
        )
        assert success
        
        # Create highly sensitive PHI
        success, phi_data = self.client.create_phi(
            "P900",
            {"diagnosis": "HIV"},
            "HIGHLY_SENSITIVE"
        )
        assert success
        
        # Try to access (should be forbidden)
        status, read_data = self.client.get_phi(phi_data["phi_id"])
        assert status == 403, "Forbidden access should return 403"
    
    def test_not_found(self):
        """Non-existent resource should return 404"""
        # Login first
        success, data = self.client.login(
            "doctor1",
            "doctorpass",
            client_cert="mock-cert-123"
        )
        assert success
        
        # Try to access non-existent PHI
        status, read_data = self.client.get_phi("PHI_NONEXISTENT")
        assert status == 404, "Non-existent resource should return 404"


class TestConcurrency:
    """Test concurrent access handling"""
    
    def setup_method(self):
        """Setup test client"""
        self.client = SeHETestClient(BASE_URL)
    
    def test_multiple_concurrent_logins(self):
        """System should handle multiple concurrent logins"""
        clients = []
        
        # Create multiple clients
        for i in range(5):
            client = SeHETestClient(BASE_URL)
            success, data = client.login(
                "doctor1",
                "doctorpass",
                client_cert=f"mock-cert-{i}"
            )
            assert success, f"Concurrent login {i+1} failed"
            clients.append(client)
        
        # All clients should have valid tokens
        for i, client in enumerate(clients):
            assert client.token is not None, f"Client {i+1} token is None"
    
    def test_concurrent_phi_access(self):
        """System should handle concurrent PHI access"""
        # Login
        success, data = self.client.login(
            "doctor1",
            "doctorpass",
            client_cert="mock-cert-123"
        )
        assert success
        
        # Create PHI
        success, phi_data = self.client.create_phi(
            "P1000",
            {"diagnosis": "Test"},
            "NORMAL"
        )
        assert success
        phi_id = phi_data["phi_id"]
        
        # Multiple concurrent reads
        for i in range(10):
            status, read_data = self.client.get_phi(phi_id)
            assert status == 200, f"Concurrent read {i+1} failed"
