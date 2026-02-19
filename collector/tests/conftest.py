"""
Pytest configuration and fixtures for SeHE compliance tests
"""
import pytest
import os
import sys

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))


def pytest_configure(config):
    """Configure pytest"""
    config.addinivalue_line(
        "markers", "auth: Authentication and authorization tests"
    )
    config.addinivalue_line(
        "markers", "data: Data management tests"
    )
    config.addinivalue_line(
        "markers", "audit: Audit and logging tests"
    )
    config.addinivalue_line(
        "markers", "system: System and infrastructure tests"
    )
    config.addinivalue_line(
        "markers", "encryption: Encryption and security tests"
    )
    config.addinivalue_line(
        "markers", "slow: Slow running tests"
    )


def pytest_collection_modifyitems(config, items):
    """Modify test collection"""
    for item in items:
        # Add markers based on test file
        if "test_authentication" in item.nodeid:
            item.add_marker(pytest.mark.auth)
        elif "test_data_management" in item.nodeid:
            item.add_marker(pytest.mark.data)
        elif "test_audit" in item.nodeid:
            item.add_marker(pytest.mark.audit)
        elif "test_system" in item.nodeid:
            item.add_marker(pytest.mark.system)
        elif "test_encryption" in item.nodeid:
            item.add_marker(pytest.mark.encryption)


@pytest.fixture(scope="session")
def base_url():
    """Get base URL from environment or use default"""
    return os.getenv("HIS_MOCK_URL", "https://localhost")


@pytest.fixture(scope="session")
def test_users():
    """Test user credentials"""
    return {
        "doctor": {
            "username": "doctor1",
            "password": "doctorpass",
            "cert": "mock-cert-123",
            "role": "doctor"
        },
        "nurse": {
            "username": "nurse1",
            "password": "nursepass",
            "cert": "mock-cert-456",
            "role": "nurse"
        },
        "admin": {
            "username": "admin1",
            "password": "adminpass",
            "cert": "mock-cert-789",
            "role": "admin"
        }
    }


@pytest.fixture(scope="session")
def client_cert_path():
    """Get client certificate path"""
    return os.getenv("CLIENT_CERT", "./certs/client-cert.pem")


@pytest.fixture(scope="session")
def client_key_path():
    """Get client key path"""
    return os.getenv("CLIENT_KEY", "./certs/client-key.pem")


@pytest.fixture(scope="session")
def ca_cert_path():
    """Get CA certificate path"""
    return os.getenv("CA_CERT", "./certs/ca.pem")


@pytest.fixture(scope="function")
def authenticated_session(base_url, test_users, client_cert_path, client_key_path):
    """Create an authenticated session with token"""
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    
    session = requests.Session()
    session.verify = False
    session.cert = (client_cert_path, client_key_path)
    
    # Login to get token
    doctor = test_users["doctor"]
    login_response = session.post(
        f"{base_url}/login",
        json={"username": doctor["username"], "password": doctor["password"]}
    )
    
    if login_response.status_code != 200:
        raise Exception(f"Login failed: {login_response.text}")
    
    token = login_response.json()["token"]
    return session, token
