"""
Helper utilities for SeHE compliance tests
"""
import requests
import json
from typing import Dict, Any, Optional, Tuple
from colorama import Fore, Style

class SeHETestClient:
    """Client for testing SeHE compliance endpoints"""
    
    def __init__(self, base_url: str = "http://localhost:8080"):
        self.base_url = base_url
        self.session = requests.Session()
        self.token = None
        self.role = None
        
    def login(self, username: str, password: str, 
              client_cert: Optional[str] = None,
              remote_ip: Optional[str] = None,
              mfa_code: Optional[str] = None) -> Tuple[bool, Dict[str, Any]]:
        """
        Login to the system
        
        Returns:
            (success, response_data)
        """
        headers = {"Content-Type": "application/json"}
        
        if client_cert:
            headers["X-Client-Cert"] = client_cert
            
        if remote_ip:
            headers["X-Forwarded-For"] = remote_ip
            
        data = {"username": username, "password": password}
        
        if mfa_code:
            data["mfa_code"] = mfa_code
            
        try:
            response = self.session.post(
                f"{self.base_url}/login",
                headers=headers,
                json=data,
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                self.token = data.get("token") or data.get("temp_token")
                self.role = data.get("role")
                return True, data
            else:
                return False, response.json() if response.text else {}
                
        except Exception as e:
            return False, {"error": str(e)}
    
    def verify_mfa(self, temp_token: str, mfa_code: str) -> Tuple[bool, Dict[str, Any]]:
        """Verify MFA code"""
        try:
            response = self.session.post(
                f"{self.base_url}/verify-mfa",
                headers={"Content-Type": "application/json"},
                json={"temp_token": temp_token, "mfa_code": mfa_code},
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                self.token = data.get("token")
                self.role = data.get("role")
                return True, data
            else:
                return False, response.json() if response.text else {}
                
        except Exception as e:
            return False, {"error": str(e)}
    
    def create_phi(self, patient_id: str, data: Dict[str, Any], 
                   sensitivity_level: str = "NORMAL") -> Tuple[bool, Dict[str, Any]]:
        """Create PHI record"""
        if not self.token:
            return False, {"error": "Not authenticated"}
            
        try:
            response = self.session.post(
                f"{self.base_url}/phi",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.token}"
                },
                json={
                    "patient_id": patient_id,
                    "data": data,
                    "sensitivity_level": sensitivity_level
                },
                timeout=5
            )
            
            return response.status_code == 200, response.json() if response.text else {}
            
        except Exception as e:
            return False, {"error": str(e)}
    
    def get_phi(self, phi_id: str) -> Tuple[int, Dict[str, Any]]:
        """Get PHI record"""
        if not self.token:
            return 401, {"error": "Not authenticated"}
            
        try:
            response = self.session.get(
                f"{self.base_url}/phi/{phi_id}",
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=5
            )
            
            return response.status_code, response.json() if response.text else {}
            
        except Exception as e:
            return 500, {"error": str(e)}
    
    def update_phi(self, phi_id: str, data: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """Update PHI record"""
        if not self.token:
            return False, {"error": "Not authenticated"}
            
        try:
            response = self.session.put(
                f"{self.base_url}/phi/{phi_id}",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.token}"
                },
                json={"data": data},
                timeout=5
            )
            
            return response.status_code == 200, response.json() if response.text else {}
            
        except Exception as e:
            return False, {"error": str(e)}
    
    def delete_phi(self, phi_id: str) -> Tuple[bool, Dict[str, Any]]:
        """Delete PHI record (soft delete)"""
        if not self.token:
            return False, {"error": "Not authenticated"}
            
        try:
            response = self.session.delete(
                f"{self.base_url}/phi/{phi_id}",
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=5
            )
            
            return response.status_code == 200, response.json() if response.text else {}
            
        except Exception as e:
            return False, {"error": str(e)}
    
    def enable_breakglass(self, reason: str) -> Tuple[bool, Dict[str, Any]]:
        """Enable break-glass access"""
        if not self.token:
            return False, {"error": "Not authenticated"}
            
        try:
            response = self.session.post(
                f"{self.base_url}/breakglass",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.token}"
                },
                json={"reason": reason},
                timeout=5
            )
            
            return response.status_code == 200, response.json() if response.text else {}
            
        except Exception as e:
            return False, {"error": str(e)}
    
    def health_check(self) -> Tuple[bool, Dict[str, Any]]:
        """Check system health"""
        try:
            response = self.session.get(
                f"{self.base_url}/health",
                timeout=5
            )
            
            return response.status_code == 200, response.json() if response.text else {}
            
        except Exception as e:
            return False, {"error": str(e)}


def print_test_result(test_name: str, passed: bool, details: str = ""):
    """Print formatted test result"""
    if passed:
        print(f"{Fore.GREEN}✓ PASSED{Style.RESET_ALL}: {test_name}")
    else:
        print(f"{Fore.RED}✗ FAILED{Style.RESET_ALL}: {test_name}")
    
    if details:
        print(f"  {Fore.CYAN}Details:{Style.RESET_ALL} {details}")


def print_test_header(header: str):
    """Print formatted test section header"""
    print(f"\n{Fore.YELLOW}{'='*60}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}{header}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}{'='*60}{Style.RESET_ALL}\n")
