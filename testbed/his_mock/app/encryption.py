"""
Encryption Module for PHI Data
REQ-007: Encryption (Data at Rest)
REQ-040: Sensitive Data Classification

This module provides AES-256-GCM encryption for sensitive PHI data.
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from typing import Optional


class EncryptionService:
    """Service for encrypting and decrypting sensitive data"""
    
    def __init__(self, master_key: Optional[str] = None):
        """
        Initialize encryption service with a master key.
        
        Args:
            master_key: Base64-encoded 32-byte key. If None, uses environment variable.
        """
        if master_key is None:
            master_key = os.getenv("ENCRYPTION_KEY")
            
        if master_key is None:
            # Generate a new key for development (NEVER do this in production!)
            print("⚠️  WARNING: Generating new encryption key. This should only happen in development!")
            self.key = AESGCM.generate_key(bit_length=256)
            print(f"Generated key (base64): {base64.b64encode(self.key).decode()}")
        else:
            # Decode the base64 key
            self.key = base64.b64decode(master_key)
            
        if len(self.key) != 32:
            raise ValueError("Encryption key must be 32 bytes (256 bits)")
            
        self.aesgcm = AESGCM(self.key)
    
    def encrypt(self, plaintext: str) -> str:
        """
        Encrypt plaintext using AES-256-GCM.
        
        Args:
            plaintext: The data to encrypt
            
        Returns:
            Base64-encoded encrypted data (nonce + ciphertext)
        """
        if not plaintext:
            return ""
            
        # Generate a random 96-bit nonce
        nonce = os.urandom(12)
        
        # Encrypt the data
        plaintext_bytes = plaintext.encode('utf-8')
        ciphertext = self.aesgcm.encrypt(nonce, plaintext_bytes, None)
        
        # Combine nonce + ciphertext and encode as base64
        encrypted_data = nonce + ciphertext
        return base64.b64encode(encrypted_data).decode('utf-8')
    
    def decrypt(self, encrypted_data: str) -> str:
        """
        Decrypt data encrypted with AES-256-GCM.
        
        Args:
            encrypted_data: Base64-encoded encrypted data
            
        Returns:
            Decrypted plaintext
        """
        if not encrypted_data:
            return ""
            
        try:
            # Decode from base64
            encrypted_bytes = base64.b64decode(encrypted_data)
            
            # Extract nonce and ciphertext
            nonce = encrypted_bytes[:12]
            ciphertext = encrypted_bytes[12:]
            
            # Decrypt
            plaintext_bytes = self.aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext_bytes.decode('utf-8')
            
        except Exception as e:
            raise ValueError(f"Decryption failed: {str(e)}")
    
    def encrypt_dict(self, data: dict, fields_to_encrypt: list) -> dict:
        """
        Encrypt specific fields in a dictionary.
        
        Args:
            data: Dictionary containing data
            fields_to_encrypt: List of field names to encrypt
            
        Returns:
            Dictionary with encrypted fields
        """
        encrypted_data = data.copy()
        
        for field in fields_to_encrypt:
            if field in encrypted_data and encrypted_data[field]:
                # Convert to string if not already
                value = str(encrypted_data[field])
                encrypted_data[field] = self.encrypt(value)
                
        return encrypted_data
    
    def decrypt_dict(self, data: dict, fields_to_decrypt: list) -> dict:
        """
        Decrypt specific fields in a dictionary.
        
        Args:
            data: Dictionary containing encrypted data
            fields_to_decrypt: List of field names to decrypt
            
        Returns:
            Dictionary with decrypted fields
        """
        decrypted_data = data.copy()
        
        for field in fields_to_decrypt:
            if field in decrypted_data and decrypted_data[field]:
                try:
                    decrypted_data[field] = self.decrypt(decrypted_data[field])
                except Exception as e:
                    print(f"Warning: Failed to decrypt field '{field}': {e}")
                    # Keep encrypted value if decryption fails
                    
        return decrypted_data


def get_encryption_service() -> EncryptionService:
    """Get a singleton instance of the encryption service"""
    if not hasattr(get_encryption_service, "_instance"):
        get_encryption_service._instance = EncryptionService()
    return get_encryption_service._instance


def get_sensitive_fields(sensitivity_level: str) -> list:
    """
    Get list of fields to encrypt based on sensitivity level.
    
    REQ-040: Sensitive Data Classification
    
    Args:
        sensitivity_level: NORMAL, SENSITIVE, or HIGHLY_SENSITIVE
        
    Returns:
        List of field names that should be encrypted
    """
    if sensitivity_level == "HIGHLY_SENSITIVE":
        # Encrypt all PHI data fields
        return ["diagnosis", "treatment", "medications", "notes", "lab_results"]
    elif sensitivity_level == "SENSITIVE":
        # Encrypt specific sensitive fields
        return ["diagnosis", "medications"]
    else:
        # NORMAL: No encryption (or minimal)
        return []
