"""
Vulnerable Code Sample: Hardcoded Secrets

⚠️  WARNING: This file contains intentionally insecure code for demonstration purposes.
    NEVER use these patterns in production code!

This sample demonstrates various types of hardcoded credentials that should
never be stored directly in source code.
"""


# 1. AWS Credentials - VULNERABLE
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


# 2. GitHub Personal Access Token - VULNERABLE
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"


# 3. Stripe API Key - VULNERABLE
def process_payment(amount):
    """Process payment using hardcoded Stripe key."""
    stripe_api_key = "sk_live_1234567890abcdefghijklmnop"  # VULNERABLE!
    # Payment processing logic...
    return f"Processing ${amount} with key: {stripe_api_key[:10]}..."


# 4. OpenAI API Key - VULNERABLE
class AIService:
    def __init__(self):
        self.api_key = "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890"  # VULNERABLE!

    def generate_text(self, prompt):
        """Generate text using hardcoded API key."""
        return f"Calling API with key: {self.api_key[:10]}..."


# 5. Database Connection String with Password - VULNERABLE
DATABASE_URL = "postgresql://admin:SuperSecret123@localhost:5432/mydb"


# 6. JWT Secret Key - VULNERABLE
JWT_SECRET = "my-super-secret-jwt-key-that-should-be-in-env"


# 7. Hardcoded Password - VULNERABLE
def authenticate_user(username):
    """Check user credentials with hardcoded password."""
    admin_password = "Admin123!@#"  # VULNERABLE!
    if username == "admin":
        return admin_password
    return None


# 8. Private Key - VULNERABLE
PRIVATE_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj
MzEfYyjiWA4R4/M2bS1+fWIcPm15A4LH5V8NGlIRIDlT2H5M3V2dZdG4vZbJTvP2
-----END PRIVATE KEY-----"""


# 9. Korean Bank Account Info - VULNERABLE (한국 특화)
BANK_ACCOUNT = {
    "bank": "국민은행",
    "account_number": "123-456-789012",
    "account_holder": "홍길동"
}


# Safe alternative (commented for comparison):
# import os
# AWS_ACCESS_KEY_ID = os.getenv('AWS_ACCESS_KEY_ID')
# AWS_SECRET_ACCESS_KEY = os.getenv('AWS_SECRET_ACCESS_KEY')
