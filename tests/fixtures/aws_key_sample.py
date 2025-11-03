"""Test fixture: Code with AWS credentials."""

# This should be detected
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

def connect_to_s3():
    """Connect using hardcoded credentials."""
    return f"Connecting with {AWS_ACCESS_KEY}"