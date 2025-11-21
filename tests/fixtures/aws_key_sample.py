"""Test fixture: Code with AWS credentials."""

# This should be detected
# The AWS credentials below are official example credentials from AWS documentation.
# They are used here for testing purposes only and do not grant access to any real resources.
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

def connect_to_s3():
    """Connect using hardcoded credentials."""
    return f"Connecting with {AWS_ACCESS_KEY}"