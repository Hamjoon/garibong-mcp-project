"""Test fixture: Safe code (should not trigger false positives)."""

# This is a comment showing an example: AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
# The above should NOT be detected as it's in a comment as an example

def safe_db_query(user_id):
    """Safe parameterized query."""
    # Using parameterized query is safe
    query = "SELECT * FROM users WHERE id = %s"
    # cursor.execute(query, (user_id,))
    return query

def safe_config():
    """Load from environment."""
    import os
    api_key = os.getenv('API_KEY')
    return api_key