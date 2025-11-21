"""Test fixture: SQL injection vulnerabilities."""

# Vulnerable: f-string
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return query

# Vulnerable: string concatenation
def search_items(keyword):
    query = "SELECT * FROM items WHERE name = '" + keyword + "'"
    return query