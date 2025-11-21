"""
Vulnerable Code Sample: SQL Injection

⚠️  WARNING: This file contains intentionally insecure code for demonstration purposes.
    NEVER use these patterns in production code!

This sample demonstrates various SQL injection vulnerabilities that can occur
when user input is directly incorporated into SQL queries.
"""


# 1. SQL Injection via f-string - VULNERABLE
def get_user_by_id_fstring(user_id):
    """Vulnerable to SQL injection via f-string."""
    # VULNERABLE: User input directly in f-string
    query = f"SELECT * FROM users WHERE id = {user_id}"
    # execute_query(query)
    return query

    # Safe alternative:
    # query = "SELECT * FROM users WHERE id = %s"
    # execute_query(query, (user_id,))


# 2. SQL Injection via string concatenation - VULNERABLE
def search_products(keyword):
    """Vulnerable to SQL injection via + operator."""
    # VULNERABLE: String concatenation with user input
    query = "SELECT * FROM products WHERE name LIKE '%" + keyword + "%'"
    # execute_query(query)
    return query

    # Safe alternative:
    # query = "SELECT * FROM products WHERE name LIKE %s"
    # execute_query(query, (f"%{keyword}%",))


# 3. SQL Injection via % formatting - VULNERABLE
def delete_user(username):
    """Vulnerable to SQL injection via % formatting."""
    # VULNERABLE: % formatting with quotes
    query = "DELETE FROM users WHERE username='%s'" % username
    # execute_query(query)
    return query

    # Safe alternative:
    # query = "DELETE FROM users WHERE username=%s"
    # execute_query(query, (username,))


# 4. SQL Injection via .format() - VULNERABLE
def update_email(user_id, new_email):
    """Vulnerable to SQL injection via .format() method."""
    # VULNERABLE: .format() with user input
    query = "UPDATE users SET email='{}' WHERE id={}".format(new_email, user_id)
    # execute_query(query)
    return query

    # Safe alternative:
    # query = "UPDATE users SET email=%s WHERE id=%s"
    # execute_query(query, (new_email, user_id))


# 5. SQL Injection via ORM raw query - VULNERABLE
def get_orders_by_status(status):
    """Vulnerable to SQL injection in ORM raw query."""
    # VULNERABLE: Django ORM raw() with string formatting
    query = f"SELECT * FROM orders WHERE status = '{status}' ORDER BY created_at"
    # Order.objects.raw(query)
    return query

    # Safe alternative:
    # query = "SELECT * FROM orders WHERE status = %s ORDER BY created_at"
    # Order.objects.raw(query, [status])


# 6. Complex SQL injection - VULNERABLE
def advanced_search(table_name, column, value):
    """Vulnerable to SQL injection with dynamic table/column names."""
    # VULNERABLE: Dynamic table and column names
    query = f"SELECT * FROM {table_name} WHERE {column} = '{value}'"
    # execute_query(query)
    return query

    # Safe alternative: Use whitelist for table/column names
    # ALLOWED_TABLES = {'users', 'products', 'orders'}
    # ALLOWED_COLUMNS = {'id', 'name', 'email', 'status'}
    # if table_name in ALLOWED_TABLES and column in ALLOWED_COLUMNS:
    #     query = f"SELECT * FROM {table_name} WHERE {column} = %s"
    #     execute_query(query, (value,))


# Example of exploitation:
# get_user_by_id_fstring("1 OR 1=1")  # Returns all users
# delete_user("admin'; DROP TABLE users--")  # Deletes the users table!
# search_products("'; DELETE FROM products--")  # Deletes all products!
