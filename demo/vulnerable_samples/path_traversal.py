"""
Vulnerable Code Sample: Path Traversal

⚠️  WARNING: This file contains intentionally insecure code for demonstration purposes.
    NEVER use these patterns in production code!

This sample demonstrates path traversal vulnerabilities that allow attackers
to access files outside of the intended directory.
"""

import os


# 1. Direct user input in file path - VULNERABLE
def read_user_file(filename):
    """Vulnerable to path traversal - direct file path usage."""
    # VULNERABLE: User can use ../../../etc/passwd
    file_path = f"/var/www/uploads/{filename}"
    try:
        with open(file_path, 'r') as f:
            return f.read()
    except Exception as e:
        return f"Error: {e}"

    # Safe alternative:
    # import os
    # base_dir = "/var/www/uploads/"
    # file_path = os.path.join(base_dir, filename)
    # real_path = os.path.realpath(file_path)
    # if not real_path.startswith(os.path.realpath(base_dir)):
    #     raise ValueError("Invalid file path")


# 2. Unsafe os.path.join usage - VULNERABLE
def download_file(user_dir, filename):
    """Vulnerable to path traversal via os.path.join."""
    # VULNERABLE: Absolute paths in filename can bypass base directory
    base_path = "/home/users/"
    file_path = os.path.join(base_path, user_dir, filename)
    # If filename = "/etc/passwd", it returns "/etc/passwd"
    try:
        with open(file_path, 'r') as f:
            return f.read()
    except Exception as e:
        return f"Error: {e}"


# 3. Directory listing vulnerability - VULNERABLE
def list_directory(subdir):
    """Vulnerable to directory traversal in listing."""
    # VULNERABLE: User can list any directory with ../
    base_dir = "/var/www/public/"
    target_dir = base_dir + subdir
    try:
        return os.listdir(target_dir)
    except Exception as e:
        return f"Error: {e}"

    # Example exploit: list_directory("../../../etc/")


# 4. File write vulnerability - VULNERABLE
def save_uploaded_file(username, filename, content):
    """Vulnerable to path traversal in file upload."""
    # VULNERABLE: Can overwrite system files
    upload_dir = f"/uploads/{username}/"
    file_path = upload_dir + filename  # User controls filename
    try:
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        with open(file_path, 'w') as f:
            f.write(content)
        return f"Saved to {file_path}"
    except Exception as e:
        return f"Error: {e}"

    # Example exploit: save_uploaded_file("user", "../../../etc/cron.d/backdoor", "* * * * * root /tmp/malware")


# 5. Template file inclusion - VULNERABLE
def render_template(template_name):
    """Vulnerable to path traversal in template rendering."""
    # VULNERABLE: Can read arbitrary files
    templates_dir = "./templates/"
    template_path = templates_dir + template_name + ".html"
    try:
        with open(template_path, 'r') as f:
            return f.read()
    except Exception as e:
        return f"Error: {e}"

    # Example exploit: render_template("../../etc/passwd")


# Safe implementation example:
def safe_read_file(filename):
    """Safe file reading with path validation."""
    from pathlib import Path

    # Define allowed base directory
    base_dir = Path("/var/www/uploads/").resolve()

    # Build the full path
    requested_path = (base_dir / filename).resolve()

    # Ensure the resolved path is within base_dir
    if not str(requested_path).startswith(str(base_dir)):
        raise ValueError("Access denied: Path traversal detected")

    # Also check for common path traversal patterns
    if ".." in filename or filename.startswith("/"):
        raise ValueError("Invalid filename")

    with open(requested_path, 'r') as f:
        return f.read()
