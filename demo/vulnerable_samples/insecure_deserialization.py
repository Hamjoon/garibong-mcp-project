"""
Vulnerable Code Sample: Insecure Deserialization

⚠️  WARNING: This file contains intentionally insecure code for demonstration purposes.
    NEVER use these patterns in production code!

This sample demonstrates insecure deserialization vulnerabilities that allow
attackers to execute arbitrary code through crafted input data.
"""

import pickle
import yaml


# 1. Unsafe pickle.loads() - VULNERABLE
def load_user_session(session_data):
    """Vulnerable to code execution via pickle deserialization."""
    # VULNERABLE: pickle can execute arbitrary code during deserialization
    # An attacker can craft a pickle that runs os.system("rm -rf /")
    try:
        user_data = pickle.loads(session_data)
        return user_data
    except Exception as e:
        return f"Error: {e}"

    # Safe alternative: Use JSON for untrusted data
    # import json
    # user_data = json.loads(session_data.decode('utf-8'))


# 2. Unsafe eval() for JSON parsing - VULNERABLE
def parse_config(config_string):
    """Vulnerable to code execution via eval()."""
    # VULNERABLE: eval() executes arbitrary Python code
    # Input like "__import__('os').system('rm -rf /')" will execute
    try:
        config = eval(config_string)
        return config
    except Exception as e:
        return f"Error: {e}"

    # Safe alternative:
    # import json
    # config = json.loads(config_string)


# 3. Unsafe exec() for dynamic code - VULNERABLE
def run_user_script(script_code):
    """Vulnerable to code execution via exec()."""
    # VULNERABLE: exec() runs arbitrary Python code
    # User can run anything: "import os; os.system('cat /etc/passwd')"
    result = {}
    try:
        exec(script_code, {}, result)
        return result
    except Exception as e:
        return f"Error: {e}"

    # Safe alternative: Use ast.literal_eval() for data only
    # import ast
    # data = ast.literal_eval(user_input)  # Only evaluates literals


# 4. Unsafe YAML loading - VULNERABLE
def load_config_file(yaml_content):
    """Vulnerable to code execution via YAML deserialization."""
    # VULNERABLE: yaml.load() can execute Python code
    # YAML can contain !!python/object/apply tags to execute code
    try:
        config = yaml.load(yaml_content, Loader=yaml.Loader)
        return config
    except Exception as e:
        return f"Error: {e}"

    # Safe alternative:
    # config = yaml.safe_load(yaml_content)  # Only parses basic YAML


# 5. Unsafe pickle in file operations - VULNERABLE
def save_and_load_data(data, filename="/tmp/data.pkl"):
    """Vulnerable pickle usage in file operations."""
    # VULNERABLE: Loading pickles from untrusted sources
    # Save
    with open(filename, 'wb') as f:
        pickle.dump(data, f)

    # Load - VULNERABLE if file is tampered with
    with open(filename, 'rb') as f:
        loaded_data = pickle.load(f)

    return loaded_data


# 6. Dynamic code compilation - VULNERABLE
def compile_and_run(code_string):
    """Vulnerable to code execution via compile()."""
    # VULNERABLE: compile() + exec() allows arbitrary code execution
    try:
        compiled_code = compile(code_string, '<string>', 'exec')
        exec(compiled_code)
        return "Code executed"
    except Exception as e:
        return f"Error: {e}"


# Example malicious payloads:
"""
# Malicious pickle payload (simplified concept):
malicious_pickle = b"cos\nsystem\n(S'cat /etc/passwd'\ntR."

# Malicious YAML payload:
malicious_yaml = '''
!!python/object/apply:os.system
args: ['cat /etc/passwd']
'''

# Malicious eval payload:
malicious_eval = "__import__('os').system('whoami')"
"""


# Safe deserialization example:
def safe_deserialize(json_string):
    """Safe deserialization using JSON."""
    import json

    try:
        # JSON is safe - it only deserializes data, not code
        data = json.loads(json_string)

        # Validate the structure
        if not isinstance(data, dict):
            raise ValueError("Expected dictionary")

        # Whitelist expected keys
        allowed_keys = {'username', 'email', 'age', 'preferences'}
        if not set(data.keys()).issubset(allowed_keys):
            raise ValueError("Unexpected keys in data")

        return data
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")
