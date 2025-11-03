"""Test fixture: Insecure deserialization."""

import pickle

def load_data(data):
    """Vulnerable pickle usage."""
    return pickle.loads(data)

def save_data(obj):
    """Pickle serialization."""
    return pickle.dumps(obj)