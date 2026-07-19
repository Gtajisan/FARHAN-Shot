import pytest
import sys
import os

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from main import PINAlgorithms

def test_validate_pin_valid():
    assert PINAlgorithms.validate_pin("12345670") == True

def test_validate_pin_invalid_checksum():
    assert PINAlgorithms.validate_pin("12345678") == False

def test_validate_pin_invalid_length():
    assert PINAlgorithms.validate_pin("123") == False
    assert PINAlgorithms.validate_pin("123456789") == False

def test_validate_pin_empty_or_none():
    assert PINAlgorithms.validate_pin("") == False
    assert PINAlgorithms.validate_pin(None) == False

def test_validate_pin_non_numeric():
    assert PINAlgorithms.validate_pin("abcdefgh") == False
    assert PINAlgorithms.validate_pin("1234a670") == False
