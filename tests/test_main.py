"""
Tests for the main module of stegolinoPy.
"""

import unittest
import sys
import os

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.main import main

class TestMain(unittest.TestCase):
    """Test cases for the main module."""
    
    def test_main_function_exists(self):
        """Test that main function exists and is callable."""
        self.assertTrue(callable(main))
        
if __name__ == '__main__':
    unittest.main()