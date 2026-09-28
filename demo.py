#!/usr/bin/env python3
"""
Demo script for stegolinoPy package.
"""

def main():
    """Run demo of the stegolinoPy functionality."""
    print("Running stegolinoPy demo...")
    
    # Import the package
    try:
        import src.stegolinoPy as stegolinoPy
        
        # Test the functions
        greeting = stegolinoPy.hello_world()
        print(f"Greeting: {greeting}")
        
        result = stegolinoPy.process_data("test input")
        print(f"Processed result: {result}")
        
        print("Demo completed successfully!")
        
    except ImportError as e:
        print(f"Failed to import stegolinoPy: {e}")

if __name__ == "__main__":
    main()