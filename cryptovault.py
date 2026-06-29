#!/usr/bin/env python3
"""
CryptoVault - Entry Point
Run this from the project root: python3 cryptovault.py
"""

import sys
import os

# Add project root to path so all imports resolve
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ui.app import main

if __name__ == "__main__":
    main()
