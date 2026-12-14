"""Compatibility launcher so `python file_integrity_checker.py -b PATH` keeps working."""
from checksum_charlie.cli import main

if __name__ == "__main__":
    main()
