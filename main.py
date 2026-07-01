#!/usr/bin/env python3
"""
ReconX - Entry Point
Usage:
    python main.py                        # Launch GUI
    python main.py scan example.com       # CLI scan
    python main.py gui                    # Launch GUI explicitly
    python main.py --help                 # Show help
"""
import sys

def main():
    # No args → launch GUI
    if len(sys.argv) == 1:
        from gui.app import launch_gui
        launch_gui()
    else:
        from cli import cli
        cli()


if __name__ == "__main__":
    main()
