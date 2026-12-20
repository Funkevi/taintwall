"""Entry point for the standalone taintwall.exe (PyInstaller)."""
import multiprocessing
import sys

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from taintwall.cli import main

    if len(sys.argv) == 1:  # double-clicked: run the demo and keep the window open
        main(["demo"])
        input("\nPress Enter to close...")
    else:
        main()
