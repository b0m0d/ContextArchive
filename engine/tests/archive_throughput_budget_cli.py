"""Regression against the old file-count/byte-count throughput bypass."""
import sys
from unified_search_quality_cli import main

if __name__ == "__main__":
    main([sys.argv[1], "--suite", "boundary"])
