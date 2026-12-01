"""CLI entry point for static single-file or package scans."""
import argparse, json, sys
from src.scanner import scan_path, ModelMissing
def main():
    parser=argparse.ArgumentParser(description='Statically scan Python files without executing them')
    parser.add_argument('path'); parser.add_argument('--max-bytes',type=int,default=2_000_000)
    args=parser.parse_args()
    try: print(json.dumps(scan_path(args.path,args.max_bytes),indent=2))
    except ModelMissing as exc: print(str(exc),file=sys.stderr); return 2
    return 0
if __name__=='__main__':raise SystemExit(main())
