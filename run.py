#!/usr/bin/env python3
"""
run.py — dispatcher for CY4053 Final Project modules

Usage examples:
  python run.py --identity-file identity.txt --consent-file consent.txt scan --target 127.0.0.1 --ports 22,80 --concurrency 50 --output evidence/scan.json --reg 023_AliRaza
  python run.py --identity identity.txt --consent consent.txt auth_test --passwords-file data/passwords.txt --output evidence/auth.json

This dispatcher will:
 - validate identity & consent (via modules.identity.check_identity_and_consent if available)
 - respect --dry-run and --verbose flags
 - dispatch to module functions (tries run_<module> then run)
"""
import sys
import os
import argparse
import importlib
import traceback

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))

# ensure these directories exist (modules may write outputs here)
os.makedirs(os.path.join(PROJECT_ROOT, "outputs"), exist_ok=True)
os.makedirs(os.path.join(PROJECT_ROOT, "evidence"), exist_ok=True)
os.makedirs(os.path.join(PROJECT_ROOT, "data"), exist_ok=True)

def load_identity_checker():
    """
    Try to import modules.identity.check_identity_and_consent
    Return function or None
    """
    try:
        mod = importlib.import_module("modules.identity")
        if hasattr(mod, "check_identity_and_consent"):
            return mod.check_identity_and_consent
    except Exception:
        # module not available or import error
        return None
    return None

def basic_identity_check(identity_content, consent_content):
    """
    Basic fallback check: ensure values not empty and consent mentions 'Approved Targets' or similar.
    """
    if not identity_content.strip():
        return False, "Identity content is empty"
    if not consent_content.strip():
        return False, "Consent content is empty"
    # basic heuristics - allow instructor to override
    if "Approved Targets" not in consent_content and "ApprovedTargets" not in consent_content and "Approved" not in consent_content:
        # not fatal, but warn
        return True, "Consent present but does not contain explicit 'Approved Targets' marker — confirm in file."
    return True, "OK"

def call_module_runner(module_name, namespace_args, verbose=False):
    """
    Import modules.<module_name> and call either:
      - run_<module_name>(args_namespace, verbose=...)
      - run(args_namespace)  (older style)
      - run_<module_name>(args_namespace) (without verbose)
      - run(dict_of_args)
    Returns the module function's return value or None.
    """
    try:
        mod = importlib.import_module(f"modules.{module_name}")
    except ModuleNotFoundError:
        print(f"[ERROR] Module 'modules/{module_name}.py' not found.")
        return None
    except Exception as e:
        print(f"[ERROR] Failed to import module modules.{module_name}: {e}")
        if verbose:
            traceback.print_exc()
        return None

    # candidate function names
    candidates = [
        f"run_{module_name}",  # e.g., run_scan
        "run",                 # generic run(args)
    ]
    for func_name in candidates:
        if hasattr(mod, func_name):
            fn = getattr(mod, func_name)
            try:
                # prefer passing argparse.Namespace — many modules accept that
                if verbose:
                    print(f"[DEBUG] Calling {module_name}.{func_name} with argparse.Namespace")
                return fn(namespace_args, verbose=verbose) if "verbose" in fn.__code__.co_varnames else fn(namespace_args)
            except TypeError:
                # fallback: convert Namespace -> dict
                try:
                    args_dict = vars(namespace_args)
                    if verbose:
                        print(f"[DEBUG] Retrying {module_name}.{func_name} with dict args")
                    return fn(args_dict)
                except Exception as e:
                    print(f"[ERROR] Module {module_name}.{func_name} failed when called with dict: {e}")
                    if verbose:
                        traceback.print_exc()
                    return None
            except Exception as e:
                print(f"[ERROR] Exception while running module {module_name}.{func_name}: {e}")
                if verbose:
                    traceback.print_exc()
                return None

    # if we reach here no suitable function found
    print(f"[ERROR] No runnable function found in modules/{module_name}.py (expected run_{module_name} or run).")
    return None

def main():
    parser = argparse.ArgumentParser(description="PayBuddy Hybrid Hacking Toolkit - dispatcher")
    parser.add_argument('--identity-file', type=str, help='Path to identity file (preferred)')
    parser.add_argument('--consent-file', type=str, help='Path to consent file (preferred)')
    parser.add_argument('--identity', type=str, help='Identity content as string (alternative)')
    parser.add_argument('--consent', type=str, help='Consent content as string (alternative)')
    parser.add_argument('--dry-run', action='store_true', help='Perform dry run (no active testing)')
    parser.add_argument('--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--reg', type=str, default='000_Student', help='Your registration identifier to include in filenames')

    subparsers = parser.add_subparsers(dest='module', help='Module to run', required=True)

    # --- scan
    scan_parser = subparsers.add_parser('scan', help='Port scanner')
    scan_parser.add_argument('--target', required=True, help='Target IP or hostname')
    scan_parser.add_argument('--ports', required=False, default='22,80,443,8080,3306,5432', help='Comma list or range like 1-1024')
    scan_parser.add_argument('--concurrency', type=int, default=100, help='Max concurrent connections')
    scan_parser.add_argument('--timeout', type=float, default=0.8, help='Connection timeout (seconds)')
    scan_parser.add_argument('--banner', action='store_true', help='Attempt banner grab')
    scan_parser.add_argument('--output', type=str, default=None, help='Output file (JSON)')

    # --- auth_test
    auth_parser = subparsers.add_parser('auth_test', help='Password assessment')
    auth_parser.add_argument('--passwords-file', type=str, help='File with passwords to test (one per line)')
    auth_parser.add_argument('--passwords', type=str, help='Comma-separated passwords (inline)')
    auth_parser.add_argument('--min-len', type=int, default=8)
    auth_parser.add_argument('--require-upper', action='store_true')
    auth_parser.add_argument('--require-digit', action='store_true')
    auth_parser.add_argument('--require-symbol', action='store_true')
    auth_parser.add_argument('--output', type=str, default=None)

    # --- stress
    stress_parser = subparsers.add_parser('stress', help='Load/DOS simulator (safe defaults)')
    stress_parser.add_argument('--target-url', required=True, help='Target URL')
    stress_parser.add_argument('--clients', type=int, default=5, help='Number of clients (default small)')
    stress_parser.add_argument('--duration', type=int, default=10, help='Duration in seconds')
    stress_parser.add_argument('--rate', type=float, default=1.0, help='Requests per second per client')
    stress_parser.add_argument('--auto-throttle', action='store_true', help='Auto throttle on errors')
    stress_parser.add_argument('--output', type=str, default=None)

    # --- footprint
    foot_parser = subparsers.add_parser('footprint', help='Web discovery')
    foot_parser.add_argument('--target-url', required=True, help='Target base URL (e.g., http://127.0.0.1:8000/)')
    foot_parser.add_argument('--wordlist', type=str, default=os.path.join(PROJECT_ROOT, 'data', 'wordlists', 'common.txt'), help='Wordlist file')
    foot_parser.add_argument('--concurrency', type=int, default=5)
    foot_parser.add_argument('--rate-limit', type=float, default=2.0)
    foot_parser.add_argument('--output', type=str, default=None)

    # --- pcap
    pcap_parser = subparsers.add_parser('pcap', help='Packet capture')
    pcap_parser.add_argument('--iface', type=str, required=True, help='Interface to capture on (e.g., eth0)')
    pcap_parser.add_argument('--duration', type=int, default=5, help='Duration in seconds')
    pcap_parser.add_argument('--filter', type=str, default='', help='BPF filter')
    pcap_parser.add_argument('--output', type=str, default=None)

    # --- report
    report_parser = subparsers.add_parser('report', help='Generate aggregated report from evidence')
    report_parser.add_argument('--output-dir', type=str, default=os.path.join(PROJECT_ROOT, 'outputs', 'reports'), help='Output directory for reports')

    args = parser.parse_args()

    # --- read identity + consent (file takes precedence)
    identity_content = ""
    consent_content = ""
    if args.identity_file:
        if not os.path.exists(args.identity_file):
            print(f"[ERROR] Identity file not found: {args.identity_file}")
            sys.exit(2)
        with open(args.identity_file, 'r', encoding='utf-8') as f:
            identity_content = f.read()
    elif args.identity:
        identity_content = args.identity

    if args.consent_file:
        if not os.path.exists(args.consent_file):
            print(f"[ERROR] Consent file not found: {args.consent_file}")
            sys.exit(2)
        with open(args.consent_file, 'r', encoding='utf-8') as f:
            consent_content = f.read()
    elif args.consent:
        consent_content = args.consent

    if not identity_content or not consent_content:
        print("[ERROR] Identity and consent are required. Provide --identity-file and --consent-file (preferred) or inline strings --identity and --consent.")
        sys.exit(2)

    # --- run identity check (module-provided if available)
    checker = load_identity_checker()
    ok = False
    if checker:
        try:
            # some implementations may accept raw strings or Namespace; try both
            res = checker(identity_content, consent_content)
            if isinstance(res, tuple):
                ok, msg = res
            elif isinstance(res, bool):
                ok = res
                msg = "checker boolean result"
            else:
                ok = True
                msg = "identity checker returned truthy value"
        except Exception as e:
            print("[WARN] modules.identity.check_identity_and_consent raised an exception:", e)
            if args.verbose:
                traceback.print_exc()
            ok = False
            msg = "identity checker exception"
    else:
        ok, msg = basic_identity_check(identity_content, consent_content)

    if not ok:
        print("[ERROR] Identity/consent verification failed:", msg)
        sys.exit(3)
    else:
        print("[OK] Identity & consent verification:", msg)
        # print brief evidence header
        print("---- identity (first 200 chars) ----")
        print(identity_content[:200])
        print("---- consent (first 200 chars) ----")
        print(consent_content[:200])

    # If dry-run requested, show intention and stop (but still validate identity)
    if args.dry_run:
        print("[DRY RUN] validated identity/consent. Would execute module:", args.module)
        # show parsed args for review
        print("[DRY RUN] module args:", {k:v for k,v in vars(args).items() if k not in ['identity_file','consent_file','identity','consent']})
        return

    # dispatch to module
    module_map = {
        'scan': 'scan',
        'auth_test': 'auth_test',
        'stress': 'stress',
        'footprint': 'footprint',
        'pcap': 'pcap',
        'report': 'report'
    }

    modname = module_map.get(args.module)
    if not modname:
        print(f"[ERROR] Unknown module: {args.module}")
        sys.exit(4)

    # Ensure output directories referenced by common flags exist
    outdir = None
    if hasattr(args, 'output') and args.output:
        outdir = os.path.dirname(args.output)
    elif hasattr(args, 'output_dir') and args.output_dir:
        outdir = args.output_dir
    if outdir:
        try:
            os.makedirs(outdir, exist_ok=True)
        except Exception as e:
            print(f"[WARN] Could not create output directory {outdir}: {e}")

    # attempt to call the module runner
    result = call_module_runner(modname, args, verbose=args.verbose)
    if result is None:
        print("[ERROR] Module failed or returned no result. Check module logs and --verbose for details.")
        sys.exit(5)
    else:
        print("[OK] Module completed. Summary (type):", type(result).__name__)
        # if module returned a dict with paths, display them
        try:
            if isinstance(result, dict):
                for k,v in result.items():
                    print(f" - {k}: {v}")
        except Exception:
            pass

if __name__ == '__main__':
    main()
