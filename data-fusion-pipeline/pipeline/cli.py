"""The command line: read what the user typed, check it, and call the right step.

Follow main() from top to bottom. Everything above it is a helper it uses.
"""
import argparse
import re
import sys

from .runner import CommandError, Runner

# Exit codes: the number the program hands back to the shell ("echo $?" shows it).
OK = 0
VERIFY_FAILED = 1  # ingest ran, but SO doesn't show what was expected
USAGE = 2          # wrong arguments, or something needed isn't there
NO_DATA = 3        # the scenario has no data yet


def scenario_id(text):
    """'s01' -> 'S01'. Anything that isn't S and two digits is rejected."""
    wanted = text.upper()
    if not re.fullmatch(r"S[0-9]{2}", wanted):
        raise argparse.ArgumentTypeError(f"'{text}' is not a scenario id: S and two digits, e.g. S01")
    return wanted


def action_name(text):
    """'analysis' or 'ingest'. The common misspelling 'analisys' also works."""
    wanted = text.lower()
    if wanted == "analisys":
        return "analysis"
    if wanted not in ("analysis", "ingest"):
        raise argparse.ArgumentTypeError(f"'{text}' is not an action: use analysis or ingest")
    return wanted


def build_parser():
    """Describe the arguments. argparse (standard library) then reads them and writes the help."""
    parser = argparse.ArgumentParser(
        prog="data-pipeline.py",
        description="Load one catalogue scenario into Security Onion, or describe its data.",
        epilog="Exit codes: 0 success, 1 verification failed, 2 usage or preflight error, 3 no data yet.")
    # nargs="?" makes these two optional here, because --list is used without them.
    # type= is the function that checks and tidies up what was typed.
    # Any two digits pass here. Whether the scenario exists is checked later, by its manifest (PL-04).
    parser.add_argument("scenario", nargs="?", type=scenario_id, metavar="scenario-id",
                        help="S00 ... S36, any case")
    parser.add_argument("action", nargs="?", type=action_name, metavar="analysis|ingest",
                        help="analysis: download and describe the data; ingest: load it into SO and verify")
    # action="store_true": a switch that is False unless it's typed.
    parser.add_argument("--list", action="store_true", help="list the scenarios")
    parser.add_argument("--dry-run", action="store_true", help="print the commands, change nothing")
    parser.add_argument("--replace", action="store_true", help="with ingest: delete the previous imports first")
    parser.add_argument("--with-optional", action="store_true", help="include the manifest's optional items")
    return parser


def check_combinations(parser, args):
    """Rules about arguments that depend on each other. parser.error() prints and exits with 2."""
    if args.list:
        if args.scenario or args.replace:
            parser.error("--list takes no scenario, action or --replace")
    elif not args.scenario or not args.action:
        parser.error("give a scenario id and an action (analysis or ingest), or --list")
    elif args.replace and args.action != "ingest":
        parser.error("--replace only applies to ingest")


def dispatch(args, runner):
    """Call the step that was asked for. A stub for now: later stories fill it in."""
    if args.list:
        step = "list"
    else:
        step = f"{args.action} {args.scenario}"
    print(f"not implemented yet: {step}")
    return OK


def main(argv=None, runner=None):
    """Run one command line and return its exit code.

    The tests pass argv; runner lets a test pass a FakeRunner. Normally argv is what
    the user typed, and the runner is one that really starts programs.
    """
    if argv is None:
        argv = sys.argv[1:]  # [0] is the program's own name
    parser = build_parser()
    if not argv:
        parser.print_help()
        return USAGE

    # argparse doesn't return on bad input or --help: it raises SystemExit with the code.
    try:
        args = parser.parse_args(argv)
        check_combinations(parser, args)
    except SystemExit as stop:
        return stop.code

    try:
        if runner is None:
            runner = Runner(dry_run=args.dry_run)
        return dispatch(args, runner)
    except CommandError as problem:  # a program the pipeline called has failed
        print(problem, file=sys.stderr)
        return USAGE
