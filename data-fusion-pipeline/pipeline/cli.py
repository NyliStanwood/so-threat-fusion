"""The command line: read what the user typed, check it, and call the right step.

Follow main() from top to bottom. Everything above it is a helper it uses.
"""
import argparse
import re
import sys

from . import manifest as manifests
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
    # Any two digits pass here. Whether the scenario exists is checked later, when its manifest is read.
    parser.add_argument("scenario", nargs="?", type=scenario_id, metavar="scenario-id",
                        help="S00 ... S36, any case")
    parser.add_argument("action", nargs="?", type=action_name, metavar="analysis|ingest",
                        help="analysis: download and describe the data; ingest: load it into SO and verify")
    # action="store_true": a switch that is False unless it's typed.
    parser.add_argument("--list", action="store_true", help="list the scenarios that have data")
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


def print_list():
    """Print one line per scenario that has data.

    No titles: students see this, and a title can give the answer.
    """
    row = "{:<4} {:<7} {:<8} {:<17} {}"  # column widths; < means aligned to the left
    print(row.format("Id", "Family", "Status", "Items", "Labs"))
    for manifest in manifests.all():
        if manifest["status"] == "no-data":
            continue  # nothing to run, so it would only confuse
        optional = [item for item in manifest["items"] if item.get("optional")]
        count = str(len(manifest["items"]) - len(optional))
        if optional:
            count += f" (+{len(optional)} optional)"
        labs = ", ".join(manifest["labs"]) or "-"  # an empty text counts as false, so "-" is used
        print(row.format(manifest["id"], manifest["family"], manifest["status"], count, labs))


def dispatch(args, runner):
    """Call the step that was asked for. analysis and ingest are stubs: later stories fill them in."""
    if args.list:
        print_list()
        return OK
    manifest = manifests.load(args.scenario)
    if manifest["status"] == "no-data":
        print(f"{args.scenario} can't be run yet: the pipeline has no data for it.")
        print(f"Data needed: {manifest['rework']}")
        print("To see the scenarios you can run, use --list.")
        return NO_DATA
    print(f"not implemented yet: {args.action} {args.scenario}")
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
    # A program the pipeline called has failed, or the scenario's manifest can't be used.
    except (CommandError, manifests.ManifestError) as problem:
        print(problem, file=sys.stderr)
        return USAGE
