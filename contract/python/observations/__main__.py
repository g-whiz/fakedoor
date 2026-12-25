"""Compares fakedoor with a real tenant of Entra ID. Run it through the recipes of the justfile."""

import argparse
import contextlib
import pathlib
import sys
import uuid

import requests

from .browser import OwnerBrowser, graph_token, read_line
from .directory import DirectoryError, Graph
from .provision import CREDENTIAL_DAYS, confirm_contents, confirm_tenant, set_up, tear_down
from .run import observe
from .state import PREFIX, Busy, Refused, State, only_command
from .wire import Capture, Missing, Service

LOGIN = "https://login.microsoftonline.com"
CONTRACT = pathlib.Path(__file__).resolve().parents[2]
PRIVATE = CONTRACT / "private"
STATE = PRIVATE / "tenant.json"
REPORTS = CONTRACT / "recordings"

GUIDE = """\
The whole path, which needs a test tenant that holds nothing else, and probably a phone with Microsoft Authenticator:

If you have no empty tenant and no paid subscription, sign up for a free Azure account at
https://azure.microsoft.com/pricing/purchase-options/azure-account, which Microsoft names as the way to a new tenant.

1. Sign in to the Entra admin center of the test tenant with the role Global Administrator.
   The overview page shows the tenant ID.
2. Open App registrations, New registration. Give any name, such as setup-client.
   Supported account types: "Single tenant only", which can also be called "Accounts in this organizational
   directory only".
   Register it. Its overview page shows the application (client) ID. It needs no secret.
   Then open Authentication, Add Redirect URI (or Add a platform), "Mobile and desktop applications", and enter
   the custom redirect URI http://localhost
   If the registration form itself asks for a redirect URI, you can enter the same value there. The platform is
   then called "Public client/native (mobile & desktop)".
3. just tenant setup --tenant TENANT_ID --client CLIENT_ID
   When the browser asks for consent, accept, and do not tick "Consent on behalf of your organization".
4. just tenant observe --tenant TENANT_ID
5. just tenant sign-in --tenant TENANT_ID
   Open its six addresses in one new private window of the browser. The session of the administrator in
   another window would change the answers.
   A new tenant probably asks the test user to register Microsoft Authenticator. That needs a phone with the
   app, and it may not be possible to skip it.
6. Read both reports in contract/recordings/ before you commit them.
   Look for a name, an address, or an ID of your tenant or of a person. There should be only placeholders in
   braces, such as {tenant-id}.
   Lines with the verdict "differs" are the purpose of the run. They show where Entra ID and fakedoor differ, so
   keep them.
   If there are files with -earlier-1, -earlier-2, and so on, keep of each kind the file with the fewest
   "not observed" lines, under the name without -earlier-. Delete the others.
7. just tenant teardown --tenant TENANT_ID --client CLIENT_ID
8. In the Entra admin center, delete the application of step 2, also from the deleted applications.
   Delete the directory contract/private/, which holds tokens of the runs."""


def guid(text):
    try:
        return str(uuid.UUID(text))
    except ValueError:
        raise argparse.ArgumentTypeError("not a GUID, such as the tenant ID on the overview page of Entra ID") from None


def arguments():
    parser = argparse.ArgumentParser(
        prog="just tenant", description="Compares fakedoor with a real test tenant. Start with: just tenant setup"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("setup", help="create the test objects. Without options, explain every step")
    observing = commands.add_parser("observe", help="run the checks that need no browser")
    signing_in = commands.add_parser("sign-in", help="run the checks that need one sign-in in a browser")
    teardown = commands.add_parser("teardown", help="remove what the setup created")
    for command in (setup, observing, signing_in, teardown):
        command.add_argument("--tenant", type=guid, required=command is not setup, help="the tenant ID")
    for command in (setup, teardown):
        command.add_argument("--client", type=guid, required=command is not setup, help="the client ID of the application for the setup")
    options = parser.parse_args()
    if options.command == "setup" and bool(options.tenant) != bool(options.client):
        setup.error("give both --tenant and --client, or neither to read every step")
    return options


def load_setup():
    """Reads the state file of a setup in a real tenant, which always names the application for the setup."""
    state = State.load(STATE)
    if "client" not in state.data:
        raise Refused(f"{STATE} was changed, because it does not name the application for the setup. Restore the entry `client`")
    return state


def load_state(tenant):
    state = load_setup()
    if state.data["tenant"]["id"].lower() != tenant:
        raise Refused(f"{STATE} belongs to another tenant than the one that --tenant names")
    return state


def sign_in_as_administrator(options):
    return Graph(graph_token(f"{LOGIN}/{options.tenant}", options.tenant, options.client))


def run_setup(options):
    State.refuse_existing(STATE)
    print(
        f"This creates 2 users, 4 applications with a service principal each, 6 grants, and 1 role assignment.\n"
        f"Every name starts with {PREFIX}-. The secrets and the certificate end after {CREDENTIAL_DAYS} days.\n"
        f"The passwords of the users have no end, so run the teardown when you are done.\n"
        f"The credentials go only to {STATE}, which git ignores."
    )
    graph = sign_in_as_administrator(options)
    tenant = confirm_tenant(graph, options.tenant, read_line)
    confirm_contents(graph, read_line)
    state = State.create(STATE, tenant, options.client)
    set_up(graph, state)
    print(f"\nThe setup is complete. Next: just tenant observe --tenant {options.tenant}")
    return 0


def run_teardown(options):
    state = load_state(options.tenant)
    count = len(state.data["objects"])
    print(
        f"This removes the {'one object' if count == 1 else f'{count} objects'} that {STATE} names.\n"
        "Each is deleted only if the tenant shows that this setup created it."
    )
    graph = sign_in_as_administrator(options)
    confirm_tenant(graph, options.tenant, read_line)
    if not tear_down(graph, state):
        print(f"\nNot everything is removed.\n{again(options)}", file=sys.stderr)
        return 1
    print(
        "\nThe teardown is complete. Three steps are left for you:\n"
        f"- In the Entra admin center, look for users, app registrations, and enterprise applications whose names start\n"
        f"  with {PREFIX}-. The teardown knows only the objects in its state file, so delete any that is left.\n"
        "- In the Entra admin center, delete the application that you registered for the setup, also from the\n"
        "  deleted applications.\n"
        f"- Delete {PRIVATE}, which still holds tokens of the runs in raw/."
    )
    return 0


def run_observation(options):
    state = load_state(options.tenant)
    state.require_usable()
    phase = "app" if options.command == "observe" else "user"
    path = REPORTS / f"tenant-{phase}.jsonl"
    print(
        "This sends requests to the tenant and changes nothing in it. "
        + ("It needs no browser." if phase == "app" else "It asks you to open six addresses in one new private window of a browser.")
        + f"\nThe report goes to {path}, and the raw answers with their tokens go to {PRIVATE / 'raw'}."
    )
    with contextlib.closing(Capture(PRIVATE / "raw", phase)) as capture:
        service = Service(LOGIN, options.tenant, capture, is_emulator=False)
        report = observe(phase, service, state.data, capture, OwnerBrowser(service))
    print(f"\n{report.summary()}")
    if any("withheld" in line for line in report.lines):
        print(f"The withheld values are in {capture.path}")
    if kept := report.write(path):
        print(f"\nThe earlier report is now {kept}")
    print(f"\nRead {path} before you commit it.")
    repetition = f"just tenant {options.command} --tenant {options.tenant}"
    following = f"just tenant sign-in --tenant {options.tenant}" if phase == "app" else teardown_command(state)
    unseen = sum(line["verdict"] == "not observed" for line in report.failed())
    if unseen:
        print("1 fact was not observed." if unseen == 1 else f"{unseen} facts were not observed.")
    if not report.crashed and not report.unanswered:
        if unseen:
            print(f"To try again: {repetition}")
        print(f"Next: {following}")
        return 0
    if report.crashed:
        print(f"These checks failed: {', '.join(report.crashed)}. The reasons are in {capture.path}", file=sys.stderr)
    if report.unanswered:
        print(f"Requests failed, and their details are in {capture.path}", file=sys.stderr)
    print(f"Next: {repetition}\nIf it fails again, go on with: {following}", file=sys.stderr)
    return 1


def teardown_command(state):
    return f"just tenant teardown --tenant {state.data['tenant']['id']} --client {state.data['client']}"


def again(options):
    """Says how to go on after a command that did not finish, with the values of the setup and not those that were given."""
    try:
        state = load_setup()
    except Refused:
        return "To read every step: just tenant setup"
    if options.command in ("observe", "sign-in"):
        with contextlib.suppress(Refused):
            state.require_usable()
            tenant = state.data["tenant"]["id"]
            return f"Nothing in the tenant was changed. To repeat it: just tenant {options.command} --tenant {tenant}"
    return f"Next: {teardown_command(state)}"


def main():
    options = arguments()
    if not options.tenant:
        print(GUIDE)
        return 0
    commands = {"setup": run_setup, "teardown": run_teardown}
    try:
        with only_command(PRIVATE):
            return commands.get(options.command, run_observation)(options)
    except KeyboardInterrupt:
        problem = "stopped by Ctrl-C"
    except EOFError:
        problem = "the input ended before the answer"
    except Busy as error:
        print(f"just tenant: {error}", file=sys.stderr)
        return 1
    except (Refused, Missing, DirectoryError) as error:
        problem = f"{error}: {error.__cause__}" if error.__cause__ else error
    except requests.RequestException as error:
        problem = f"a request failed: {error}"
    except OSError as error:
        problem = f"a file could not be read or written: {error}"
    print(f"\njust tenant: {problem}\n{again(options)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
