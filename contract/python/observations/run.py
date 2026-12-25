"""Runs the checks of one phase against a service, and makes the report."""

import datetime

from . import app_checks, user_checks
from .context import Context
from .report import NOT_COVERED, RECORD_ONLY, Report
from .sanitizer import Sanitizer
from .vocabulary import Term, terms
from .wire import NotObserved, Unanswered

PHASES = {"app": app_checks.CHECKS, "user": user_checks.CHECKS}
LEFT_OUT = {
    "app": {
        "SCIM traffic for users and groups": "needs a target with a public address, and Entra ID P1 to assign a group",
        "error of an outcome of Conditional Access": "needs Entra ID P1 and a policy",
        "error of an On-Behalf-Of request that needs a second factor": "needs Entra ID P1 and a policy",
        "body and headers of a 429 response": "needs a load that would disturb the service",
        "claims of agent identities": "needs an agent identity, which the setup does not create",
        "client assertion with ES256": "needs an application with an EC certificate, which the setup does not create",
    },
    "user": {
        "lifetime of a rotated refresh token": "needs a wait of 90 days",
        "sign-in with offline_access as the only scope": "needs one more sign-in",
        "use of a refresh token after a revocation": "would end every session of the account",
    },
}


def observe(phase, service, state, capture, browser, say=print):
    sanitizer = Sanitizer()
    context = Context(service, state, sanitizer, browser, say)
    report = Report(sanitizer, capture, say)
    try:
        context.wait_until_ready()
        if phase == "user":
            context.sign_in()
    except Unanswered as reason:
        cause = f": {reason.__cause__}" if reason.__cause__ else ""
        say(f"{reason}{cause}\nNo check can start, so the report has no observation")
        service.errors.clear()
        report.run_nothing(PHASES[phase], reason)
    else:
        report.run(PHASES[phase], context)
    for code, reply in sorted(service.errors.items()):
        text = reply.message.replace("\r\n", " ").split(" Trace ID:")[0].removeprefix(f"AADSTS{code}: ")
        observed = {"fields": terms("field name", reply.body), "message": Term("message", text, code)}
        report.add("error-text", "What does the body of each error hold?", Term("error number", code), RECORD_ONLY, observed)
    for fact, reason in LEFT_OUT[phase].items():
        report.add(NOT_COVERED, "What does this run leave out?", fact, RECORD_ONLY, NotObserved(reason))
    report.check_again()
    today = datetime.datetime.now(datetime.UTC).date().isoformat()
    target = "emulator" if service.is_emulator else "tenant"
    report.lines.insert(0, {"behaviour": "run", "target": target, "phase": phase, "date": today, "verdict": "run"})
    return report
