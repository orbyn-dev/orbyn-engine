"""Validate the rendered worker environment without printing any input."""

import json
import sys


def check_worker(settings):
    def value(key):
        return settings[key].strip()

    mode = value("ORBYN_MAIL")
    production = value("ORBYN_ENV").lower() == "production"
    if production and mode:
        return "Production requires an empty ORBYN_MAIL= line."
    if mode:
        if mode not in {"log", "log-codes"}:
            return "Unrecognized ORBYN_MAIL."
        if value("ORBYN_SMTP_URL") or value("ORBYN_MAIL_FROM"):
            return "Clear ORBYN_MAIL to use SMTP or remove the relay settings."
    else:
        for key in ("ORBYN_SMTP_URL", "ORBYN_MAIL_FROM", "ORBYN_AUTH_SETUP"):
            if not value(key):
                return f"SMTP delivery requires {key}."
    return None


if __name__ == "__main__":
    if sys.version_info < (3, 9):
        sys.exit("Mail checks require Python 3.9 or newer.")
    try:
        worker = json.load(sys.stdin.buffer)["services"]["worker"]["environment"]
        problem = check_worker(worker)
    except Exception:
        # The input contains secrets. Never include parser diagnostics or a traceback.
        sys.exit("Could not read the worker mail settings from Compose.")
    if problem:
        sys.exit(problem)
