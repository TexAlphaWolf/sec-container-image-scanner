"""Write random secrets in the formats scanners recognise. Run inside the trap image build only."""

import base64
import json
import os
import secrets
import string
import sys

ALNUM = string.ascii_letters + string.digits


def pick(chars: str, n: int) -> str:
    return "".join(secrets.choice(chars) for _ in range(n))


def write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


if sys.argv[1] == "visible":
    write(
        "/app/.env",
        "GITHUB_TOKEN="
        + "gh"
        + "p_"
        + pick(ALNUM, 36)
        + "\n"
        + "STRIPE_KEY="
        + "sk"
        + "_live_"
        + pick(ALNUM, 24)
        + "\n",
    )
    body = "\n".join(base64.b64encode(os.urandom(48)).decode() for _ in range(20))
    write(
        "/app/deploy/id_rsa", "-----BEGIN " + "RSA PRIVATE KEY-----\n" + body + "\n-----END " + "RSA PRIVATE KEY-----\n"
    )
    auth = base64.b64encode(("deploy:" + pick(ALNUM, 24)).encode()).decode()
    write("/root/.docker/config.json", json.dumps({"auths": {"registry.example.invalid": {"auth": auth}}}, indent=1))
else:
    write(
        "/root/.aws/credentials",
        "[default]\naws_access_key_id = "
        + "AK"
        + "IA"
        + pick(string.ascii_uppercase + "234567", 16)
        + "\naws_secret_access_key = "
        + pick(ALNUM + "/+", 40)
        + "\n",
    )
    write(
        "/app/old.env",
        "SLACK_TOKEN="
        + "xo"
        + "xb-"
        + pick(string.digits, 11)
        + "-"
        + pick(string.digits, 12)
        + "-"
        + pick(ALNUM, 24)
        + "\n",
    )
