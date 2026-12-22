"""Admit the Linux x86_64 native handoff that the integration job inherits from its producer.

The producer job's outputs name the attempt that built and tested the handoff and the
artifact it uploaded. A full run produces both in the current attempt. When only failed
jobs are re-run, GitHub carries the successful producer and its outputs forward, so the
attempt is earlier than the current one. The integration job runs only after the producer
succeeded, and the producer writes the attempt in its last step, so the outputs themselves
show that the build and its tests passed. This admits either attempt when the artifact still
exists, has not expired, carries the handoff's name and belongs to this run. A later attempt,
another run or a missing artifact is refused.
"""
import json
import os
import re
import subprocess
import sys

ARTIFACT = "native-Linux_x86_64"
NUMBER = re.compile(r"[1-9][0-9]{0,18}\Z")
RERUN = "Re-run all jobs so the Linux x86_64 build uploads a new handoff."


class Refused(ValueError):
    pass


def number(value, label):
    if not isinstance(value, str) or not NUMBER.fullmatch(value):
        raise Refused(f"{label} must be a positive integer, got {value!r}")
    return int(value)


def admit(environment, lookup):
    run_attempt = number(environment.get("GITHUB_RUN_ATTEMPT"), "GITHUB_RUN_ATTEMPT")
    run = number(environment.get("GITHUB_RUN_ID"), "GITHUB_RUN_ID")
    repository = environment.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise Refused(f"GITHUB_REPOSITORY is not owner/name: {repository!r}")
    artifact_id = number(environment.get("NATIVE_ARTIFACT_ID"), "The native handoff artifact ID")
    attempt = number(environment.get("NATIVE_ATTEMPT"), "The native handoff attempt")
    if attempt > run_attempt:
        raise Refused(f"The native handoff comes from attempt {attempt}, later than this attempt {run_attempt}")

    artifact = lookup(f"repos/{repository}/actions/artifacts/{artifact_id}")
    if artifact is None:
        raise Refused(
            f"Native handoff artifact {artifact_id} from attempt {attempt} no longer exists. "
            f"A later attempt replaced it or it expired. {RERUN}")
    origin = artifact.get("workflow_run") if isinstance(artifact, dict) else None
    if (not isinstance(origin, dict) or origin.get("id") != run
            or artifact.get("id") != artifact_id or artifact.get("name") != ARTIFACT):
        raise Refused(f"Artifact {artifact_id} is not the {ARTIFACT} handoff of run {run}")
    if artifact.get("expired") is not False:
        raise Refused(f"Native handoff artifact {artifact_id} from attempt {attempt} has expired. {RERUN}")
    return attempt


def github(path):
    try:
        result = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=60, check=False)
    except FileNotFoundError:
        raise Refused(f"The GitHub CLI is not installed, so {path} cannot be read") from None
    except subprocess.TimeoutExpired:
        raise Refused(f"GitHub API request {path} timed out after 60 seconds. {RERUN}") from None
    if result.returncode != 0:
        if "HTTP 404" in result.stderr:
            return None
        detail = " ".join(result.stderr.split())[:300]
        raise Refused(f"GitHub API request {path} failed: {detail}. {RERUN}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        raise Refused(f"GitHub API request {path} returned invalid JSON. {RERUN}") from None


def main():
    try:
        attempt = admit(os.environ, github)
    except Refused as error:
        print(f"::error::{error}")
        return 1
    current = os.environ["GITHUB_RUN_ATTEMPT"]
    if str(attempt) != current:
        print(f"::notice::Attempt {current} did not re-run the Linux x86_64 build; using the native "
              f"handoff that attempt {attempt} built and tested")
    return 0


if __name__ == "__main__":
    sys.exit(main())
