import re
from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="TDS GA7 Release Gate")

SHA40 = re.compile(r"^[0-9a-f]{40}$")
VERSION_TAG = re.compile(r"^v\d+(?:\.\d+){0,2}$")

REQUIRED_PERMISSIONS = {
    "contents": "read",
    "packages": "write",
    "id-token": "none",
}


class Action(BaseModel):
    owner: str
    name: str
    ref: str


class Workflow(BaseModel):
    trigger: Literal["pull_request", "pull_request_target", "push"]
    permissions: dict[str, str]
    testsPassed: bool
    matrixComplete: bool
    failFast: bool
    actions: list[Action]
    environmentApproval: bool | None = None


class Image(BaseModel):
    multiStage: bool
    runsAsRoot: bool
    secretMode: Literal["none", "buildkit", "arg", "copy"]
    criticalVulnerabilities: int
    digestPinned: bool


class ReleaseRequest(BaseModel):
    target: Literal["preview", "production"]
    event: Literal["pull_request", "push"]
    ref: str
    workflow: Workflow
    image: Image


def is_mutable_action(action: Action) -> bool:
    # A full 40-character lowercase hexadecimal commit SHA is always safe.
    if SHA40.fullmatch(action.ref):
        return False

    # GitHub-owned actions/* may use immutable-looking version tags such as v4.
    if action.owner == "actions" and VERSION_TAG.fullmatch(action.ref):
        return False

    # Every other ref is mutable/invalid for this policy.
    return True


@app.get("/")
def health():
    return {"status": "ok"}


@app.post("/release-gate")
def release_gate(req: ReleaseRequest):
    violations: list[str] = []

    # 1. Exact least-privilege permissions; no extra scopes.
    if req.workflow.permissions != REQUIRED_PERMISSIONS:
        violations.append("EXCESS_PERMISSION")

    # 2. Pull requests must use pull_request, never pull_request_target.
    if req.event == "pull_request" and req.workflow.trigger != "pull_request":
        violations.append("UNSAFE_PR_TRIGGER")

    # 3. Tests must pass, complete matrix must finish, failFast must be false.
    if (
        not req.workflow.testsPassed
        or not req.workflow.matrixComplete
        or req.workflow.failFast
    ):
        violations.append("TESTS_INCOMPLETE")

    # 4. Third-party actions require a full lowercase 40-char commit SHA.
    if any(is_mutable_action(action) for action in req.workflow.actions):
        violations.append("MUTABLE_ACTION")

    # 5. Hardened image requirements.
    if not req.image.multiStage:
        violations.append("SINGLE_STAGE_IMAGE")

    if req.image.runsAsRoot:
        violations.append("ROOT_RUNTIME")

    if req.image.secretMode not in {"none", "buildkit"}:
        violations.append("SECRET_IN_LAYER")

    if req.image.criticalVulnerabilities != 0:
        violations.append("CRITICAL_CVE")

    if not req.image.digestPinned:
        violations.append("UNPINNED_IMAGE")

    # 6. Production-only requirements.
    if req.target == "production":
        if req.event != "push" or req.ref != "refs/heads/main":
            violations.append("INVALID_PRODUCTION_REF")

        if req.workflow.environmentApproval is not True:
            violations.append("APPROVAL_REQUIRED")

    return {
        "decision": "promote" if not violations else "block",
        "violations": violations,
    }
