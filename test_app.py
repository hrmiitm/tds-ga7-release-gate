from fastapi.testclient import TestClient

from app import app

client = TestClient(app)


def safe_preview():
    return {
        "target": "preview",
        "event": "pull_request",
        "ref": "refs/heads/feature/demo",
        "workflow": {
            "trigger": "pull_request",
            "permissions": {
                "contents": "read",
                "packages": "write",
                "id-token": "none",
            },
            "testsPassed": True,
            "matrixComplete": True,
            "failFast": False,
            "actions": [
                {"owner": "actions", "name": "checkout", "ref": "v4"},
                {
                    "owner": "thirdparty",
                    "name": "example",
                    "ref": "0123456789abcdef0123456789abcdef01234567",
                },
            ],
        },
        "image": {
            "multiStage": True,
            "runsAsRoot": False,
            "secretMode": "buildkit",
            "criticalVulnerabilities": 0,
            "digestPinned": True,
        },
    }


def test_preview_promote():
    r = client.post("/release-gate", json=safe_preview())
    assert r.status_code == 200
    assert r.json() == {"decision": "promote", "violations": []}


def test_production_promote():
    p = safe_preview()
    p["target"] = "production"
    p["event"] = "push"
    p["ref"] = "refs/heads/main"
    p["workflow"]["trigger"] = "push"
    p["workflow"]["environmentApproval"] = True

    r = client.post("/release-gate", json=p)
    assert r.status_code == 200
    assert r.json() == {"decision": "promote", "violations": []}


def test_all_main_policy_failures_accumulate():
    p = safe_preview()

    p["workflow"]["permissions"]["issues"] = "write"
    p["workflow"]["trigger"] = "pull_request_target"
    p["workflow"]["testsPassed"] = False
    p["workflow"]["matrixComplete"] = False
    p["workflow"]["failFast"] = True
    p["workflow"]["actions"].append(
        {"owner": "docker", "name": "login-action", "ref": "v3"}
    )

    p["image"] = {
        "multiStage": False,
        "runsAsRoot": True,
        "secretMode": "arg",
        "criticalVulnerabilities": 2,
        "digestPinned": False,
    }

    r = client.post("/release-gate", json=p)
    assert r.status_code == 200
    data = r.json()

    assert data["decision"] == "block"
    assert set(data["violations"]) == {
        "EXCESS_PERMISSION",
        "UNSAFE_PR_TRIGGER",
        "TESTS_INCOMPLETE",
        "MUTABLE_ACTION",
        "SINGLE_STAGE_IMAGE",
        "ROOT_RUNTIME",
        "SECRET_IN_LAYER",
        "CRITICAL_CVE",
        "UNPINNED_IMAGE",
    }


def test_production_requires_main_push_and_approval():
    p = safe_preview()
    p["target"] = "production"
    p["event"] = "pull_request"
    p["ref"] = "refs/heads/feature/demo"
    p["workflow"]["environmentApproval"] = False

    r = client.post("/release-gate", json=p)
    data = r.json()

    assert data["decision"] == "block"
    assert "INVALID_PRODUCTION_REF" in data["violations"]
    assert "APPROVAL_REQUIRED" in data["violations"]


def test_extra_permission_is_rejected():
    p = safe_preview()
    p["workflow"]["permissions"]["issues"] = "read"

    r = client.post("/release-gate", json=p)
    assert "EXCESS_PERMISSION" in r.json()["violations"]


def test_third_party_tag_is_rejected():
    p = safe_preview()
    p["workflow"]["actions"] = [
        {"owner": "docker", "name": "login-action", "ref": "v3"}
    ]

    r = client.post("/release-gate", json=p)
    assert "MUTABLE_ACTION" in r.json()["violations"]


def test_actions_owner_version_tag_is_allowed():
    p = safe_preview()
    p["workflow"]["actions"] = [
        {"owner": "actions", "name": "checkout", "ref": "v4"}
    ]

    r = client.post("/release-gate", json=p)
    assert "MUTABLE_ACTION" not in r.json()["violations"]


def test_uppercase_sha_is_rejected():
    p = safe_preview()
    p["workflow"]["actions"] = [
        {
            "owner": "thirdparty",
            "name": "thing",
            "ref": "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
        }
    ]

    r = client.post("/release-gate", json=p)
    assert "MUTABLE_ACTION" in r.json()["violations"]
