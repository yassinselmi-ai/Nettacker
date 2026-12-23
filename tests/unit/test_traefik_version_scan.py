"""Behavioural tests for the traefik_version_scan module.

These tests load the shipped module definition and apply its version detection
regex with ``re.findall``, the same way the HTTP engine does. They cover the
``/api/version`` response of Traefik and responses from unrelated applications
that must not be reported.
"""

import re
from pathlib import Path

import pytest
import yaml

MODULE_PATH = (
    Path(__file__).resolve().parents[2] / "nettacker" / "modules" / "scan" / "traefik_version.yaml"
)


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


@pytest.fixture(scope="module")
def content_regex(step):
    return re.compile(step["response"]["conditions"]["content"]["regex"])


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == "traefik_version_scan"
    assert "traefik" in info["profiles"]
    assert "scan" in info["profiles"]


def test_targets_version_endpoint_on_expected_ports(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert fuzzer["input_format"].endswith("/api/version")
    assert fuzzer["data"]["schema"] == ["http", "https"]
    # 8080 is the port used by Traefik when the API is exposed with api.insecure.
    assert set(fuzzer["data"]["ports"]) == {80, 443, 8080}


def test_requires_http_200_and_matching_content(step):
    response = step["response"]
    assert response["condition_type"] == "and"
    assert response["conditions"]["status_code"]["regex"] == "200"
    assert response["log"] == "response_dependent['content']"


@pytest.mark.parametrize(
    "body, expected",
    [
        # Response captured from the traefik:v3.1 Docker image.
        (
            '{"Version":"3.1.7","Codename":"comte","startDate":"2026-12-23T00:00:32.426639499Z"}',
            "3.1.7",
        ),
        # Same fields, pretty-printed.
        ('{\n  "Version": "3.1.7",\n  "Codename": "comte"\n}', "3.1.7"),
        # Version string with a pre-release suffix.
        ('{"Version":"3.2.0-rc1","Codename":"example"}', "3.2.0-rc1"),
    ],
)
def test_captures_only_the_version(content_regex, body, expected):
    assert re.findall(content_regex, body) == [expected]


@pytest.mark.parametrize(
    "body",
    [
        # Generic version endpoint of another application.
        '{"version":"1.0.0"}',
        # Version without Codename.
        '{"Version":"1.0.0"}',
        '{"Version":"1.0.0","name":"other"}',
        # Codename without Version.
        '{"Codename":"comte"}',
        # Empty values.
        '{"Version":"","Codename":"comte"}',
        '{"Version":"3.1.7","Codename":""}',
        # Both fields present but not adjacent.
        '{"Version":"1.0.0","name":"other","Codename":"example"}',
        # Empty body.
        "",
    ],
)
def test_ignores_unrelated_responses(content_regex, body):
    assert re.findall(content_regex, body) == []
