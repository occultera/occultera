"""Helm chart metadata stays in step with the release (Artifact Hub reads it)."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(__file__))


def test_artifacthub_image_follows_app_version():
    s = open(os.path.join(ROOT, "deploy/helm/occultera/Chart.yaml"), encoding="utf-8").read()
    app = re.search(r'^appVersion: "([^"]+)"', s, re.M).group(1)
    assert f"ghcr.io/occultera/occultera:{app}" in s
    assert os.path.isfile(os.path.join(ROOT, "deploy/helm/artifacthub-repo.yml"))
