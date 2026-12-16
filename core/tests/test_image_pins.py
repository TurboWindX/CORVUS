"""External container images must resolve to the same content on the next build."""

import re
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
PIN = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")


def test_compose_external_images_use_digests():
    for folder in (ROOT, ROOT / "lab/pivot", ROOT / "lab/vpn", ROOT / "vantage/hyperv/guest"):
        for path in folder.glob("compose*.yaml"):
            services = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]
            built = {s["image"] for s in services.values() if s.get("build") and s.get("image")}
            if path == ROOT / "lab/pivot/compose.yaml":
                # selftest.py builds this local image separately from lab/pivot/Dockerfile.
                built.add("th-pivotlab-jump")
            for name, service in services.items():
                image = service.get("image")
                if image and image not in built:
                    assert PIN.fullmatch(image), f"{path.name} / {name} floats at {image}"


def test_core_dockerfile_external_stages_use_digests():
    stages = set()
    for line in (ROOT / "core/Dockerfile").read_text(encoding="utf-8").splitlines():
        words = line.split()
        if not words or words[0].upper() != "FROM":
            continue
        image = next(word for word in words[1:] if not word.startswith("--"))
        if image not in stages and image != "scratch":
            assert PIN.fullmatch(image), f"Unpinned base image in {line}"
        if words[-2].upper() == "AS":
            stages.add(words[-1])
    assert "core" in stages
