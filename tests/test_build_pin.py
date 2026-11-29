"""The build script is the pin CI and the Docker image both use."""

from pathlib import Path


def test_build_script_pins_liboqs_0_16_0_commit():
    text = Path("scripts/build-liboqs.sh").read_text(encoding="utf-8")
    assert 'LIBOQS_TAG="0.16.0"' in text
    assert 'LIBOQS_COMMIT="5a1a854b0dc9f2141bdc771c555ee60c37950183"' in text
    assert "KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024" in text


def test_dockerfile_invokes_the_pinned_build_script():
    text = Path("Dockerfile").read_text(encoding="utf-8")
    assert "build-liboqs.sh" in text
    assert "PYOQS_VERSION=0.16.0" in text
