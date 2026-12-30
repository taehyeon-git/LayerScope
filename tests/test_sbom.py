"""Exercise successful inventory verification and realistic SBOM failure cases."""

from copy import deepcopy
import json

import pytest

from scripts import validate_sbom as validator


@pytest.fixture
def sample(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "# Runtime lock\nDemo_Root==1.2.0  # direct\nchild-lib==2.0.0\n"
        'inactive==9.0; python_version < "1"\n', encoding="utf-8",
    )
    document = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "LayerScope", "bom-ref": "application"}},
        "components": [
            {"type": "library", "name": "Demo.Root", "version": "1.2.0", "bom-ref": "requirements-L2",
             "purl": "pkg:pypi/demo-root@1.2.0"},
            {"type": "library", "name": "child-lib", "version": "2.0.0", "bom-ref": "requirements-L3",
             "purl": "pkg:pypi/child-lib@2.0.0"},
        ],
        "dependencies": [
            {"ref": "application", "dependsOn": ["requirements-L2"]},
            {"ref": "requirements-L2", "dependsOn": ["requirements-L3"]},
        ],
    }
    bom = tmp_path / "sbom.cdx.json"

    def write():
        bom.write_text(json.dumps(document), encoding="utf-8")

    write()
    return requirements, bom, document, write


def test_exact_inventory_accepts_normalized_names_comments_and_inactive_markers(sample):
    requirements, bom, _document, _write = sample
    result = validator.validate_sbom(requirements, bom)

    assert result["valid"] is True
    assert result["component_count"] == result["requirements_count"] == 2
    assert [component["name"] for component in result["components"]] == ["child-lib", "demo-root"]


def test_missing_component_fails_and_cli_records_the_reason(sample, tmp_path, capsys):
    requirements, bom, document, write = sample
    document["components"].pop()
    write()
    output = tmp_path / "reports" / "validation.json"

    exit_code = validator.main(["--requirements", str(requirements), "--sbom", str(bom), "--summary", str(output)])

    assert exit_code == 1
    summary = json.loads(output.read_text())
    assert summary["valid"] is False
    assert "missing=['child-lib']" in summary["errors"][0]
    assert "FAIL:" in capsys.readouterr().err


def test_unexpected_development_component_is_rejected(sample):
    requirements, bom, document, write = sample
    document["components"].append({
        "type": "library", "name": "pytest", "version": "9.2.0", "bom-ref": "development-tool",
        "purl": "pkg:pypi/pytest@9.2.0",
    })
    write()
    with pytest.raises(validator.ValidationError, match="unexpected=\\['pytest'\\]"):
        validator.validate_sbom(requirements, bom)


def test_incorrect_version_is_rejected_even_when_the_purl_agrees(sample):
    requirements, bom, document, write = sample
    document["components"][0].update(version="1.1.0", purl="pkg:pypi/demo-root@1.1.0")
    write()
    with pytest.raises(validator.ValidationError, match="version mismatch for demo-root"):
        validator.validate_sbom(requirements, bom)


def test_nested_component_cannot_hide_an_unexpected_package(sample):
    requirements, bom, document, write = sample
    unexpected = {
        "type": "library", "name": "pytest", "version": "9.2.0", "bom-ref": "nested-tool",
        "purl": "pkg:pypi/pytest@9.2.0",
    }
    for container in (document["components"][0], document["metadata"]["component"]):
        container["components"] = [unexpected]
        write()
        with pytest.raises(validator.ValidationError, match="nested components"):
            validator.validate_sbom(requirements, bom)
        del container["components"]


def test_metadata_root_cannot_add_an_unchecked_library(sample):
    requirements, bom, document, write = sample
    document["metadata"]["component"] = {
        "type": "library", "name": "pytest", "version": "9.2.0", "bom-ref": "hidden",
        "purl": "pkg:pypi/pytest@9.2.0",
    }
    write()
    with pytest.raises(validator.ValidationError, match="only the application"):
        validator.validate_sbom(requirements, bom)


def test_application_root_cannot_hide_a_pypi_package_url(sample):
    requirements, bom, document, write = sample
    document["metadata"]["component"].update(
        name="pytest", version="9.2.0", purl="pkg:pypi/pytest@9.2.0",
    )
    write()
    with pytest.raises(validator.ValidationError, match="metadata.component purl is not allowed"):
        validator.validate_sbom(requirements, bom)


def test_duplicate_normalized_package_is_rejected(sample):
    requirements, bom, document, write = sample
    duplicate = deepcopy(document["components"][0])
    duplicate.update(name="DEMO_ROOT", **{"bom-ref": "duplicate"})
    document["components"].append(duplicate)
    write()
    with pytest.raises(validator.ValidationError, match="duplicate component for demo-root"):
        validator.validate_sbom(requirements, bom)


def test_duplicate_bom_reference_is_rejected(sample):
    requirements, bom, document, write = sample
    document["components"][1]["bom-ref"] = document["components"][0]["bom-ref"]
    write()
    with pytest.raises(validator.ValidationError, match="duplicate bom-ref"):
        validator.validate_sbom(requirements, bom)


def test_non_pypi_package_url_is_rejected(sample):
    requirements, bom, document, write = sample
    document["components"][0]["purl"] = "pkg:npm/demo-root@1.2.0"
    write()
    with pytest.raises(validator.ValidationError, match="complete PyPI package"):
        validator.validate_sbom(requirements, bom)


def test_package_url_version_must_match_the_component(sample):
    requirements, bom, document, write = sample
    document["components"][0]["purl"] = "pkg:pypi/demo-root@1.1.0"
    write()
    with pytest.raises(validator.ValidationError, match="inconsistent purl name/version"):
        validator.validate_sbom(requirements, bom)


def test_unpinned_requirement_is_rejected(sample):
    requirements, bom, _document, _write = sample
    requirements.write_text("demo-root>=1.2\nchild-lib==2.0.0\n")
    with pytest.raises(validator.ValidationError, match="one exact == version"):
        validator.validate_sbom(requirements, bom)


def test_requirement_include_cannot_hide_an_unchecked_inventory(sample):
    requirements, bom, _document, _write = sample
    requirements.write_text("-r unexamined.txt\n")
    with pytest.raises(validator.ValidationError, match="options and includes"):
        validator.validate_sbom(requirements, bom)


def test_direct_requirement_url_is_rejected(sample):
    requirements, bom, _document, _write = sample
    requirements.write_text("demo-root @ https://example.test/demo.whl\n")
    with pytest.raises(validator.ValidationError, match="URLs and extras"):
        validator.validate_sbom(requirements, bom)


def test_dependency_graph_cannot_reference_an_unknown_component(sample):
    requirements, bom, document, write = sample
    document["dependencies"][0]["dependsOn"].append("unknown-package")
    write()
    with pytest.raises(validator.ValidationError, match="unknown dependsOn ref"):
        validator.validate_sbom(requirements, bom)


def stub_installed(monkeypatch, dependencies):
    versions = {"demo-root": "1.2.0", "child-lib": "2.0.0", "development-only": "99.0"}
    monkeypatch.setattr(validator.metadata, "version", versions.__getitem__)
    monkeypatch.setattr(validator.metadata, "requires", lambda name: dependencies.get(name))


def test_installed_check_covers_active_runtime_closure_without_development_tools(sample, monkeypatch):
    requirements, bom, _document, _write = sample
    stub_installed(monkeypatch, {"demo-root": [
        "child_lib>=2,<3", 'optional-tool>=1; extra == "optional"', 'legacy>=1; python_version < "1"',
    ]})

    result = validator.validate_sbom(requirements, bom, installed=True)

    assert result["installed_runtime_packages_checked"] == 2
    assert result["active_dependency_requirements_checked"] == 1
    assert "development-only" not in [component["name"] for component in result["components"]]


def test_missing_transitive_pin_is_rejected(sample, monkeypatch):
    requirements, bom, _document, _write = sample
    stub_installed(monkeypatch, {"demo-root": ["unlocked-runtime>=1"]})
    with pytest.raises(validator.ValidationError, match="missing transitive pin"):
        validator.validate_sbom(requirements, bom, installed=True)


def test_incompatible_transitive_version_is_rejected(sample, monkeypatch):
    requirements, bom, _document, _write = sample
    stub_installed(monkeypatch, {"demo-root": ["child-lib>=3"]})
    with pytest.raises(validator.ValidationError, match="incompatible transitive pin"):
        validator.validate_sbom(requirements, bom, installed=True)
