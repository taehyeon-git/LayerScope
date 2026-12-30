"""Check inventory accuracy after separate official CycloneDX schema validation.

This gate compares a requirements-based CycloneDX 1.6 BOM with exact runtime
pins. It does not replace JSON Schema validation or claim that requirements
mode reconstructs a complete dependency graph.
"""

import argparse
from importlib import metadata
import json
from pathlib import Path
import sys

from packageurl import PackageURL
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidName, canonicalize_name


class ValidationError(ValueError):
    """The BOM or declared runtime inventory is inconsistent."""


def _package_name(value, context):
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{context}: package name must be a non-empty string")
    try:
        return canonicalize_name(value, validate=True)
    except InvalidName as error:
        raise ValidationError(f"{context}: invalid Python package name") from error


def _without_comment(line):
    quote = None
    for index, character in enumerate(line):
        if character in ("'", '"'):
            if quote is None:
                quote = character
            elif quote == character:
                quote = None
        elif character == "#" and quote is None and (index == 0 or line[index - 1].isspace()):
            return line[:index].strip()
    return line.strip()


def read_pins(path):
    """Read exact active base-package pins and reject ambiguous input forms."""
    pins = {}
    for number, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = _without_comment(raw)
        if not line:
            continue
        context = f"requirements line {number}"
        if line.startswith("-"):
            raise ValidationError(f"{context}: requirement options and includes are not supported")
        try:
            requirement = Requirement(line)
        except InvalidRequirement as error:
            raise ValidationError(f"{context}: invalid package requirement") from error
        if requirement.url is not None or requirement.extras:
            raise ValidationError(f"{context}: URLs and extras are not supported in the runtime lock")
        specifiers = list(requirement.specifier)
        if len(specifiers) != 1 or specifiers[0].operator != "==" or "*" in specifiers[0].version:
            raise ValidationError(f"{context}: every package must have one exact == version")
        if requirement.marker is not None and not requirement.marker.evaluate({"extra": ""}):
            continue
        name = _package_name(requirement.name, context)
        if name in pins:
            raise ValidationError(f"{context}: duplicate active pin for {name}")
        pins[name] = specifiers[0].version
    if not pins:
        raise ValidationError("requirements contains no active exact pins")
    return pins


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("SBOM JSON contains a duplicate object key")
        result[key] = value
    return result


def _validate_references(document, references):
    root_component = document.get("metadata", {}).get("component")
    if root_component is not None:
        if not isinstance(root_component, dict):
            raise ValidationError("metadata.component must be an object")
        if root_component.get("type") != "application":
            raise ValidationError("metadata.component may describe only the application, not another inventory library")
        if "purl" in root_component:
            raise ValidationError("metadata.component purl is not allowed in this flat runtime inventory")
        if root_component.get("components"):
            raise ValidationError("nested components are not supported by this flat runtime inventory")
        if "bom-ref" in root_component:
            reference = root_component["bom-ref"]
            if not isinstance(reference, str) or not reference or reference in references:
                raise ValidationError("metadata.component has an invalid or duplicate bom-ref")
            references.add(reference)
    dependencies = document.get("dependencies", [])
    if not isinstance(dependencies, list):
        raise ValidationError("dependencies must be an array when present")
    graph_nodes = set()
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            raise ValidationError("each dependency graph entry must be an object")
        reference = dependency.get("ref")
        if not isinstance(reference, str) or reference not in references:
            raise ValidationError("dependency graph contains an unknown ref")
        if reference in graph_nodes:
            raise ValidationError("dependency graph contains a duplicate ref")
        graph_nodes.add(reference)
        for field in ("dependsOn", "provides"):
            targets = dependency.get(field, [])
            if not isinstance(targets, list):
                raise ValidationError(f"dependency {field} must be an array")
            seen = set()
            for target in targets:
                if not isinstance(target, str) or target not in references:
                    raise ValidationError(f"dependency graph contains an unknown {field} ref")
                if target in seen:
                    raise ValidationError(f"dependency graph contains a duplicate {field} ref")
                seen.add(target)


def validate_document(document, pins):
    """Require exactly one correctly identified library for every active pin."""
    if not isinstance(document, dict):
        raise ValidationError("SBOM JSON must be an object")
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
        raise ValidationError("expected a CycloneDX 1.6 JSON document")
    if not isinstance(document.get("metadata", {}), dict):
        raise ValidationError("metadata must be an object when present")
    components = document.get("components")
    if not isinstance(components, list):
        raise ValidationError("components must be an array")
    inventory = {}
    references = set()
    for component in components:
        if not isinstance(component, dict) or component.get("type") != "library":
            raise ValidationError("every inventory component must be a library object")
        if component.get("components"):
            raise ValidationError("nested components are not supported by this flat runtime inventory")
        name = _package_name(component.get("name"), "component")
        if name in inventory:
            raise ValidationError(f"duplicate component for {name}")
        version = component.get("version")
        if not isinstance(version, str) or not version:
            raise ValidationError(f"component {name} has no exact version")
        reference = component.get("bom-ref")
        if not isinstance(reference, str) or not reference or reference in references:
            raise ValidationError(f"component {name} has an invalid or duplicate bom-ref")
        references.add(reference)
        purl_text = component.get("purl")
        if not isinstance(purl_text, str):
            raise ValidationError(f"component {name} has no PyPI purl")
        try:
            purl = PackageURL.from_string(purl_text)
        except ValueError as error:
            raise ValidationError(f"component {name} has an invalid purl") from error
        if purl.type != "pypi" or purl.namespace or purl.subpath:
            raise ValidationError(f"component {name} must identify a complete PyPI package")
        if _package_name(purl.name, "purl") != name or purl.version != version:
            raise ValidationError(f"component {name} has inconsistent purl name/version")
        inventory[name] = {"version": version, "purl": purl_text, "bom-ref": reference}
    missing = sorted(pins.keys() - inventory.keys())
    unexpected = sorted(inventory.keys() - pins.keys())
    if missing or unexpected:
        raise ValidationError(f"inventory mismatch: missing={missing}; unexpected={unexpected}")
    for name, expected in pins.items():
        if inventory[name]["version"] != expected:
            raise ValidationError(f"version mismatch for {name}: expected {expected}, found {inventory[name]['version']}")
    _validate_references(document, references)
    return inventory


def check_installed(pins):
    """Confirm pins match installed metadata and cover active base dependencies."""
    for name, expected in pins.items():
        try:
            installed = metadata.version(name)
        except metadata.PackageNotFoundError as error:
            raise ValidationError(f"runtime package {name} is not installed") from error
        if installed != expected:
            raise ValidationError(f"installed version mismatch for {name}: expected {expected}, found {installed}")
    checked = 0
    for name in pins:
        for text in metadata.requires(name) or []:
            try:
                requirement = Requirement(text)
            except InvalidRequirement as error:
                raise ValidationError(f"installed metadata for {name} contains an invalid requirement") from error
            if requirement.marker is not None and not requirement.marker.evaluate({"extra": ""}):
                continue
            if requirement.url is not None or requirement.extras:
                raise ValidationError(f"installed metadata for {name} needs URL/extra resolution beyond this base lock")
            dependency = _package_name(requirement.name, "installed dependency")
            if dependency not in pins:
                raise ValidationError(f"missing transitive pin: {name} requires {dependency}")
            if not requirement.specifier.contains(pins[dependency], prereleases=True):
                raise ValidationError(f"incompatible transitive pin: {name} requires {requirement.name}{requirement.specifier}")
            checked += 1
    return {"installed_runtime_packages_checked": len(pins), "active_dependency_requirements_checked": checked}


def validate_sbom(requirements_path, sbom_path, *, installed=False):
    pins = read_pins(requirements_path)
    try:
        document = json.loads(Path(sbom_path).read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except json.JSONDecodeError as error:
        raise ValidationError("SBOM is not valid JSON") from error
    inventory = validate_document(document, pins)
    installed_result = check_installed(pins) if installed else {}
    return {
        "valid": True,
        "validation_scope": "inventory accuracy; official CycloneDX schema validation is a separate gate",
        "bom_format": "CycloneDX", "spec_version": "1.6",
        "requirements_count": len(pins), "component_count": len(inventory),
        "installed_check_requested": installed,
        "components": [{"name": name, **inventory[name]} for name in sorted(inventory)],
        **installed_result,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requirements", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--check-installed", action="store_true")
    args = parser.parse_args(argv)
    try:
        summary = validate_sbom(args.requirements, args.sbom, installed=args.check_installed)
        exit_code = 0
    except (ValidationError, OSError) as error:
        summary = {"valid": False, "errors": [str(error)], "installed_check_requested": args.check_installed}
        exit_code = 1
    try:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
        args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    except OSError as error:
        print(f"FAIL: cannot write SBOM validation summary: {error}", file=sys.stderr)
        return 1
    if exit_code:
        print("FAIL: " + "; ".join(summary["errors"]), file=sys.stderr)
    else:
        suffix = "; installed runtime closure verified" if args.check_installed else ""
        print(f"PASS: SBOM inventory matches {summary['component_count']} exact runtime pins{suffix}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
