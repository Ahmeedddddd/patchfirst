"""Leest een bestand met packages: requirements.txt, package.json of package-lock.json."""

import json
import re
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

MAX_PACKAGES = 300
NPM_NAME = re.compile(r"^(@[a-z0-9~_.-]+/)?[a-z0-9~_.-]+$", re.I)
NPM_VERSION = re.compile(r"^(\^|~|>=|=|v)?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[\w.-]+)?$")


class ManifestError(ValueError):
    """Het bestand is niet leesbaar of heeft een onbekend formaat."""


@dataclass(frozen=True)
class Package:
    ecosystem: str  # "PyPI" of "npm", zoals OSV het schrijft
    name: str
    version: str
    exact: bool = True  # False: de laagste versie van een bereik zoals ^4.17.0
    direct: bool = True  # False: komt mee via een andere package


def parse(text: str) -> tuple[str, list[Package], list[dict]]:
    """Geeft het soort bestand, de packages en wat we moesten overslaan."""
    if text.lstrip("\ufeff \t\r\n").startswith("{"):
        try:
            data = json.loads(text.lstrip("\ufeff"))
        except (ValueError, RecursionError):
            raise ManifestError("The file looks like JSON, but it is not valid.")
        if "lockfileVersion" in data:
            kind, (found, skipped) = "package-lock.json", _lockfile(data)
        else:
            kind, (found, skipped) = "package.json", _package_json(data)
    else:
        kind, (found, skipped) = "requirements.txt", _requirements(text)

    found = list(dict.fromkeys(found))  # dubbels weg, volgorde blijft
    if not found and not skipped:
        raise ManifestError("No packages found. Send a requirements.txt, package.json or package-lock.json.")
    if len(found) > MAX_PACKAGES:
        raise ManifestError(f"Too many packages ({len(found)}). The maximum is {MAX_PACKAGES}.")
    return kind, found, skipped[:50]


def _requirements(text: str) -> tuple[list[Package], list[dict]]:
    found, skipped = [], []
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        line = re.split(r"\s--", line)[0].strip()  # --hash=... hoort niet bij de versie
        if not line or line.startswith("-"):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            skipped.append({"package": line[:80], "reason": "unreadable line"})
            continue
        exact = [s.version for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
        lowest = [s.version for s in req.specifier if s.operator in (">=", "~=")]
        if req.url or not (exact or lowest):
            skipped.append({"package": req.name, "reason": "no version"})
            continue
        found.append(Package("PyPI", canonicalize_name(req.name), (exact or lowest)[0], exact=bool(exact)))
    return found, skipped


def _package_json(data: dict) -> tuple[list[Package], list[dict]]:
    found, skipped = [], []
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        items = data.get(group) or {}
        if not isinstance(items, dict):
            raise ManifestError(f'"{group}" must be an object.')
        for name, wanted in items.items():
            match = NPM_VERSION.match(str(wanted).strip())
            if match and NPM_NAME.match(name):
                found.append(Package("npm", name, match[2], exact=match[1] in (None, "=", "v")))
            else:
                skipped.append({"package": name[:80], "reason": "no version"})
    return found, skipped


def _lockfile(data: dict) -> tuple[list[Package], list[dict]]:
    found = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 en 3
        root = packages.get("") or {}
        direct = {n for g in ("dependencies", "devDependencies", "optionalDependencies") for n in (root.get(g) or {})}
        for path, info in packages.items():
            if "node_modules/" not in path or not isinstance(info, dict) or info.get("link"):
                continue
            name = info.get("name") or path.split("node_modules/")[-1]
            top_level = path == f"node_modules/{name}"
            if NPM_NAME.match(name) and NPM_VERSION.match(str(info.get("version", ""))):
                found.append(Package("npm", name, info["version"], direct=top_level and name in direct))
    else:  # lockfileVersion 1: een boom, en directe packages staan er niet in aangeduid
        todo = [data.get("dependencies") or {}]
        while todo:
            for name, info in todo.pop().items():
                if not isinstance(info, dict):
                    continue
                if NPM_NAME.match(name) and NPM_VERSION.match(str(info.get("version", ""))):
                    found.append(Package("npm", name, info["version"], direct=False))
                if isinstance(info.get("dependencies"), dict):
                    todo.append(info["dependencies"])
    return found, []
