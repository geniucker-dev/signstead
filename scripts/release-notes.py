#!/usr/bin/env python3
"""Generate release notes from the commits reachable from a version tag."""

import argparse
from collections import deque
from html import escape
from pathlib import Path
import re
import subprocess

NUMBER = r"(0|[1-9][0-9]*)"
VERSION = re.compile(rf"v{NUMBER}\.{NUMBER}\.{NUMBER}(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")
CONVENTIONAL = re.compile(r"([a-z]+)(?:\(([^)]+)\))?(!)?:\s+(.+)")
BREAKING = re.compile(r"^[ \t]*BREAKING[ -]CHANGE:[ \t]*([^\n]*)", re.MULTILINE)
SECTIONS = (
    "Breaking Changes",
    "Features",
    "Performance",
    "Bug Fixes",
    "Documentation & Maintenance",
    "Other Changes",
)
SECTION_BY_TYPE = {
    "feat": "Features",
    "perf": "Performance",
    "fix": "Bug Fixes",
    **dict.fromkeys(
        ("build", "chore", "ci", "docs", "refactor", "style", "test"),
        "Documentation & Maintenance",
    ),
}


def git(*args):
    return subprocess.check_output(
        ["git", *args], encoding="utf-8", errors="replace"
    )


def parse_version(tag):
    match = VERSION.fullmatch(tag)
    if match is None:
        return None
    major, minor, patch, prerelease = match.groups()
    if prerelease and any(
        part.isdecimal() and len(part) > 1 and part.startswith("0")
        for part in prerelease.split(".")
    ):
        return None
    return (major, minor, patch), prerelease


def tag_policy(version, prerelease):
    if prerelease:
        return {"floating_tags": "", "latest": "false"}

    higher = []
    # Compare canonical decimal components numerically, including arbitrarily large ones.
    current_key = tuple((len(part), part) for part in version)
    for candidate in git("tag", "--list", "v*").splitlines():
        parsed = parse_version(candidate)
        if parsed is None or parsed[1]:
            continue
        other = parsed[0]
        if tuple((len(part), part) for part in other) > current_key:
            higher.append(other)

    major, minor, _ = version
    floating_tags = []
    if not any(other[:2] == version[:2] for other in higher):
        floating_tags.append(f"{major}.{minor}")
    if major != "0" and not any(other[0] == major for other in higher):
        floating_tags.append(major)
    if not higher:
        floating_tags.append("latest")
    return {"floating_tags": " ".join(floating_tags), "latest": str(not higher).lower()}


def previous_tag(current, prerelease):
    tags = [
        tag
        for tag in git(
            "tag", "--merged", current, "--sort=-version:refname", "--list", "v*"
        ).splitlines()
        if (parsed := parse_version(tag)) and (prerelease or not parsed[1])
    ]
    commits = git(
        "rev-parse", *(f"refs/tags/{tag}^{{commit}}" for tag in tags)
    ).splitlines()
    tags_by_commit = {}
    for tag, commit in zip(tags, commits):
        if commit != current:
            tags_by_commit.setdefault(commit, tag)
    if not tags_by_commit:
        return None

    # Walk all parents by distance, including releases on merged branches.
    parents = {}
    for line in git("rev-list", "--parents", current).splitlines():
        commit, *parent_commits = line.split()
        parents[commit] = parent_commits
    pending = deque(parents[current])
    seen = {current}
    while pending:
        commit = pending.popleft()
        if commit in seen:
            continue
        if commit in tags_by_commit:
            return tags_by_commit[commit]
        seen.add(commit)
        pending.extend(parents[commit])
    return None


def markdown(text):
    return re.sub(r"([\\`*_\[\]~|])", r"\\\1", escape(text, quote=False))


def release_notes(tag, repo, prerelease):
    current = git("rev-parse", f"refs/tags/{tag}^{{commit}}").strip()
    previous = previous_tag(current, prerelease)
    container_image = ("## Container Image", "", f"`geniucker/signstead:{tag[1:]}`", "")
    url = f"https://github.com/{repo}"
    if previous is None:
        return "\n".join((
            "## Highlights",
            "",
            "- Multi-tenant architecture with a dedicated sign-in domain for each project.",
            "- OIDC single sign-on with passwords and passkeys.",
            "- Fine-grained OAuth 2.0 scopes and real-time token introspection for backend APIs and MCP services.",
            "- Single Rust binary backed by PostgreSQL, with containers for Linux amd64 and arm64.",
            "",
            *container_image,
            f"[Commit History]({url}/commits/{tag})",
        )) + "\n"

    revision = f"refs/tags/{previous}..{current}"
    log = git("log", "--no-merges", "-z", "--format=%h%x00%s%x00%b", revision)
    fields = iter(log.removesuffix("\0").split("\0") if log else ())
    groups = {section: [] for section in SECTIONS}
    for sha, subject, body in zip(fields, fields, fields):
        match = CONVENTIONAL.fullmatch(subject)
        kind, scope, breaking, description = (
            match.groups() if match else (None, None, None, subject)
        )
        footer = BREAKING.search(body)
        if breaking or footer:
            section = "Breaking Changes"
        else:
            section = SECTION_BY_TYPE.get(kind, "Other Changes")
        entry = markdown(description or "Untitled commit")
        if scope:
            entry = f"**{markdown(scope)}**: {entry}"
        if footer and (detail := footer.group(1).strip()) and detail != description:
            entry += f" — {markdown(detail)}"
        groups[section].append(f"- {entry} (`{sha}`)")

    lines = []
    for section, entries in groups.items():
        if entries:
            lines.extend((f"## {section}", "", *entries, ""))

    lines.extend(container_image)
    lines.append(f"[Full Changelog]({url}/compare/{previous}...{tag})")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--repo", help="GitHub repository in OWNER/REPO format")
    parser.add_argument("--out", type=Path, help="Path for the generated Markdown")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--validate-only", action="store_true", help="Only validate the tag")
    mode.add_argument("--tag-policy", action="store_true", help="Print image tags and Latest policy")
    args = parser.parse_args()
    parsed = parse_version(args.tag)
    if parsed is None:
        parser.error(
            f"invalid version tag: {args.tag!r}. "
            "Expected vMAJOR.MINOR.PATCH with an optional SemVer prerelease "
            "suffix. +build metadata is not supported."
        )

    version, suffix = parsed
    prerelease = suffix is not None
    outputs = {"prerelease": str(prerelease).lower()}
    try:
        if args.tag_policy:
            outputs.update(tag_policy(version, prerelease))
        elif not args.validate_only:
            if not args.repo or not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", args.repo):
                parser.error("--repo must be a GitHub repository in OWNER/REPO format")
            if args.out is None:
                parser.error("--out is required to generate release notes")
            notes = release_notes(args.tag, args.repo, prerelease)
            args.out.write_text(notes, encoding="utf-8")
    except (subprocess.CalledProcessError, OSError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")

    for key, value in outputs.items():
        print(f"{key}={value}")


if __name__ == "__main__":
    main()
