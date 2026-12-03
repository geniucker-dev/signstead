#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git init -q --initial-branch=main "$work"
cd "$work"
git config user.name 'Release Notes Test'
git config user.email 'release-notes@example.test'
git config commit.gpgsign false
git config tag.gpgsign false

commit() {
  git -c core.hooksPath=/dev/null commit --quiet --allow-empty "$@"
}

notes() {
  python3 "$root/scripts/release-notes.py" --tag "$1" --repo example/signstead --out "$2"
}

contains() {
  if ! grep -qF -- "$2" "$1"; then
    printf 'Missing %s in %s\n' "$2" "$1" >&2
    cat "$1" >&2
    exit 1
  fi
}

excludes() {
  if grep -qF -- "$2" "$1"; then
    printf 'Unexpected %s in %s\n' "$2" "$1" >&2
    exit 1
  fi
}

section_has() {
  local section=$2
  awk -v section="## $section" '
    /^## / { in_section = ($0 == section) }
    in_section { print }
  ' "$1" > section.md
  contains section.md "$3"
}

commit -m 'Initial project files'
commit -m 'feat(setup): add initialization'
git tag v0.1.0
[[ $(notes v0.1.0 first.md) == 'prerelease=false' ]]
diff -u - first.md <<'EXPECTED'
## Highlights

- Multi-tenant architecture with a dedicated sign-in domain for each project.
- OIDC single sign-on with passwords and passkeys.
- Fine-grained OAuth 2.0 scopes and real-time token introspection for backend APIs and MCP services.
- Single Rust binary backed by PostgreSQL, with containers for Linux amd64 and arm64.

## Container Image

`geniucker/signstead:0.1.0`

[Commit History](https://github.com/example/signstead/commits/v0.1.0)
EXPECTED

git switch -qc unmerged
commit -m 'feat: unmerged version'
git tag v9.0.0
git switch -q main
commit -m 'fix: correct startup'
git tag v0.2.0-rc.1
commit -m 'perf(index): speed up lookups'
commit -m 'docs: explain deployment'
commit -m 'feat(api)!: remove the legacy endpoint'
commit -m 'refactor(config): update the configuration' -m 'BREAKING CHANGE: rename the configuration variable'
commit -m 'fix: keep $(touch UNEXPECTED) [text] <b>literal</b>'
git switch -qc merged
commit -m 'feat: add the merged change'
git switch -q main
git -c core.hooksPath=/dev/null merge -q --no-ff merged -m 'Merge fixture branch'
git tag -a v0.2.0 -m 'Version 0.2.0'
git tag v0.2.1
[[ $(notes v0.2.0 next.md) == 'prerelease=false' ]]
section_has next.md 'Bug Fixes' 'correct startup'
section_has next.md 'Bug Fixes' 'keep $(touch UNEXPECTED) \[text\] &lt;b&gt;literal&lt;/b&gt;'
section_has next.md 'Performance' '**index**: speed up lookups'
section_has next.md 'Documentation & Maintenance' 'explain deployment'
section_has next.md 'Breaking Changes' '**api**: remove the legacy endpoint'
section_has next.md 'Breaking Changes' 'rename the configuration variable'
section_has next.md 'Features' 'add the merged change'
contains next.md 'https://github.com/example/signstead/compare/v0.1.0...v0.2.0'
excludes next.md 'Initial project files'
excludes next.md 'unmerged version'
excludes next.md 'Merge fixture branch'
test ! -e UNEXPECTED

git tag -d v0.2.1 >/dev/null
commit -m 'feat: begin the prerelease'
git tag v0.3.0-beta.1
commit -m 'fix: refine the prerelease'
git tag v0.3.0-rc.1
[[ $(notes v0.3.0-rc.1 prerelease.md) == 'prerelease=true' ]]
section_has prerelease.md 'Bug Fixes' 'refine the prerelease'
section_has prerelease.md 'Container Image' '`geniucker/signstead:0.3.0-rc.1`'
contains prerelease.md 'https://github.com/example/signstead/compare/v0.3.0-beta.1...v0.3.0-rc.1'
excludes prerelease.md 'begin the prerelease'

notes v0.2.0 rerun.md >/dev/null
cmp next.md rerun.md

git tag v01.2.3
for invalid in v01.2.3 v1.02.3 v1.2.03 v1.2 v1.2.3- v1.2.3-01 v1.2.3-rc..1 v1.2.3+build.1 1.2.3 v1.2.٣; do
  if notes "$invalid" invalid.md > rejected.log 2>&1; then
    printf 'Expected %s to be rejected\n' "$invalid" >&2
    exit 1
  fi
  contains rejected.log 'invalid version tag'
  if python3 "$root/scripts/release-notes.py" --tag "$invalid" --validate-only > rejected.log 2>&1; then
    printf 'Expected fast validation to reject %s\n' "$invalid" >&2
    exit 1
  fi
  contains rejected.log '+build metadata is not supported'
  test ! -e invalid.md
done

[[ $(python3 "$root/scripts/release-notes.py" --tag v1.2.3 --validate-only) == 'prerelease=false' ]]
[[ $(python3 "$root/scripts/release-notes.py" --tag v1.2.3-rc.1 --validate-only) == 'prerelease=true' ]]

for tag in v0.1.2 v1.1.0 v1.1.2 v1.9.0 v1.10.0 v99.0.0-rc.1 v99.0.0+build.1; do
  git tag "$tag"
done
[[ $(python3 "$root/scripts/release-notes.py" --tag v1.2.3-0.01alpha.rc-1 --validate-only) == 'prerelease=true' ]]

ln -s "$root/scripts" scripts
cat > gh <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == release && $3 == "$GITHUB_REF_NAME" ]]
case $2 in
  view) test -e published ;;
  create|edit)
    printf '%s\n' "$@" > gh-args
    while [[ $1 != --notes-file ]]; do shift; done
    grep -Fq '## Container Image' "$2"
    touch published
    ;;
  *) exit 1 ;;
esac
STUB
cat > docker <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == buildx && $2 == imagetools && $3 == create ]]
printf '%s\n' "$@" >> "$PROMOTION_LOG"
STUB
chmod +x gh docker

python3 - "$root/.github/workflows/docker-publish.yml" <<'PY'
import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys

try:
    import yaml
except ModuleNotFoundError:
    # The GitHub-hosted Ubuntu image also ships yq v4.
    workflow = json.loads(subprocess.check_output(["yq", "-o=json", ".", sys.argv[1]]))
else:
    workflow = yaml.safe_load(Path(sys.argv[1]).read_text())

assert workflow["on"] == {
    "push": {"branches": ["main"], "tags": ["v*"]},
    "pull_request": {"branches": ["main"]},
    "workflow_dispatch": None,
}
verify, docker, release = [workflow["jobs"][name] for name in ("verify", "docker", "release")]
assert docker["needs"] == "verify"
assert release["needs"] == ["verify", "docker"]
assert release["concurrency"] == {
    "group": "signstead-release-publish",
    "cancel-in-progress": False,
    "queue": "max",
}
validate = verify["steps"][1]
assert "--validate-only" in validate["run"]
docker_steps = docker["steps"]
docker_policy = next(step for step in docker_steps if step.get("id") == "version")
branch_step = next(step for step in docker_steps if step.get("id") == "branch")
release_policy = next(step for step in release["steps"] if step.get("id") == "version")
build = next(step for step in docker_steps if step.get("uses", "").startswith("docker/build-push-action@"))
metadata_step = next(step for step in docker_steps if step.get("id") == "metadata")
cred_check = next(step for step in docker_steps if step.get("name") == "Check Docker Hub credentials")
docker_login = next(step for step in docker_steps if step.get("uses") == "docker/login-action@v3")
assert docker_steps[0]["uses"] == "actions/checkout@v4"
assert docker_steps.index(docker_policy) < docker_steps.index(metadata_step)
assert docker_steps.index(branch_step) < docker_steps.index(metadata_step)
for step in (cred_check, docker_login, build):
    assert docker_steps.index(metadata_step) < docker_steps.index(step)
metadata = metadata_step["with"]
checkout, refresh, _, login, promote, publish = release["steps"]
assert metadata["flavor"] == "latest=false"
assert "type=sha" not in metadata["tags"], "Docker metadata must not generate per-commit SHA tags"
assert "fetch-depth" not in docker_steps[0].get("with", {})
assert checkout["with"] == {"ref": "${{ github.sha }}", "fetch-depth": 0}
assert docker["outputs"] == {
    "image_name": metadata["images"],
    "digest": "${{ steps." + build["id"] + ".outputs.digest }}",
}
assert login["uses"] == "docker/login-action@v3"
assert promote["env"]["IMAGE_DIGEST"] == "${{ needs.docker.outputs.digest }}"
assert promote["env"]["IMAGE_NAME"] == "${{ needs.docker.outputs.image_name }}"
assert "${{" not in promote["run"]
fixture = Path.cwd()


class CaseInsensitiveComparisons(ast.NodeTransformer):
    def visit_Compare(self, node):
        self.generic_visit(node)
        if all(isinstance(operator, (ast.Eq, ast.NotEq)) for operator in node.ops):
            node.left = self.fold(node.left)
            node.comparators = [self.fold(operand) for operand in node.comparators]
        return node

    @staticmethod
    def fold(operand):
        return ast.Call(func=ast.Name(id="fold_case", ctx=ast.Load()), args=[operand], keywords=[])


def fold_case(value):
    return value.casefold() if isinstance(value, str) else value


def evaluate(expression, context):
    expression = expression.strip().removeprefix("${{").removesuffix("}}").strip()
    expression = re.sub(
        r"(github\.[a-z_]+|steps\.(?:version|branch|metadata)\.outputs\.[a-z_]+|needs\.docker\.outputs\.[a-z_]+)",
        lambda match: repr(context.get(match[0], "")),
        expression.replace("&&", " and ").replace("||", " or "),
    )
    tree = CaseInsensitiveComparisons().visit(ast.parse(expression, mode="eval"))
    return eval(compile(ast.fix_missing_locations(tree), "<workflow expression>", "eval"), {"__builtins__": {}}, {
        "fold_case": fold_case,
        "startsWith": lambda value, prefix: value.casefold().startswith(prefix.casefold()),
    })


assert evaluate("'Main' == 'main'", {}) is True
assert evaluate("'Main' != 'main'", {}) is False
assert evaluate("startsWith('refs/tags/V1.2.3', 'refs/tags/v')", {}) is True


def step_env(tag, cwd=fixture):
    return dict(
        os.environ, PATH=f"{fixture}:{os.environ['PATH']}", RUNNER_TEMP=str(cwd),
        GITHUB_REF_NAME=tag, GITHUB_REPOSITORY="example/signstead",
        GITHUB_OUTPUT=str(cwd / "actions-output"),
        PROMOTION_LOG=str(fixture / "promotions"),
    )


def run_step(step, env, cwd=fixture):
    subprocess.run(["bash", "-e", "-c", step["run"]], env=env, cwd=cwd, check=True, stdout=subprocess.PIPE)


def policy(step, env, cwd=fixture):
    output = Path(env["GITHUB_OUTPUT"])
    output.write_text("")
    run_step(step, env, cwd)
    return dict(line.split("=", 1) for line in output.read_text().splitlines())


def image_tags(context):
    tags = []
    for rule in metadata["tags"].splitlines():
        fields = dict(field.split("=", 1) for field in rule.split(","))
        if "enable" in fields and not evaluate(fields["enable"], context):
            continue
        if fields["type"] == "raw":
            value = fields["value"]
            tags.append(evaluate(value, context) if value.startswith("${{") else value)
        elif fields["type"] == "ref" and fields["event"] == "pr":
            if context["github.event_name"] == "pull_request":
                tags.append("pr")
    return tags


for event, ref, ref_type, expect_tag, expect_push, expect_release in (
    ("push", "refs/heads/main", "branch", False, True, False),
    ("push", "refs/tags/v0.1.0", "tag", True, True, True),
    ("workflow_dispatch", "refs/heads/main", "branch", False, True, False),
    ("workflow_dispatch", "refs/heads/Main", "branch", False, False, False),
    ("workflow_dispatch", "refs/tags/v0.1.0", "tag", True, True, True),
    ("workflow_dispatch", "refs/tags/other", "tag", False, False, False),
    ("workflow_dispatch", "refs/heads/feature", "branch", False, False, False),
    ("pull_request", "refs/pull/42/merge", "branch", False, False, False),
):
    context = {"github.event_name": event, "github.ref": ref, "github.ref_type": ref_type}
    assert bool(evaluate(validate["if"], context)) == expect_tag
    assert bool(evaluate(docker_policy["if"], context)) == expect_tag
    assert bool(evaluate(release["if"], context)) == expect_release
    if expect_tag:
        outputs = policy(docker_policy, step_env(ref.rsplit("/", 1)[1]))
        context.update({f"steps.version.outputs.{key}": value for key, value in outputs.items()})
    if evaluate(branch_step["if"], context):
        outputs = policy(branch_step, dict(step_env(ref.rsplit("/", 1)[1]), GITHUB_REF=ref))
        context.update({f"steps.branch.outputs.{key}": value for key, value in outputs.items()})

    tags = image_tags(context)
    context["steps.metadata.outputs.tags"] = "\n".join(tags)
    for expression in (cred_check["if"], docker_login["if"], build["with"]["push"]):
        assert bool(evaluate(expression, context)) == expect_push, (event, ref, expression)
    if expect_push:
        assert tags, (event, ref)

    if expect_tag:
        assert tags == ["0.1.0"]
    elif ref == "refs/heads/main":
        assert tags == ["edge"]
    elif event == "pull_request":
        assert "pr" in tags and "latest" not in tags
    else:
        assert not tags

rejected = subprocess.run(
    ["bash", "-e", "-c", validate["run"]],
    env=step_env("v1.2.3-01"), capture_output=True, text=True,
)
assert rejected.returncode and "invalid version tag" in rejected.stderr


for tag, expected_tags, latest, prerelease in (
    ("v0.1.0", ["0.1.0"], False, False),
    ("v0.1.2", ["0.1.2", "0.1"], False, False),
    ("v1.1.0", ["1.1.0"], False, False),
    ("v1.1.2", ["1.1.2", "1.1"], False, False),
    ("v1.9.0", ["1.9.0", "1.9"], False, False),
    ("v1.10.0", ["1.10.0", "1.10", "1"], False, False),
    ("v9.0.0", ["9.0.0", "9.0", "9", "latest"], True, False),
    ("v99.0.0-rc.1", ["99.0.0-rc.1"], False, True),
):
    env = step_env(tag)
    outputs = policy(docker_policy, env)
    context = {"github.event_name": "push", "github.ref": f"refs/tags/{tag}", "github.ref_type": "tag"}
    assert outputs == {"exact_tag": tag[1:]}
    context.update({f"steps.version.outputs.{key}": value for key, value in outputs.items()})
    assert image_tags(context) == expected_tags[:1]
    outputs = policy(release_policy, env)
    assert outputs["floating_tags"].split() == expected_tags[1:], (tag, outputs)
    context.update({f"steps.version.outputs.{key}": value for key, value in outputs.items()})
    env.update({key: evaluate(value, context) for key, value in publish["env"].items() if key != "GH_TOKEN"})
    Path("published").unlink(missing_ok=True)
    for command, last_flag in (("create", "--verify-tag"), ("edit", "--draft=false")):
        run_step(publish, env)
        args = Path("gh-args").read_text().splitlines()
        assert args[:3] == ["release", command, tag]
        assert args[-3:] == [
            f"--prerelease={str(prerelease).lower()}",
            "--latest" if latest else "--latest=false",
            last_flag,
        ], args
        assert not list(Path.cwd().glob("release-notes.*"))


def git(*args, cwd=fixture):
    return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()


# Build the old tag from a snapshot where it owns every floating tag.
remote = fixture / "release-origin"
git("init", "-q", "--initial-branch=main", str(remote))
git("config", "tag.gpgsign", "false", cwd=remote)
git("-c", "user.name=Release Test", "-c", "user.email=test@example.test",
    "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
    "commit", "-q", "--allow-empty", "-m", "feat: first release", cwd=remote)
git("tag", "v1.0.0", cwd=remote)
slow = fixture / "slow"
git("-c", "advice.detachedHead=false", "clone", "-q", "--branch", "v1.0.0", str(remote), str(slow))
(slow / "scripts").symlink_to(fixture / "scripts", target_is_directory=True)
assert policy(release_policy, step_env("v1.0.0", slow), slow)["floating_tags"] == "1.0 1 latest"
assert policy(docker_policy, step_env("v1.0.0", slow), slow) == {"exact_tag": "1.0.0"}

git("-c", "user.name=Release Test", "-c", "user.email=test@example.test",
    "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
    "commit", "-q", "--allow-empty", "-m", "fix: newer release", cwd=remote)
git("tag", "v1.0.1", cwd=remote)
fast = fixture / "fast"
git("-c", "advice.detachedHead=false", "clone", "-q", "--branch", "v1.0.1", str(remote), str(fast))
(fast / "scripts").symlink_to(fixture / "scripts", target_is_directory=True)
assert policy(docker_policy, step_env("v1.0.1", fast), fast) == {"exact_tag": "1.0.1"}
assert git("tag", "--list", "v1.0.1", cwd=slow) == ""

image = workflow["env"]["DOCKERHUB_IMAGE"]
for checkout_dir, tag, digest, should_promote in (
    (fast, "v1.0.1", "sha256:" + "1" * 64, True),
    (slow, "v1.0.0", "sha256:" + "0" * 64, False),
):
    env = step_env(tag, checkout_dir)
    run_step(refresh, env, checkout_dir)
    outputs = policy(release_policy, env, checkout_dir)
    assert outputs["floating_tags"] == ("1.0 1 latest" if should_promote else "")
    context = {f"steps.version.outputs.{key}": value for key, value in outputs.items()}
    context.update({"needs.docker.outputs.image_name": image, "needs.docker.outputs.digest": digest})
    for step in (login, promote):
        assert bool(evaluate(step["if"], context)) == should_promote
    if evaluate(promote["if"], context):
        promotion_env = dict(env, **{key: evaluate(value, context) for key, value in promote["env"].items()})
        run_step(promote, promotion_env, checkout_dir)
    release_env = dict(env, **{key: evaluate(value, context) for key, value in publish["env"].items() if key != "GH_TOKEN"})
    run_step(publish, release_env, checkout_dir)
    args = (checkout_dir / "gh-args").read_text().splitlines()
    assert args[:3] == ["release", "create", tag]
    assert args[-2] == ("--latest" if should_promote else "--latest=false")

assert (fixture / "promotions").read_text().splitlines() == [
    "buildx", "imagetools", "create", "--tag", f"{image}:1.0",
    "--tag", f"{image}:1", "--tag", f"{image}:latest",
    f"{image}@sha256:" + "1" * 64,
]

git("tag", "--force", "v1.0.0", cwd=remote)
moved = subprocess.run(
    ["bash", "-e", "-c", refresh["run"]], cwd=slow, env=step_env("v1.0.0", slow),
    capture_output=True, text=True,
)
assert moved.returncode and "The release tag moved" in moved.stdout
PY

printf 'Release notes and workflow tests passed\n'
