"""Keep the README and docs honest: internal links resolve and documented commands exist."""
import re
import shlex
import unittest
from pathlib import Path

from quicksight_migration.cli import parser

ROOT = Path(__file__).resolve().parents[1]
REPO_URL = "https://github.com/Kishanr7/quicksight-object-migration/blob/main/"
PAGES = [ROOT / "README.md", ROOT / "CHANGELOG.md", ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md",
         *sorted((ROOT / "docs").glob("*.md"))]
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")


def slug(heading):
    text = re.sub(r"[`*_]", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def prose_lines(path):
    """Yield (line, in_fence) for each line of a markdown file."""
    fenced = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            yield line, True
            continue
        yield line, fenced


def anchors(path):
    return {slug(line.lstrip("#")) for line, fenced in prose_lines(path)
            if not fenced and re.match(r"#{1,6} ", line)}


def local_target(page, link):
    """Map a link to (file, anchor) when it points into this repository, else None."""
    if link.startswith(REPO_URL):
        link = link[len(REPO_URL):]
    elif re.match(r"[a-z][a-z0-9+.-]*:", link):
        return None
    elif not link.startswith("#"):
        link = (page.parent / link.split("#")[0]).resolve().relative_to(ROOT).as_posix() + (
            "#" + link.split("#", 1)[1] if "#" in link else "")
    path, _, anchor = link.partition("#")
    return (ROOT / path if path else page), anchor


def documented_commands(path):
    """Yield qs-migrate invocations from fenced code blocks, joining backslash continuations."""
    joined, buffer = [], ""
    for line, fenced in prose_lines(path):
        if not fenced:
            continue
        buffer += line.rstrip("\\ ").strip() + " " if line.rstrip().endswith("\\") else line.strip()
        if not line.rstrip().endswith("\\"):
            joined.append(buffer)
            buffer = ""
    for line in joined:
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            continue
        while tokens and re.fullmatch(r"[A-Za-z_]+=.*", tokens[0]):
            tokens.pop(0)
        if tokens and tokens[0] == "qs-migrate":
            for index, token in enumerate(tokens):
                if token in {"|", "&&", ";", "||"}:
                    tokens = tokens[:index]
                    break
            yield tokens[1:], line


class DocumentationTests(unittest.TestCase):
    def test_documented_boto3_requirement_matches_package(self):
        try:
            import tomllib
        except ModuleNotFoundError:
            self.skipTest("tomllib requires Python 3.11")
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        requirement = next(dep for dep in project["dependencies"] if re.match(r"boto3\b", dep))
        for name in ("README.md", "CHANGELOG.md"):
            with self.subTest(name=name):
                # The changelog lists the newest requirement first and retains older releases.
                documented = re.search(r"`(boto3[<>=][^`\n]+)`", (ROOT / name).read_text(encoding="utf-8"))
                self.assertIsNotNone(documented)
                self.assertEqual(documented.group(1), requirement)

    def test_pages_exist(self):
        for name in ("commands", "approvals", "data-sources", "backup-restore", "operations", "live-validation"):
            self.assertTrue((ROOT / "docs" / f"{name}.md").is_file(), name)
        self.assertTrue((ROOT / "scripts" / "live-validation.sh").is_file())

    def test_internal_links_and_anchors_resolve(self):
        problems = []
        for page in PAGES:
            for line, fenced in prose_lines(page):
                if fenced:
                    continue
                for link in LINK.findall(line):
                    target = local_target(page, link)
                    if target is None:
                        continue
                    file, anchor = target
                    if not file.exists():
                        problems.append(f"{page.name}: {link} -> missing {file.relative_to(ROOT)}")
                    elif anchor and file.suffix == ".md" and anchor not in anchors(file):
                        problems.append(f"{page.name}: {link} -> no heading #{anchor}")
        self.assertEqual(problems, [])

    def test_documented_commands_use_real_subcommands_and_flags(self):
        root = parser()
        subparsers = next(action for action in root._actions if action.dest == "command").choices
        problems, seen = [], 0
        for page in PAGES:
            for tokens, line in documented_commands(page):
                if not tokens or tokens[0] in {"--version", "--help", "-h"}:
                    continue
                seen += 1
                command = tokens[0]
                if command not in subparsers:
                    problems.append(f"{page.name}: unknown command {command!r} in: {line}")
                    continue
                known = {option for action in subparsers[command]._actions for option in action.option_strings}
                for token in tokens[1:]:
                    if token.startswith("--") and token.split("=")[0] not in known:
                        problems.append(f"{page.name}: {command} has no flag {token.split('=')[0]} in: {line}")
        self.assertGreater(seen, 10)
        self.assertEqual(problems, [])

    def test_readme_quick_start_covers_the_main_flow(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for command in ("export", "plan", "sign", "apply", "verify"):
            self.assertIn(f"qs-migrate {command} ", readme)


if __name__ == "__main__":
    unittest.main()
