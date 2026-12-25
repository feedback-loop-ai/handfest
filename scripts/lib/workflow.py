"""Read jobs and step scripts of a GitHub workflow, so that tests run the workflow's own text."""

import re

import mini_yaml


def jobs(path):
    """Return the jobs of a workflow file."""
    return mini_yaml.load(path.read_text(encoding="utf-8"))["jobs"]


def step(path, job, name):
    """Return the one step of a job with this name."""
    found = [entry for entry in jobs(path)[job]["steps"] if entry.get("name") == name]
    if len(found) != 1:
        raise ValueError(f"{job} has {len(found)} steps named {name!r}")
    return found[0]


def script(path, job, name):
    """Return the shell text of a named step. A test cannot expand `${{ }}`, so refuse it."""
    text = step(path, job, name)["run"]
    if "${{" in text:
        raise ValueError(f"step {name!r} expands an expression in its script")
    return text


def runs(condition, ref_name, outputs):
    """Decide a job's `if` for a tag, with every needed job successful.

    Knows only the terms that the release workflow uses and refuses anything else.
    """
    text = condition.strip()
    if not (text.startswith("${{") and text.endswith("}}")):
        raise ValueError(f"unexpected condition: {condition!r}")
    for term in text[3:-2].split("&&"):
        term = term.strip()
        if term == "success()":
            continue
        if held := re.fullmatch(r"needs\.([a-z-]+)\.outputs\.([a-z_]+) == '([a-z]+)'", term):
            if outputs.get(f"{held[1]}.{held[2]}") != held[3]:
                return False
        elif held := re.fullmatch(r"!contains\(github\.ref_name, '(.)'\)", term):
            if held[1] in ref_name:
                return False
        else:
            raise ValueError(f"unknown term: {term!r}")
    return True
