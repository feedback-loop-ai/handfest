#!/usr/bin/env python3
"""HF-904 operator handoff trials on the actual installed and published writer procedures."""

from __future__ import annotations

import calendar
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("operator_proof", Path(__file__).resolve().with_name("proof-operator.py"))
proof = importlib.util.module_from_spec(_SPEC)
sys.modules["operator_proof"] = proof
_SPEC.loader.exec_module(proof)
guidance = proof.guidance
REPO_ROOT, ok, capture_bin_id, write_profile = guidance.REPO_ROOT, guidance.ok, guidance.capture_bin_id, guidance.write_profile
run_provision_block, Terminal = guidance.run_provision_block, guidance.Terminal
AGENT, OTHER, PRINCIPAL, IDS, HARD_NAME, AT = proof.AGENT, proof.OTHER, proof.PRINCIPAL, proof.IDS, proof.HARD_NAME, proof.AT
LAST_SECOND, draft_text, revocation_text, envelope, SHOW = proof.LAST_SECOND, proof.draft_text, proof.revocation_text, proof.envelope, proof.SHOW
END, START, END_SECOND, START_SECOND, REVOKERS, Desk = proof.END, proof.START, proof.END_SECOND, proof.START_SECOND, proof.REVOKERS, proof.Desk
rule, Bench = proof.rule, proof.Bench

CAPTURED: list[dict[str, object]] = []


def expected_vector(desk: Desk, route: str, reason: str | None, record: bool, start: str | None, end: str | None) -> list[str]:
    """Independent expectation of the one writer call, without the private output name."""
    root, limits = desk.home.root, [f"--valid-from={start}"] * (start is not None) + [f"--valid-until={end}"] * (end is not None)
    signer = [f"--key={desk.home.signer}"]
    if route == "sign":
        return ["sign", "--mandate", f"{root}/mandates/draft.hf", *signer, *limits, "--out"]
    if route == "request":
        return ["request", "--socket", str(desk.socket), "--mandate", f"{root}/mandates/draft.hf", *limits, "--out"]
    target = ["--mandate", f"{root}/mandates/leaf.signed.json"] if route == "file" else REVOKERS[route][1]
    why, ledger = [f"--reason={reason}"] * (reason is not None), ["--ledger", f"{root}/state/handfest-ledger.sqlite"] * record
    return ["revoke", *target, "--effective", AT, "--by-kind", "human", f"--by-name={desk.home.name}", *why, *signer, *limits, *ledger, "--out"]


def check_writer_route(desk: Desk, route: str, reason: str | None, record: bool) -> None:
    """One route previews twice around its consent and hands over exactly one vector."""
    case = desk.case(route, reason, record)
    found = desk.succeeds(case)
    order = [entry["key"] for entry in desk.home.log() if entry["key"] in ("render", "timestamp", "consent", "sign", "request", "revoke")]
    half = ["timestamp", "timestamp"] + ["render"] * (route in REVOKERS)
    writer = "revoke" if route in REVOKERS else route
    assert order == [*half, "consent", *half, writer], (route, order)
    previews = desk.home.calls("render")
    assert len(previews) == 2 * (route in REVOKERS) and previews[:1] == previews[1:], route
    if previews:
        assert f"--by-name={desk.home.name}" in previews[0] and "--effective" in previews[0] and AT in previews[0]
    call, = desk.home.calls(writer)
    limits = (None, None) if route in REVOKERS else (START, END)
    assert call[:-1] == expected_vector(desk, route, reason, record, *limits), call
    assert Path(call[-1]).parent == desk.mandates and call[-1].endswith(".pending")
    shown = found.shown.decode("utf-8").replace("\r\n", "\n")
    assert all(f"| {row}\n" in shown for row in case[2]["canonical_words"].splitlines()) and found.prompts == 1
    CAPTURED.append(vector_record(call, *limits, *((None, None) if route in REVOKERS else (START_SECOND, END_SECOND))))


def test_writer_routes(base: Path, real: str) -> None:
    """Every route previews twice around one consent, then hands one exact vector to one writer."""
    desk = Desk(base, real)
    ledger = desk.home.root / "state" / "handfest-ledger.sqlite"
    before = ledger.read_bytes()
    routes = [("sign", None, False), ("request", None, False)]
    routes += [(route, reason, record) for route in REVOKERS for reason in (None, 'Ü "q" \\ -x') for record in (False, True)]
    for choice in routes:
        check_writer_route(desk, *choice)
    assert ledger.read_bytes() == before, "no trial writes the ledger"
    ok("SC-005 sign, request and three revocation selectors in both ledger modes hand over one exact reviewed vector")


def vector_record(call: list[str], start: str | None, end: str | None, first: int | None, last: int | None) -> dict[str, object]:
    return {"argv": ["handfest", *call], "command": call[0], "valid_from": start, "valid_until": end, "from_seconds": first,
            "until_seconds": last, "ledger": call[call.index("--ledger") + 1] if "--ledger" in call else None, "error": None}


def spread(base: Path, real: str, trials: list) -> None:
    """Run independent trials on four desks at once."""
    def work(share: list) -> None:
        desk = Desk(base, real)
        for trial in share:
            trial(desk)
    with ThreadPoolExecutor(max_workers=4) as pool:
        for future in [pool.submit(work, trials[number::4]) for number in range(4)]:
            future.result()


def octets(words: str) -> bytes:
    return json.dumps(list(words.encode("utf-8")), separators=(",", ":")).encode() + b"\n"


KINDS = (("sign", False), ("file", True))


def malformed_outputs(good: dict[str, object]) -> list[bytes]:
    """One structural fault at a time in an otherwise complete same-kind envelope."""
    raw = json.dumps(good, ensure_ascii=False).encode("utf-8")
    faults = [b"", b"{", b"not json", raw[:-9], raw + raw, raw[:-1] + b',"extra":1}', b"[" + raw + b"]", raw.replace(b"fixture", b"\xff"),
              raw[:-1] + b',"anchor_id":"x"}', raw[:-1] + b',"anchor\\u005fid":"x"}', raw.replace(b'"fixture"', b'"\\ud800"')]
    for name, value in good.items():
        faults.append(json.dumps({key: item for key, item in good.items() if key != name}).encode())
        wrong = [None, 7, ""] if isinstance(value, str) else [None, "7", True, 1.5, 2**63, -(2**63) - 1]
        faults += [json.dumps({**good, name: item}).encode() for item in wrong]
    return faults + [json.dumps({**good, "signature_hex": value}).encode() for value in ("AB", "abc", "xy")]


def test_writer_outputs(base: Path, real: str) -> None:
    """A successful writer status never publishes an incomplete, foreign or changed envelope."""
    trials = []

    def refuse(route: str, record: bool, code: str, change, both: bool = False) -> None:
        for prior in (None, b'{"approved":"earlier"}\n') if both else (None,):
            trials.append(lambda desk: desk.refuses(code, desk.case(route, record=record), prior, 1, output=change(desk.case(route)[2])))

    for route, record in KINDS:
        other = "file" if route == "sign" else "sign"
        for number in range(len(malformed_outputs(envelope("x", 1, 2)))):
            refuse(route, record, "operator.envelope.malformed", lambda good, n=number: malformed_outputs(good)[n], number < 2)
        trials.append(lambda desk, r=route, o=other, k=record: desk.refuses(
            "operator.envelope.kind", desk.case(r, record=k), None, 1, output={**desk.case(r)[2], "canonical_words": desk.case(o)[2]["canonical_words"]}))
        for name, change in (("signer_key", lambda value: OTHER), ("actor_kind", lambda value: "org"), ("valid_from", lambda value: value + 1),
                             ("valid_until", lambda value: value - 1), ("canonical_words", lambda value: value.removesuffix("\n"))):
            refuse(route, record, "operator.envelope." + name, lambda good, n=name, c=change: {**good, n: c(good[n])}, True)
    refuse("sign", False, "operator.envelope.canonical_words", lambda good: {**good, "canonical_words": good["canonical_words"].replace("LIMIT 5", "LIMIT 6")})
    for prefix in ("BY ", "TARGET ", "EFFECTIVE ", "REASON "):
        refuse("file", True, "operator.envelope.canonical_words", lambda good, p=prefix: {
            **good, "canonical_words": "".join(row + "\n" for row in good["canonical_words"].splitlines() if not row.startswith(p))})
    refuse("file", False, "operator.envelope.canonical_words", lambda good: {**good, "canonical_words": good["canonical_words"].replace(IDS[2], IDS[0])})
    for route, record in KINDS:
        trials.append(lambda desk, r=route, k=record: desk.refuses("operator.writer.failed", desk.case(r, record=k), None, 1, status=3))
        trials.append(lambda desk, r=route, k=record: desk.refuses("operator.writer.failed", desk.case(r, record=k), None, 1, output=b'{"part', status=1))
    spread(base, real, trials)
    ok(f"SC-005 {len(trials)} wrong writer results refused with one writer call, no publication and separate ledger reports")


def test_output_controls(base: Path, real: str) -> None:
    """Removing one comparison must change exactly the observation that depends on it."""
    desk = Desk(base, real)
    head = '    for name, expected in (("canonical_words", plan.text.decode("utf-8")), ("signer_key", plan.key),\n'
    case = desk.case("sign")
    changed = {**case[2], "canonical_words": case[2]["canonical_words"].replace("LIMIT 5", "LIMIT 6")}
    for code, old, new, output in (("canonical_words", head, '    for name, expected in (("signer_key", plan.key),\n', changed),
            ("signer_key", head, '    for name, expected in (("canonical_words", plan.text.decode("utf-8")),\n', {**case[2], "signer_key": OTHER}),
            ("actor_kind", '("actor_kind", plan.actor), ("valid_from", window[0])', '("valid_from", window[0])', {**case[2], "actor_kind": "org"}),
            ("valid_until", '("valid_from", window[0]), ("valid_until", window[1])', '("valid_from", window[0])', {**case[2], "valid_until": END_SECOND - 1})):
        (desk.mandates / "out.json").unlink(missing_ok=True)
        assert desk.run(case, output=output, changes=((old, new),)).status == 0, f"control must publish without {old[:40]!r}"
        desk.refuses("operator.envelope." + code, case, None, 1, output=output)
    for route, other in (("sign", "file"), ("file", "sign")):
        case, wrong = desk.case(route), desk.case(other)[2]["canonical_words"]
        output = {**case[2], "canonical_words": wrong}
        desk.refuses("operator.envelope.kind", case, None, 1, output=output)
        kindless = (('    check_kind(found["canonical_words"], plan.kind)\n', ""),)
        desk.refuses("operator.envelope.canonical_words", case, None, 1, output=output, changes=kindless)
        desk.succeeds(case)
    ok("SC-005 removed byte, signer, actor, endpoint and kind comparisons each lose exactly their own refusal")


def test_previews(base: Path, real: str) -> None:
    """Both preview processes must succeed with the same exact text around one fresh consent."""
    trials = []
    for route in REVOKERS:
        for record in (False, True):
            for code, change in (("operator.preview.refused", {"status": 1}), ("operator.preview.refused", {"stderr": "note\n"}),
                                 ("operator.preview.changed", {"words": "other reason"})):
                def second(desk, r=route, k=record, c=code, x=change):
                    case = desk.case(r, record=k)
                    words = desk.case(r, x.get("words", "-x"))[2]["canonical_words"]
                    late = rule("render", 2, octets(words), x.get("stderr", ""), x.get("status", 0))
                    desk.refuses(c, case, rules=(late,))
                    keys = [entry["key"] for entry in desk.home.log()]
                    assert keys.count("render") == 2 and keys.index("render") < keys.index("consent") < len(keys) - keys[::-1].index("render") - 1
                    calls = desk.home.calls("render")
                    assert calls[0] == calls[1]
                trials.append(second)
    good = revocation_text(HARD_NAME, OTHER, "-x")
    for first in (dict(status=1, stdout=octets(good)), dict(stderr="x", stdout=octets(good)), dict(stdout=b""), dict(stdout=b"{}\n"),
                  dict(stdout=b"[true,10]\n"),
                  dict(stdout=b"[1.5,10]\n"), dict(stdout=b"[-1,10]\n"), dict(stdout=b"[256,10]\n"), dict(stdout=b"[255,10]\n"), dict(stdout=octets(good) * 2),
                  dict(stdout=octets(good)[:-1]), dict(stdout=octets(good[:-1])), dict(status=2, stderr="error: unrecognized subcommand\n")):
        trials.append(lambda desk, f=first: desk.refuses("operator.preview.refused", desk.case("key"), rules=(rule("render", 1, **f),)))
    trials.append(lambda desk: desk.refuses("operator.envelope.kind", desk.case("key"), rules=(rule("render", 1, octets(draft_text(HARD_NAME))),)))
    for number in (1, 2, 3, 4):
        for fault in (dict(status=1, stdout=b"5\n"), dict(stderr="x", stdout=b"5\n"), dict(stdout=b"05\n"), dict(stdout=b"5"), dict(stdout=b"-0\n")):
            trials.append(lambda desk, n=number, f=fault: desk.refuses("operator.validity.refused", desk.case("sign"), rules=(rule("timestamp", n, **f),)))
        if number > 2:
            shift = str(START_SECOND + 1 if number == 3 else END_SECOND - 1).encode() + b"\n"
            for route in ("sign", "request"):
                trials.append(lambda desk, n=number, s=shift,
                              r=route: desk.refuses("operator.validity.changed", desk.case(r), rules=(rule("timestamp", n, s),)))
    for start, end in (("=" + END, "=" + START), ("=" + START, "=" + START), ("=now+1h", "=" + END), ("=2026-02-29T00:00:00Z", "=" + END), ("=", "=" + END)):
        trials.append(lambda desk, s=start, e=end: desk.refuses("operator.validity.refused", desk.case("sign", start=s, end=e)))
    for answer in (b"NO\n", b"confirm\n", b"CONFIRM \n", b"\n", b"\x04"):
        def withheld(desk, a=answer):
            desk.refuses("operator.consent.missing", desk.case("digest", record=True), answers=[a])
            assert len(desk.home.calls("render")) == 1
        trials.append(withheld)
    spread(base, real, trials)
    ok(f"SC-005 {len(trials)} failed, noisy, malformed or changed previews and withheld answers stop before any writer")


def test_replacements(base: Path, real: str) -> None:
    """Only the exact approved version is replaced, and nothing may change between consent and publication."""
    prior = b'{"approved":"earlier"}\n'
    desk = Desk(base, real)
    target = desk.mandates / "out.json"
    for route, record in (*KINDS, ("key", False)):
        case = desk.case(route, record=record)
        desk.refuses("operator.destination.refused", (case[0], [*case[1], "--replace"], case[2]))
        target.write_bytes(prior)
        found = desk.run(case)
        assert (found.status, found.refusal, target.read_bytes(), found.prompts) == (1, "operator.destination.refused", prior, 0)
        replace = (case[0], [*case[1], "--replace"], case[2])

        def edit(_: int) -> None:
            identity = target.stat()
            with target.open("r+b") as out:
                out.write(prior.replace(b"earlier", b"edited!"))
            assert (target.stat().st_ino, target.stat().st_size) == (identity.st_ino, identity.st_size)

        found = desk.run(replace, on_prompt=edit)
        assert (found.status, found.refusal, target.read_bytes()) == (1, "operator.destination.changed", prior.replace(b"earlier", b"edited!"))
        assert desk.home.pending() == [] and not desk.home.calls("sign") + desk.home.calls("revoke"), "the edit is seen before the writer"
        shown = hashlib.sha256(target.read_bytes()).hexdigest().encode()
        found = desk.succeeds(replace)
        assert shown in found.shown and found.prompts == 1
        blind = (("    return ident(last), last.st_mode, last.st_uid, last.st_nlink, raw\n",
                  "    return ident(last), last.st_mode, last.st_uid, last.st_nlink, name\n"),
                 ("os.geteuid(), 1, data))\nHANDFEST_PUBLISH_PY", "os.geteuid(), 1, name))\nHANDFEST_PUBLISH_PY"),
                 ("hashlib.sha256(prior[4]).hexdigest() if prior else \"nothing", "\"unknown\" if prior else \"nothing"))
        target.write_bytes(prior)
        assert desk.run(replace, on_prompt=edit, changes=blind).status == 0, "without the byte comparison the edit would be lost"
    peer = desk.home.base / "peer"
    peer.write_bytes(prior)
    for kind, make in (("directory", target.mkdir), ("link", lambda: target.symlink_to(peer)), ("dangling", lambda: target.symlink_to("/nowhere")),
                       ("twin", lambda: os.link(peer, target))):
        target.unlink(missing_ok=True)
        make()
        for extra in ([], ["--replace"]):
            case = desk.case("sign")
            found = desk.run((case[0], [*case[1], *extra], case[2]))
            assert (found.status, found.refusal, peer.read_bytes()) == (1, "operator.destination.refused", prior), (kind, extra)
        kind == "directory" and target.rmdir()
    ok("SC-005 confirmed replacement, same-inode edits after consent, unusual targets and the lost-edit control")


def test_races(base: Path, real: str) -> None:
    """Late occupants, a substituted sibling and uncertain publication are preserved and never retried."""
    desk = Desk(base, real)
    target = desk.mandates / "out.json"
    broken = (("        require(snapshot(parent, name) == (ident(pending.st)", "        require(False and snapshot(parent, name) == (ident(pending.st)"),)
    for route, record in KINDS:
        case = desk.case(route, record=record)
        ledger = ["operator.ledger.unreconciled"] * record
        writer = "revoke" if record else "sign"
        for code, options, left in (("operator.destination.occupied", {"changes": (OCCUPY,)}, b""),
                                    ("operator.publication.uncertain", {"changes": broken}, None),
                                    ("operator.destination.changed", {"on_prompt": lambda _: target.write_bytes(b"late")}, b"late")):
            target.unlink(missing_ok=True)
            found = desk.run(case, **options)
            assert found.status == 1 and found.out == b"UNSET\n"
            writers = len(desk.home.calls(writer))
            assert found.refusal.split("\n") == [code, *(ledger if writers else [])] and writers == (code != "operator.destination.changed")
            assert target.read_bytes() == (json.dumps(case[2], ensure_ascii=False).encode() if left is None else left)
            assert desk.home.pending() == []
        target.unlink(missing_ok=True)
        desk.home.control(case[2], 0, [desk.verified], swap=True)
        found = Terminal(desk.home, case[0] + SHOW, case[1], script=desk.program)
        assert found.refusal.split("\n") == ["operator.sibling.failed", *ledger] and not target.exists()
        kept, = desk.home.pending()
        (desk.mandates / kept).unlink()
        desk.succeeds(case)
    ok("SC-005 late occupants, substituted siblings and uncertain readback keep every file and report the ledger separately")


LATE = "        REACHED.append(UNCERTAIN)\n        if prior is None:\n            try:\n"
OCCUPY = (LATE, LATE + "                os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent))\n")


def test_changed_inputs(base: Path, real: str) -> None:
    """Every approved input is bound again after consent and before the writer."""
    desk = Desk(base, real)
    ledger, record = desk.home.root / "state" / "handfest-ledger.sqlite", desk.home.root / "profile-reader.v1.confirmed"
    kept = desk.home.base / "kept"

    def swap(path: Path, data: bytes):
        return lambda _: (shutil.copy2(path, kept), path.write_bytes(data))

    def remove(path: Path):
        return lambda _: path.rename(kept)

    for route, code, path, change in (
            ("sign", "operator.input.invalid", desk.mandates / "draft.hf", swap(desk.mandates / "draft.hf", desk.words.replace("LIMIT 5", "LIMIT 6").encode())),
            ("file", "operator.input.invalid", desk.mandates / "mid.signed.json", swap(desk.mandates / "mid.signed.json", b'{"inert":"MID"}\n')),
            ("key", "reader.ledger.missing", ledger, remove(ledger)), ("sign", "reader.ledger.missing", ledger, remove(ledger)),
            ("digest", "reader.confirmation.missing", record, remove(record)), ("request", "reader.executable.identity", desk.home.adapter, None)):
        (desk.mandates / "out.json").unlink(missing_ok=True)
        change = change or swap(desk.home.adapter, desk.home.adapter.read_bytes() + b"# changed\n")
        found = desk.run(desk.case(route), on_prompt=change)
        assert found.status == 1 and found.refusal == code, (route, found.err)
        assert not any(desk.home.calls(key) for key in ("sign", "request", "revoke")) and not (desk.mandates / "out.json").exists()
        os.replace(kept, path)
        if path == desk.home.adapter:
            record.unlink()
            assert run_provision_block(desk.home.skills["agy"].read_text(), str(path), capture_bin_id(str(path)), str(base)).returncode == 0
        desk.succeeds(desk.case(route))
    for route in ("sign", "request", "key", "digest", "file"):
        for keep_record in (False, True) if route in REVOKERS else (False,):
            ledger.rename(kept)
            desk.refuses("reader.ledger.missing", desk.case(route, record=keep_record))
            assert not ledger.exists()
            kept.rename(ledger)
    ok("SC-005 a changed draft, chain, ledger, record or executable after consent and a missing ledger stop every route")


def test_chain_results(base: Path, real: str) -> None:
    """The verified hop count and every ordered ID must equal the reviewed list in both ledger modes."""
    good = {"status": "verified", "hops": 3, "chain_ids": IDS, "other": 1}
    swapped, foreign = [IDS[1], IDS[0], IDS[2]], ["sha256:" + "d" * 64, *IDS[1:]]
    results = [{**good, "chain_ids": foreign}, {**good, "chain_ids": swapped}, {**good, "hops": 2}, {**good, "hops": True}, {**good, "hops": "3"},
               {**good, "status": "ok"}, {**good, "chain_ids": IDS[:2]}, {**good, "chain_ids": [*IDS, IDS[0]]}, {"status": "verified"}, []]
    trials = []
    for record in (False, True):
        for result in results:
            trials.append(lambda desk, r=json.dumps(result).encode(),
                          k=record: desk.refuses("operator.chain.mismatch", desk.case("file", record=k), rules=(rule("verify", 1, r),), first=True))
        for fault, code in ((dict(status=1), "refused"), (dict(stderr="x"), "refused"),
                            (dict(stdout=b'{"status":"verified","status":"verified"}'), "mismatch")):
            trials.append(lambda desk, f=fault, c=code, k=record: desk.refuses(
                "operator.chain." + c, desk.case("file", record=k), rules=(rule("verify", 1, **{"stdout": json.dumps(good).encode(), **f}),), first=True))
        trials.append(lambda desk, k=record: desk.succeeds(desk.case("file", record=k)))
    spread(base, real, trials)
    desk = Desk(base, real)
    case = desk.case("file")
    desk.succeeds(case)
    vector, = desk.home.calls("verify")
    root = desk.home.root
    assert vector == ["verify", *(f"{root}/mandates/{name}.signed.json" for name in ("root", "mid", "leaf")), "--ledger",
                      f"{root}/state/handfest-ledger.sqlite"]
    ok(f"SC-005 {len(trials)} three-hop results: changed, swapped, short, long and untyped chains stop before the writer")


def test_validity_vectors(base: Path, real: str) -> None:
    """Negative seconds, the full year range and every omission reach the writer as single arguments."""
    early = "1969-12-31T23:59:57Z"
    cases = [("sign", "-4", "-1", -4, -1), ("request", "-4", "-1", -4, -1), ("sign", "0000-02-29T00:00:00Z", "9999-12-31T23:59:59Z", -62162121600, LAST_SECOND)]
    cases += [(route, start, end, first, last) for route in REVOKERS for start, end, first, last in (
        ("-4", "-1", -4, -1), (None, "-1", -3, -1), ("-4", None, -4, LAST_SECOND), (None, None, -3, LAST_SECOND))]

    def trial(desk: Desk, route: str, start: str | None, end: str | None, first: int, last: int, record: bool) -> None:
        text, words, good = desk.case(route, record=record, effective=early if route in REVOKERS else AT, start="=" + (start or START), end="=" + (end or END))
        desk.succeeds((text, words, {**good, "valid_from": first, "valid_until": last}))
        call, = desk.home.calls("revoke" if route in REVOKERS else route)
        assert [word for word in call if word.startswith("--valid-")] == [f"--valid-from={start}"] * bool(start) + [f"--valid-until={end}"] * bool(end)
        CAPTURED.append(vector_record(call, start, end, first if start else None, last if end else None))
        for name, value in (("--valid-from", start), ("--valid-until", end)):
            if value and value.startswith("-"):
                split = [word for whole in call for word in ([name, value] if whole == f"{name}={value}" else [whole])]
                CAPTURED.append({**vector_record(split, start, end, None, None), "error": "UnknownArgument"})

    trials = [lambda desk, c=case, k=record: trial(desk, *c, k) for case in cases for record in ((False, True) if case[0] in REVOKERS else (False,))]
    spread(base, real, trials)
    ok(f"SC-005 {len(trials)} validity choices keep negative seconds, year 0000 and omissions exactly")


def test_clap_vectors(base: Path) -> None:
    """Every captured writer vector parses through the real command line type, without dispatch."""
    path = base / "vectors.json"
    path.write_text(json.dumps(CAPTURED, ensure_ascii=False), encoding="utf-8")
    path.chmod(0o600)
    assert len({entry["command"] for entry in CAPTURED}) == 3 and any(entry["error"] for entry in CAPTURED)
    name = "revoke_preview::tests::writer_vectors_parse_to_exact_typed_operands"
    command = ["cargo", "test", "--offline", "--locked", "-p", "handfest-cli", "--bin", "handfest", name, "--", "--exact"]
    environment = {**os.environ, "HANDFEST_CAPTURED_ARG_VECTORS": str(path)}
    done = subprocess.run(command, cwd=REPO_ROOT, env=environment, capture_output=True, text=True)
    assert done.returncode == 0 and "test result: ok. 1 passed; 0 failed" in done.stdout, done.stdout + done.stderr
    environment["HANDFEST_CAPTURED_ARG_VECTORS"] = str(base / "missing.json")
    assert subprocess.run(command, cwd=REPO_ROOT, env=environment, capture_output=True).returncode != 0, "a missing vector file must fail"
    ok(f"SC-005 {len(CAPTURED)} captured vectors through the real argument parser in one exact test")


def check_ssh_answers(desk: Desk) -> None:
    """A public file alone gives no command for its bare name, and any SSH signer needs the answer that it works here."""
    sk, stem = "ssh-sk-ed25519:" + "11" * 32, desk.home.base / "ssh one"
    write_profile(str(desk.home.root), {**desk.home.profile, "principal_key_id": sk, "signer_kind": "ssh-sk", "signer_hint": str(stem)})
    Path(f"{stem}.pub").write_text("inert\n")
    for usable, route, given in ((False, "key", ""), (False, "digest", ".pub"), (True, "key", ""), (True, "file", ".pub")):
        words, _ = desk.case(route), usable and stem.write_text("inert\n")
        case = (words[0], [sk if word == PRINCIPAL else word for word in words[1]] + ["--", "--ssh-key", f"{stem}.pub"] * bool(given), words[2])
        found = desk.refuses("operator.consent.missing" if usable or given else "setup.reader-name.reserved", case, answers=[b"NO\n"])
        assert (b"This SSH identity can sign in this terminal now" in found.shown) == bool(usable
                                                                                           or given) == (f'--ssh-key={stem}{given}"'.encode() in found.shown)


def test_procedure_arguments(base: Path, real: str) -> None:
    """Names, targets, times and signer options refuse before consent, and good alternatives pass."""
    desk = Desk(base, real)
    record = desk.home.root / "profile-reader.v1.confirmed"
    (desk.home.base / "route").symlink_to(record)
    token = json.dumps(desk.home.name, ensure_ascii=False)
    key = desk.case("key")

    def change(old: str, new: list[str]) -> tuple:
        words = list(key[1])
        place = words.index(old)
        return key[0], words[:place] + new + words[place + (2 if len(new) != 1 or new[0].startswith("--by-name=") else 1):], key[2]

    refusals = [("operator.effective.invalid", change("--effective", ["--effective", bad]))
                for bad in ("now", "now+1h", "2028-02-29", "2028-02-29T23:59:59+00:00")]
    refusals += [("operator.name.invalid", change("--by-name-token", ["--by-name-token", bad]))
                 for bad in (desk.home.name, token[:-1], token + "x", '"agent-custom"', json.dumps(desk.home.name), token + token, "7")]
    refusals += [("operator.name.invalid", (key[0], ["handfest_revoke", bad, *key[1][2:]], key[2]))
                 for bad in ("../x.json", ".x.json", "x.hf", ".json", "a/b.json", "x\u2028.json")]
    refusals += [("operator.target.invalid", (key[0], [*key[1], "--target-mandate", IDS[0]], key[2])),
                 ("operator.target.invalid", (key[0], [word for word in key[1] if word not in ("--target-key", OTHER)], key[2])),
                 ("operator.target.invalid", (key[0], [*key[1], "--by-name=" + desk.home.name], key[2]))]
    chain = desk.case("file")
    refusals.append(("operator.target.invalid", (chain[0], ["leaf.signed.json" if word == "out.json" else word for word in chain[1]] + ["--replace"],
                                                 chain[2])))
    for code, extra in (("setup.reader-name.reserved", ["--key", str(record)]), ("setup.reader-name.reserved", ["--key", str(desk.home.base / "route")]),
                        ("setup.reader-name.reserved", ["--key", "relative.json"]), ("operator.signer.invalid", ["--ssh-key", "/k"]),
                        ("operator.signer.invalid", ["--key", "/k", "--key", "/k"]), ("operator.signer.invalid", ["--key"]),
                        ("operator.signer.invalid", ["--key", str(desk.home.signer), "--ledger", "/x"])):
        refusals.append((code, (key[0], [*key[1], "--", *extra], key[2])))
    for code, case in refusals:
        found = desk.refuses(code, case)
        assert found.prompts == 0, (code, case)
    raw = desk.succeeds(change("--by-name-token", ["--by-name=" + desk.home.name]))
    assert raw.prompts == 1 and desk.home.calls("render")[0].count("--by-name=" + desk.home.name) == 1
    other = desk.home.base / "other key.json"
    other.write_text("inert\n")
    desk.succeeds((key[0], [*key[1], "--", "--key", str(other), "--anchor-id", "bench"], key[2]))
    call, = desk.home.calls("revoke")
    assert f"--key={other}" in call and "--anchor-id=bench" in call and f"--key={desk.home.signer}" not in call
    request = desk.case("request")
    for code, words in (("operator.socket.invalid", ["--socket", str(other)]), ("operator.socket.invalid", ["--socket", str(desk.home.base / "none")])):
        place = request[1].index("--socket")
        desk.refuses(code, (request[0], request[1][:place] + words + request[1][place + 2:], request[2]))
    mandate = desk.case("sign")
    for code, old, new in (("operator.actor.mismatch", "human", "org"), ("operator.input.invalid", "draft.hf", "none.hf"),
                           ("operator.name.invalid", "draft.hf", "draft.json")):
        desk.refuses(code, (mandate[0], [new if word == old else word for word in mandate[1]], mandate[2]))
    # The stored hint belongs to the principal only. Another key needs its own signer and must match the draft.
    desk.refuses("operator.signer.invalid", (mandate[0], [*mandate[1], "--by-key", AGENT], mandate[2]))
    desk.refuses("operator.actor.mismatch", (mandate[0], [*mandate[1], "--by-key", AGENT, "--", "--key", str(other)], mandate[2]))
    assert b"SSH identity" not in raw.shown
    check_ssh_answers(desk)
    ok(f"SC-003 {len(refusals)} wrong names, targets, times and signer operands stop before consent, with reserved locations")


def test_drafts(base: Path, real: str) -> None:
    """Drafts use the same exclusive publication and must format before anything continues."""
    desk = Desk(base, real)
    target, words = desk.mandates / "new.hf", desk.words.encode("utf-8")

    def draft(data: bytes = words, extra: str = "", changes: tuple = (), **options) -> Terminal:
        desk.home.control(b"")
        return Terminal(desk.home, f"handfest_draft new.hf new.json {extra}" + SHOW, stdin=data, script=desk.altered(*changes), **options)

    def refused(code: str, data: bytes | None, found: Terminal, formats: int = 0) -> None:
        assert (found.status, found.refusal, found.out) == (1, code, b"UNSET\n"), (code, found.err)
        assert desk.home.pending() == [] and len([call for call in desk.home.calls("fmt") if "/mandates/" in call[1]]) == formats
        assert (target.read_bytes() if target.exists() else None) == data

    for bad in (b"", words[:-1], words.replace(b"HANDFEST", b"HAND\xff"), words.replace(b"\nALLOW", b"\r\nALLOW"),
                words.replace(b"handfest\"", "hand\u202efest\"".encode())):
        refused("operator.draft.invalid", None, draft(bad))
    found = draft()
    assert found.status == 0 and found.prompts == 0 and target.read_bytes() == words and stat.S_IMODE(target.stat().st_mode) == 0o600
    refused("operator.destination.refused", words, draft())
    changed = words.replace(b"LIMIT 5", b"LIMIT 6")
    refused("operator.consent.missing", words, draft(changed, "--replace", answers=[b"NO\n"]))
    refused("operator.destination.changed", changed, draft(changed, "--replace", on_prompt=lambda _: target.write_bytes(changed)))
    assert draft(words, "--replace").status == 0 and target.read_bytes() == words
    target.unlink()
    refused("operator.destination.refused", None, draft(words, "--replace"))
    garbage = words.replace(b"LIMIT 5 calls", b"LIMIT many calls")
    refused("operator.format.refused\noperator.publication.uncertain", garbage, draft(garbage), 1)
    assert draft(words, "--replace").status == 0 and target.read_bytes() == words, "the documented repeat corrects the draft"
    target.unlink()
    refused("operator.destination.occupied", b"", draft(changes=(OCCUPY,)))
    target.unlink()
    for old, new in (("                count = os.write(self.fd, rest)\n", "                count = os.write(self.fd, rest) if len(rest) == len(data) "
                      "and not os.write(self.fd, b'') else 0\n                count = 0\n"),
                     ("            require(self.read() == data)\n", "            require(self.read() == data + b'x')\n")):
        refused("operator.sibling.failed", None, draft(changes=((old, new),)))
    short = (("                count = os.write(self.fd, rest)\n", "                count = os.write(self.fd, rest[:7])\n"),)
    assert draft(changes=short).status == 0 and target.read_bytes() == words, "a positive short write must be completed"
    target.unlink()
    (desk.mandates / "new.json").symlink_to("/nonexistent")
    refused("operator.destination.refused", None, draft())
    (desk.mandates / "new.json").unlink()
    if os.geteuid() != 0:
        desk.mandates.chmod(0o500)
        found = draft()
        desk.mandates.chmod(0o700)
        assert found.status == 1 and not target.exists() and not found.out.startswith(b"/")
    ok("SC-005 draft publication, replacement, late occupant, write faults, format failure and planned signed name")


def test_installed_copies(base: Path, real: str) -> None:
    """Each installed copy and the printed handoff work alone, and a changed copy is refused before use."""
    desk = Desk(base, real)
    away = desk.home.base / "elsewhere"
    away.mkdir()
    expected = guidance.guide_procedure()
    case = desk.case("key", record=True)
    for source in ("agy", "claude", "codex", "handoff"):
        text = desk.home.handoff if source == "handoff" else desk.home.skills[source].read_text(encoding="utf-8")
        assert guidance.guide_procedure(text) == expected and (source == "handoff" or "](#checked-operator-procedure)" in text)
        (desk.mandates / "out.json").unlink(missing_ok=True)
        desk.home.control(case[2], 0, [desk.verified])
        found = Terminal(desk.home, "cd -- elsewhere || exit 1\n" + case[0] + SHOW, case[1], script=desk.home.script(source))
        assert found.status == 0 and [len(desk.home.calls(key)) for key in ("render", "revoke")] == [2, 1], found.refusal
        for damaged in (text.replace(expected, ""), text.replace(expected, expected + "\n" + expected),
                        text.replace("require(plan.render() == plan.text)", "pass", 1)):
            try:
                same = guidance.guide_procedure(damaged) == expected
            except AssertionError:
                same = False
            assert not same, "a changed copy must fail before it runs"
    ok("SC-005 three skills and the handoff each run the complete procedure alone, and changed copies are refused")


BETWEEN_NAMES = ("            for entry in (pending.name, name):\n", "            raise KeyboardInterrupt\n            for entry in (pending.name, name):\n")


def test_outcomes(base: Path, real: str) -> None:
    """After the writer starts, every fault and interrupt still names the ledger, and after the first new name also the file."""
    desk = Desk(base, real)
    target, state, spare = desk.mandates / "out.json", desk.home.root / "state", desk.home.base / "spare"
    ledger, away, uncertain = state / "handfest-ledger.sqlite", desk.home.base / "away", ["operator.publication.uncertain"]
    published = "        publish(pending, final, prior, raw)\n"
    for route, record in KINDS:
        case, writer = desk.case(route, record=record), "revoke" if record else "sign"
        shutil.copy2(ledger, spare)
        for code, acts, changes, named in (("operator.internal", {"interrupt": True}, (), []), ("operator.internal", {}, (BETWEEN_NAMES,), uncertain),
                                           ("operator.internal", {}, ((published, published + "        raise KeyboardInterrupt\n"),), uncertain),
                                           ("reader.ledger.missing", {"moves": {writer: [[str(spare), str(ledger)]]}}, (), []),
                                           ("reader.directory.invalid", {"moves": {writer: [[str(state), str(away)]]}}, (), [])):
            target.unlink(missing_ok=True)
            desk.home.acts = acts
            found = desk.run(case, changes=changes)
            desk.home.acts = {}
            assert found.status == 1 and found.out == b"UNSET\n" and len(desk.home.calls(writer)) == 1
            assert found.refusal.split("\n") == [code, *["operator.ledger.unreconciled"] * record, *named], (route, acts, found.refusal)
            assert target.exists() == bool(named) and len(desk.home.pending()) == (changes == (BETWEEN_NAMES,)), (route, acts)
            for name in desk.home.pending():
                (desk.mandates / name).unlink()
            if away.exists():
                away.rename(state)
        target.unlink(missing_ok=True)
        found = desk.run(case, on_prompt=lambda _: state.rename(away))
        assert found.refusal == "reader.directory.invalid" and not desk.home.calls(writer), "before the writer nothing can have been recorded"
        away.rename(state)
        desk.succeeds(case)
    bench, command = Bench(base, real), 'handfest_publish_file "$1" x.json new'
    bench.stops("adoption.internal\noperator.publication.uncertain", command, (bench.project,), stdin=b"{}", changes=(BETWEEN_NAMES,))
    assert (bench.project / "x.json").stat().st_nlink == 2, "both names stay for the operator"
    ok("SC-005 interrupts and moved state after the writer started report ledger and file separately, and nothing before it")


CHOICE = ("Choose one", "alternatives", "is permanent", "this installation refuses the mandate everywhere", "no mandate to that key works")
COPYING = "Copy the first two lines of the block and that one command, without an `&&` at its end."
STAND_INS = r'''declare -i calls=0
note() { calls+=1; printf '%s\n' "$1"; ((calls != FAIL)); }
handfest_load_public() { note load; }
handfest_revoke() { note "$1 $2"; }
'''


def revocation_block(text: str) -> tuple[str, str]:
    """Return the one published block that joins the revocations, and the words before it."""
    found, = [match for match in re.finditer(r"^```bash\n((?:(?!^```$).*\n)*)^```$", text, re.M)
              if "handfest_revoke root.revoked.json" in match[1] and "handfest_revoke agent.revoked.json" in match[1]]
    return found[1], " ".join(text[:found.start()].split()[-160:])


def test_joined_revocations(base: Path, real: str) -> None:
    """A refused revocation hands nothing on, so no block retires the agent key after it."""
    bench = Bench(base, real)
    texts = {"guide": proof.QUICKSTART_DOC.read_text(encoding="utf-8"), "handoff": bench.home.handoff,
             **{name: bench.home.skills[name].read_text(encoding="utf-8") for name in ("agy", "claude", "codex")},
             "Codex README": guidance.CODEX_README.read_text(encoding="utf-8"), "dsh README": guidance.DSH_README.read_text(encoding="utf-8")}
    one, joined = proof.rule("verify", None, proof.ONE_HOP), {}
    for name, text in texts.items():
        published, words = revocation_block(text)
        joined[name] = published
        assert all(phrase in words for phrase in CHOICE), (name, [phrase for phrase in CHOICE if phrase not in words])
        if name in ("handoff", "agy", "claude", "codex"):
            assert published == joined["guide"], name
            bench.program = bench.home.script(name)
        check_revocations(bench, "reviewed_root_id=$1\n" + published, one, name)
        check_choices(bench, published, words, one, name)
    for name in ("guide", "Codex README", "dsh README"):
        check_joins(joined[name], name)
    ok(f"SC-013 joined revocations in {len(texts)} places: after a refusal no later handoff or prompt, each && needed, "
       "each alternative runs alone as the words say, with the choice rule and warning")


def check_revocations(bench: Bench, published: str, one: dict[str, object], name: str) -> None:
    """Run the real functions: a failed first writer ends the block, and without a failure the block goes on."""
    moment = re.search(r"revoke_at='([^']*)'", published)[1]
    second = calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H:%M:%SZ"))
    bodies = [envelope(revocation_text(bench.home.name, target, reason, at=moment), second, LAST_SECOND)
              for target, reason in ((IDS[0], "operator kill-switch"), (AGENT, "agent key retired"))]

    def writes(number: int) -> None:
        control = json.loads((bench.home.base / "control").read_text())
        (bench.home.base / "control").write_text(json.dumps({**control, "output": json.dumps(bodies[number - 1], ensure_ascii=False).encode().hex()}))

    names = [bench.mandates / f"{kind}.revoked.json" for kind in ("root", "agent")]
    failed = bench.do(published, (IDS[0],), rules=(one, proof.rule("revoke", 1, status=1)), on_prompt=writes)
    assert failed.status != 0 and failed.prompts == 1 and len(bench.acted("revoke")) == 1 and not any(path.exists() for path in names), (name, failed.refusal)
    done = bench.do(published, (IDS[0],), rules=(one,), on_prompt=writes)
    if "README" in name:
        assert (done.status, done.prompts, len(bench.acted("revoke")), [path.exists() for path in names]) == (0, 2, 2, [True, True]), (name, done.refusal)
    else:
        assert done.status != 0 and done.refusal == "operator.destination.refused" and done.prompts == 1 and len(bench.acted("revoke")) == 1, (name,
                                                                                                                                               done.refusal)
        assert [path.exists() for path in names] == [True, False], "the occupied name refuses the second command before the key is retired"
    for path in names:
        path.unlink(missing_ok=True)


def check_choices(bench: Bench, published: str, words: str, one: dict[str, object], name: str) -> None:
    """Copy each alternative alone, exactly as the words before the block say: it previews, asks once and publishes its one file."""
    head, *choices = published.rstrip("\n").split("\n\n")
    assert len(head.splitlines()) == 2 and len(choices) == (2 if "README" in name else 3), name
    moment = re.search(r"revoke_at='([^']*)'", head)[1]
    second = calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H:%M:%SZ"))
    for choice in choices:
        assert choice.count("handfest_revoke ") == 1, (name, choice)
        copied = f"{head}\n{choice.removesuffix(' &&') if COPYING in words else choice}\n"
        target, reason = AGENT if "--target-key" in choice else IDS[0], re.search(r"--reason='([^']*)'", choice)
        body = envelope(revocation_text(bench.home.name, target, reason and reason[1], at=moment), second, LAST_SECOND)
        done = bench.do("reviewed_root_id=$1\n" + copied, (IDS[0],), rules=(one,), output=body)
        published_files = sorted(path.name for path in bench.mandates.glob("*.revoked.json"))
        assert (done.status, done.prompts, len(bench.acted("revoke")), published_files) == (
            0, 1, 1, [choice.split("handfest_revoke ")[1].split()[0]]), (name, choice, done.refusal)
        (bench.mandates / published_files[0]).unlink()


def check_joins(published: str, name: str) -> None:
    """Fail the command before each && in turn: nothing after it runs, and without that && something does."""
    commands = published.count("handfest_revoke ") + 1
    assert published.count(" &&") == commands, name

    def calls(text: str, fail: int) -> int:
        done = subprocess.run(["bash", "-c", f"FAIL={fail}\n" + STAND_INS + text], capture_output=True, text=True, timeout=30)
        return len(done.stdout.splitlines())

    assert calls(published, 0) == commands
    for number in range(commands):
        failing = max(number, 1)  # the assignment after the lookup cannot fail, so the lookup stands for it
        place = [match.start() for match in re.finditer(r" &&", published)][number]
        assert calls(published, failing) == failing < calls(published[:place] + published[place + 3:], failing), (name, number)


def run_operator_proofs() -> int:
    return proof.run_trials("OPERATOR-HANDOFF", (
        test_writer_routes, test_validity_vectors, test_writer_outputs, test_output_controls, test_previews, test_replacements, test_races,
        test_changed_inputs, test_chain_results, test_procedure_arguments, test_drafts, test_installed_copies, test_outcomes, test_joined_revocations),
                            test_clap_vectors)


if __name__ == "__main__":
    raise SystemExit(run_operator_proofs())
