# Handfest profile reader. The installer copies these bytes and never runs them.
# Load the block in a clean Bash session after the two assignments above it.
# The name profile-reader.v1.confirmed directly under the selected home is
# reserved for the operator record. Never place a key or other file there.

# Shared checks. Isolated Python 3.10 or later, standard library only.
IFS= read -r -d '' _HF_LIB_PY <<'HANDFEST_LIB_PY' || :
import contextlib, hashlib, json, os, re, stat, subprocess, sys, termios, unicodedata
RECORD = "profile-reader.v1.confirmed"
LEDGER = "handfest-ledger.sqlite"
WITNESSED = "witnessed-ledger.sqlite"
COMPANIONS = ("-journal", "-wal", "-shm", ".checkpoints.jsonl")
POLICY = "policy-map.json"
SAFE = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | SAFE
INVISIBLE = {0x061c, 0x200e, 0x200f, *range(0x2028, 0x202f), *range(0x2066, 0x206a)}

class Refusal(Exception):
    """A fixed check identifier. It never carries a path or a value."""

@contextlib.contextmanager
def check(code):
    try:
        yield
    except Refusal:
        raise
    except Exception:
        raise Refusal(code) from None

def require(valid):
    if not valid:
        raise ValueError()

def ident(st):
    return st.st_dev, st.st_ino

def plain(path):
    """Require an absolute UTF-8 path without control characters and return its bytes."""
    require(path.startswith("/") and all(unicodedata.category(c) != "Cc" for c in path))
    return path.encode("utf-8")

def access(path, mode):
    if os.access in os.supports_effective_ids:
        require(os.access(path, mode, effective_ids=True))
    else:
        require(os.getuid() == os.geteuid() and os.getgid() == os.getegid() and os.access(path, mode))

def leaf(parent, name):
    try:
        return os.lstat(name, dir_fd=parent)
    except FileNotFoundError:
        return None

def single_file(st):
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)

def held(stack, path, mode, parent=None):
    fd = os.open(path, mode, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd

def match(parent, name, prior, fd):
    st = os.fstat(fd)
    require(ident(st) == ident(prior) == ident(os.lstat(name, dir_fd=parent)))
    return st

def child(stack, parent, name):
    """Open a real child directory and check it again when the stack unwinds."""
    prior = os.lstat(name, dir_fd=parent)
    require(stat.S_ISDIR(prior.st_mode))
    fd = held(stack, name, DIRECTORY, parent)
    match(parent, name, prior, fd)
    def recheck():
        with check("reader.directory.invalid"):
            match(parent, name, prior, fd)
    stack.callback(recheck)
    return fd

def capture(path):
    """Return the resolved path and six-field record of one executable."""
    spelling = plain(path)
    resolved = os.path.realpath(path, strict=True)
    physical = plain(resolved)
    st = os.lstat(resolved)
    require(stat.S_ISREG(st.st_mode) and st.st_ino > 0)
    access(resolved, os.X_OK)
    digest, total = hashlib.sha256(), 0
    with contextlib.ExitStack() as stack:
        fd = held(stack, resolved, os.O_RDONLY | SAFE)
        match(None, resolved, st, fd)
        while total <= st.st_size and (chunk := os.read(fd, 65536)):
            digest.update(chunk)
            total += len(chunk)
        end = match(None, resolved, st, fd)
        require(end.st_size == total == st.st_size and end.st_mode == st.st_mode)
        require(os.path.realpath(path, strict=True) == resolved)
        access(resolved, os.X_OK)
    return resolved, f"{spelling.hex()}:{physical.hex()}:{st.st_dev}:{st.st_ino}:{total}:{digest.hexdigest()}"

def verify_bin(path, approved):
    with check("reader.executable.identity"):
        number = r"(?:0|[1-9][0-9]*)"
        require(re.fullmatch(rf"(?:[a-f0-9]{{2}})+:(?:[a-f0-9]{{2}})+:{number}:[1-9][0-9]*:{number}:[a-f0-9]{{64}}", approved))
        require(plain(path).hex() == approved.split(":")[0])
        resolved, identity = capture(path)
        require(identity == approved)
        return resolved

def run_bin(path, approved, args, data=None, wait=15):
    """Run the confirmed executable without a shell. Its output is never shown."""
    source = {"input": data} if data is not None else {"stdin": subprocess.DEVNULL}
    return subprocess.run([verify_bin(path, approved), *args], capture_output=True, timeout=wait, **source)

def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result

def strict_json(raw):
    def constant(_):
        raise ValueError()
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=constant)

def read_file(root, name, limit, private=False):
    """Read one bounded single-link regular file without following a link."""
    def validate(st):
        single_file(st)
        require(st.st_size <= limit)
        if private:
            require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600)
    first = os.lstat(name, dir_fd=root)
    validate(first)
    with contextlib.ExitStack() as stack:
        fd = held(stack, name, os.O_RDONLY | SAFE, root)
        validate(match(root, name, first, fd))
        data = bytearray()
        while len(data) <= limit and (chunk := os.read(fd, min(65536, limit + 1 - len(data)))):
            data.extend(chunk)
        last = match(root, name, first, fd)
        validate(last)
        require(first.st_size == len(data) == last.st_size)
        return bytes(data)

class Home:
    """The selected installation, bound to one open directory."""

    def __init__(self, stack, profile, root_id):
        with check("reader.root.identity"):
            require(profile.endswith("/profile.json"))
            self.path, self.root_id = profile[:-len("/profile.json")], root_id
            require(self.path.startswith("/") and re.fullmatch(r"(?:0|[1-9][0-9]*):[1-9][0-9]*", root_id))
            self.fd = held(stack, self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.recheck()
        with check("reader.path.invalid"):
            plain(self.path)
            self.physical = "/" + os.path.realpath(self.path, strict=True).lstrip("/")
            require(self.physical != "/")
            for name in ("mandates", "state/" + LEDGER, "state/" + WITNESSED + COMPANIONS[-1], POLICY):
                plain(self.join(name))
        self.recheck()
        stack.callback(self.recheck)

    def recheck(self):
        with check("reader.root.identity"):
            st = os.fstat(self.fd)
            require(stat.S_ISDIR(st.st_mode) and f"{st.st_dev}:{st.st_ino}" == self.root_id)
            require(ident(os.stat(self.path)) == ident(st))
            require(ident(os.stat(getattr(self, "physical", self.path))) == ident(st))

    def join(self, name):
        return self.physical + "/" + name

    def prefix(self):
        return f"v1:{self.path.encode('utf-8').hex()}:{self.root_id}:"

    def saved(self):
        """Read the operator record and return the chosen executable and its identity."""
        with check("reader.confirmation.invalid"):
            if leaf(self.fd, RECORD) is None:
                raise Refusal("reader.confirmation.missing")
            raw = read_file(self.fd, RECORD, 65536, private=True).decode("ascii")
            require(raw.count(":") == 9 and raw.startswith(self.prefix()) and raw.find("\n") == len(raw) - 1)
            binding = raw[len(self.prefix()):-1]
            path = bytes.fromhex(binding.split(":")[0]).decode("utf-8")
        verify_bin(path, binding)
        self.recheck()
        return path, binding

def route(spelling):
    """Walk one absolute spelling by metadata alone, as the kernel does.

    Yield for every component its physical holding directory and that directory's status,
    the name, the path, the entry's status or None, and the parts still to walk.
    """
    require(spelling.startswith("/"))
    current, parts, links = "/", spelling.split("/"), 0
    while parts:
        name = parts.pop(0)
        if name in ("", "."):
            continue
        path = os.path.dirname(current) if name == ".." else os.path.join(current, name)
        st = leaf(None, path)
        yield current, os.lstat(current), name, path, st, list(parts)
        if st is None:
            return
        if stat.S_ISLNK(st.st_mode):
            links += 1
            require(links <= 40)
            goal = os.readlink(path)
            parts = goal.split("/") + parts
            current = "/" if goal.startswith("/") else current
        elif stat.S_ISDIR(st.st_mode):
            current = path
        elif parts:
            return

def walk_location(home, location, new):
    """Follow a location by metadata alone and refuse every route to the reserved name."""
    reserved = leaf(home.fd, RECORD)
    target = os.stat(RECORD, dir_fd=home.fd) if reserved else None
    root = ident(os.fstat(home.fd))
    for _, holder, name, _, st, rest in route(location):
        if name == "..":
            continue
        require(ident(holder) != root or name.casefold() != RECORD.casefold())
        if st is None:
            require(new and not rest)
            return
        require(reserved is None or ident(st) != ident(reserved))
        if stat.S_ISLNK(st.st_mode):
            new = new and bool(rest)
        else:
            require(not rest or stat.S_ISDIR(st.st_mode))
    require(target is None or ident(os.stat(location)) != ident(target))

def terminal(stack):
    return held(stack, "/dev/tty", os.O_RDWR | os.O_CLOEXEC)

def show(fd, text):
    data = text.encode("utf-8")
    while data:
        data = data[os.write(fd, data):]

def read_line(fd, limit):
    value = bytearray()
    while len(value) <= limit:
        ch = os.read(fd, 1)
        if ch == b"\n":
            return bytes(value)
        require(ch)
        value.extend(ch)
    raise ValueError()

def confirm(fd, label, value):
    """Show an escaped preview, discard typed-ahead input and require a fresh CONFIRM line."""
    show(fd, label + " = " + json.dumps(value, ensure_ascii=True) + "\n")
    termios.tcdrain(fd)
    termios.tcflush(fd, termios.TCIFLUSH)
    show(fd, "Type CONFIRM now:\n")
    require(read_line(fd, 7) == b"CONFIRM")
HANDFEST_LIB_PY

# The reader takes its operation from argv alone: profile, executable, root
# identity, executable identity and operation, then the reviewed actor only for
# first-ledger. Options starting with two dashes are the separate operator steps.
IFS= read -r -d '' _HF_READER_PY <<'HANDFEST_READER_PY' || :
FIELDS = "principal_name principal_key_id agent_name agent_key_id signer_kind signer_hint mandates_dir ledger_path policy_map_path".split()
SUFFIXES = ("mandates", "state/" + LEDGER, POLICY)
# Operation: result tag, checked destination, leaf that must be absent.
RESTRICTED = {
    "inspect-ledger": ("MISSING-LEDGER-V1", None, "ledger"),
    "inspect-policy": ("MISSING-POLICY-V1", None, "policy"),
    "first-ledger": ("FIRST-LEDGER-V1", "state/" + LEDGER, "ledger"),
    "first-policy": ("FIRST-POLICY-V1", POLICY, "policy"),
    "first-witness": ("FIRST-WITNESS-V1", "state/" + WITNESSED, "witness"),
}

def bounded_key(kid):
    require(kid and "," not in kid and ")" not in kid and not kid.endswith(":<hex>"))
    require(all(unicodedata.category(c) != "Cc" for c in kid))
    require(kid not in ("ed25519:<agent-public-key-hex>", "ed25519:<agent-pub-hex>", "ed25519:<principal-pub-hex>"))
    return kid.encode("utf-8")

def parse_key(chosen, approved, kid):
    """Let the confirmed executable's own formatter accept one public identity."""
    doc = (b'HANDFEST v1\nFROM human "A" (key: ' + bounded_key(kid) + b')\nTO agent "B" (key: fixture:agent)\n'
           b'DELEGATION max 0 hops\nALLOW repo.read\nON repo "fixture"\n')
    done = run_bin(chosen, approved, ["fmt", "/dev/stdin"], doc)
    require(done.returncode == 0 and not done.stderr and done.stdout == doc)

def display_name(name):
    require(name.strip() and all(unicodedata.category(c) != "Cc" and ord(c) not in INVISIBLE for c in name))
    return json.dumps(name, ensure_ascii=False)

def load_profile(home):
    with check("reader.profile.file"):
        raw = read_file(home.fd, "profile.json", 1048576)
    with check("reader.profile.schema"):
        obj = strict_json(raw)
        require(type(obj) is dict and obj.keys() == {*FIELDS, "schema"})
        for value in obj.values():
            require(type(value) is str and value and not any(c in value for c in "\x00\r\n"))
            value.encode("utf-8")
        require(obj["schema"] == "handfest.profile/v1")
        require(obj["signer_kind"] in ("local-ed25519", "ssh-sk", "fido2", "openpgp", "piv", "webauthn-p256"))
        for name in ("principal_name", "agent_name"):
            obj[name] = display_name(obj[name])
        require(obj["principal_key_id"] != obj["agent_key_id"])
        bounded_key(obj["principal_key_id"])
        bounded_key(obj["agent_key_id"])
        if obj["signer_kind"] == "openpgp":
            require(re.fullmatch(r"(?:[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})!?", obj["signer_hint"]))
        else:
            require(obj["signer_hint"].startswith("/"))
    return obj

def same_root(home, value, suffix):
    """Compare a profile path with the bound root by traversal, never by spelling."""
    require(value.startswith("/") and value.endswith("/" + suffix))
    root = os.fstat(home.fd)
    alias, inside = "", False
    for part in value[:-len(suffix) - 1].split("/"):
        require(not inside or part in ("", ".", ".."))
        alias += part + "/"
        inside = ident(os.stat(alias)) == ident(root)
    require(inside)

def absent(parent, base, code):
    """Require a definitely absent database, transaction companions and checkpoint."""
    with check(code):
        for name in (base, *(base + companion for companion in COMPANIONS)):
            require(leaf(parent, name) is None)

def present(parent, name, missing, invalid):
    with check(invalid):
        st = leaf(parent, name)
        if st is None:
            raise Refusal(missing)
        single_file(st)

def operating_files(stack, home, obj, designated):
    with check("reader.path.mismatch"):
        for key, suffix in zip(FIELDS[6:], SUFFIXES):
            same_root(home, obj[key], suffix)
            obj[key] = home.join(suffix)
    with check("reader.directory.invalid"):
        child(stack, home.fd, "mandates")
        state = child(stack, home.fd, "state")
    if designated == "ledger":
        absent(state, LEDGER, "reader.ledger.occupied")
    else:
        present(state, LEDGER, "reader.ledger.missing", "reader.ledger.invalid")
    if designated == "policy":
        with check("reader.policy.occupied"):
            require(leaf(home.fd, POLICY) is None)
    else:
        present(home.fd, POLICY, "reader.policy.missing", "reader.policy.invalid")
    if designated == "witness":
        absent(state, WITNESSED, "reader.witness.occupied")

def reader(stack, args):
    known = len(args) >= 5 and args[4] in ("ordinary", "bootstrap", *RESTRICTED)
    if not known or len(args) != (6 if args[4] == "first-ledger" else 5):
        raise Refusal("reader.operation.invalid")
    profile, chosen, root_id, approved, operation = args[:5]
    actor = args[5] if operation == "first-ledger" else None
    home = Home(stack, profile, root_id)
    verify_bin(chosen, approved)
    with check("reader.profile.file"):
        if leaf(home.fd, "profile.json") is None:
            if operation == "bootstrap":
                sys.exit(3)
            raise Refusal("reader.profile.missing")
    obj = load_profile(home)
    tag, destination, designated = RESTRICTED.get(operation, (None, None, None))
    operating_files(stack, home, obj, designated)
    if actor is not None:
        with check("reader.actor.invalid"):
            bounded_key(actor)
    with check("reader.key.invalid"):
        parse_key(chosen, approved, obj["principal_key_id"])
        parse_key(chosen, approved, obj["agent_key_id"])
    if actor is not None:
        with check("reader.actor.invalid"):
            parse_key(chosen, approved, actor)
            require(actor == obj["agent_key_id"])
    if tag is None:
        return [obj[name] for name in FIELDS]
    return [tag] if destination is None else [tag, home.join(destination)]

def saved_binding(stack, args):
    profile, root_id = args
    return list(Home(stack, profile, root_id).saved())

def confirmed_home(stack, args):
    """Bind the home and require the caller's executable to equal the operator record."""
    profile, chosen, root_id, approved = args
    home = Home(stack, profile, root_id)
    with check("reader.confirmation.invalid"):
        require(home.saved() == (chosen, approved))
    return home, chosen, approved

def provision(stack, args):
    profile, chosen, root_id, approved = args
    home = Home(stack, profile, root_id)
    verify_bin(chosen, approved)
    data = (home.prefix() + approved + "\n").encode("ascii")
    with check("provision.record.occupied"):
        require(leaf(home.fd, RECORD) is None)
    owned = None
    try:
        with check("provision.record.failed"), contextlib.ExitStack() as files:
            require(len(data) <= 65536)
            fd = os.open(RECORD, os.O_WRONLY | os.O_CREAT | os.O_EXCL | SAFE, 0o600, dir_fd=home.fd)
            files.callback(os.close, fd)
            st = os.fstat(fd)
            owned = ident(st)
            os.fchmod(fd, 0o600)
            single_file(match(home.fd, RECORD, st, fd))
            require(os.write(fd, data) == len(data))
        require(home.saved() == (chosen, approved) and ident(os.lstat(RECORD, dir_fd=home.fd)) == owned)
    except BaseException:
        if owned is not None and ident(os.lstat(RECORD, dir_fd=home.fd)) == owned:
            os.unlink(RECORD, dir_fd=home.fd)
        raise
    return []

def audit_ledger(home, state, chosen, approved, write):
    """Audit the selected ledger read-only and, for a writer, prove effective access."""
    path = home.join("state/" + LEDGER)
    with check("reader.audit.failed"):
        first = os.lstat(LEDGER, dir_fd=state)
        single_file(first)
        done = run_bin(chosen, approved, ["audit", "--ledger", path], wait=30)
        require(done.returncode == 0 and not done.stderr)
        obj = strict_json(done.stdout)
        require(type(obj) is dict and obj.get("status") == "ok")
        require(type(obj.get("verified_receipts")) is int and obj["verified_receipts"] >= 0)
    if write:
        with check("reader.access.denied"):
            access(home.join("state"), os.W_OK | os.X_OK)
            access(path, os.R_OK | os.W_OK)
            with contextlib.ExitStack() as files:
                fd = held(files, LEDGER, os.O_RDWR | SAFE, state)
                single_file(match(state, LEDGER, first, fd))
    with check("reader.audit.failed"):
        last = os.lstat(LEDGER, dir_fd=state)
        single_file(last)
        require(ident(first) == ident(last))

def audit(stack, args):
    require(args[4:] in (["read"], ["write"]))
    home, chosen, approved = confirmed_home(stack, args[:4])
    with check("reader.directory.invalid"):
        state = child(stack, home.fd, "state")
    audit_ledger(home, state, chosen, approved, args[4] == "write")
    return []

def no_worktree(path):
    with check("setup.worktree.refused"):
        while True:
            require(leaf(None, os.path.join(path, ".git")) is None)
            if path == "/":
                return
            path = os.path.dirname(path)

def setup_state(home, state, chosen, approved):
    """Allow only a fresh database or an audited ledger this operator can write."""
    if leaf(state, LEDGER) is None:
        absent(state, LEDGER, "setup.ledger.remnant")
        with check("reader.access.denied"):
            access(home.join("state"), os.W_OK | os.X_OK)
    else:
        audit_ledger(home, state, chosen, approved, True)

def setup_agent(stack, home, reuse):
    """Return the default agent entry after a definite absence or a confirmed reuse."""
    with check("setup.agent.refused"):
        first = leaf(home.fd, "agent.key.json")
        require((first is not None) == reuse)
        if first is not None:
            single_file(first)
            confirm(terminal(stack), "Reuse existing agent in this installation", [home.path, home.root_id, ident(first)])
            last = os.lstat("agent.key.json", dir_fd=home.fd)
            single_file(last)
            require(ident(first) == ident(last))

def setup(stack, args):
    """Release the one checked init directory for a home without a profile."""
    reuse = args[5:] == ["--reuse-agent"]
    require(len(args) == 5 or (len(args) == 6 and reuse))
    home, chosen, approved = confirmed_home(stack, args[:4])
    with check("setup.directory.refused"):
        require(leaf(home.fd, "profile.json") is None)
        plain(args[4])
        require("/" + args[4].lstrip("/") == home.physical and os.path.samefile(args[4], home.physical))
        access(home.physical, os.W_OK | os.X_OK)
    no_worktree(home.physical)
    for name in ("mandates", "state", "hooks", "templates"):
        with check("setup.directory.refused"):
            found = leaf(home.fd, name) is not None
            fd = child(stack, home.fd, name) if found else None
        if found:
            no_worktree(home.join(name))
        if found and name == "state":
            setup_state(home, fd, chosen, approved)
    setup_agent(stack, home, reuse)
    with check("setup.directory.refused"):
        require(leaf(home.fd, "profile.json") is None)
    return [home.physical]

def location(stack, args):
    """Refuse an agent or signer location that reaches the operator record."""
    with check("setup.reader-name.reserved"):
        try:
            profile, root_id, mode, *paths = args
            require(mode in ("existing", "new") and paths)
            home = Home(stack, profile, root_id)
            for path in paths:
                walk_location(home, path, mode == "new")
        except Refusal:
            raise ValueError() from None
    return []

def anchor(stack, args):
    """Return one human file operand as physical parent plus its unchanged final name."""
    profile, root_id, kind, path = args
    home = Home(stack, profile, root_id)
    with check("setup.file.invalid"):
        require(kind in ("principal", "ssh", "agent", "new") and not any(c in path for c in "\x00\r\n"))
        parent, base = os.path.split(path)
        require(base not in ("", ".", ".."))
        physical = "/" + os.path.realpath(parent or ".", strict=True).lstrip("/")
        require(os.path.samefile(physical, parent or "."))
        result = physical.rstrip("/") + "/" + base
        require(not any(c in result for c in "\x00\r\n"))
        result.encode("utf-8")
        public = "" if kind != "ssh" or base.endswith(".pub") else ".pub"
        if kind == "new":
            require(leaf(None, result) is None)
        else:
            require(stat.S_ISREG(os.stat(result + public).st_mode) and os.path.samefile(result + public, path + public))
        if kind == "agent":
            single_file(os.lstat(result))
    with check("setup.reader-name.reserved"):
        walk_location(home, result, kind in ("new", "ssh"))
        walk_location(home, result + public, kind == "new")
        if kind == "ssh" and base.endswith(".pub"):
            walk_location(home, result[:-4], True)
    return [result]

def identity(stack, args):
    path, = args
    with check("reader.executable.identity"):
        return [capture(path)[1]]

def transfer(stack, args):
    """Receive one printable path record on the terminal and confirm it afresh."""
    role, = args
    require(role in ("home", "checkout", "binary", "principal", "agent", "draft", "destination"))
    with check("transfer.record.invalid"):
        fd = terminal(stack)
        size = read_line(fd, 6)
        require(re.fullmatch(rb"[1-9][0-9]*", size) and int(size) <= 65536)
        data = bytearray()
        while (part := read_line(fd, 128)) != b".":
            require(re.fullmatch(rb"(?:[a-f0-9]{2})+", part))
            data.extend(bytes.fromhex(part.decode("ascii")))
            require(len(data) <= int(size))
        path = data.decode("utf-8")
        require(len(data) == int(size) and not any(c in path for c in "\x00\r\n"))
        if role in ("home", "checkout"):
            plain(path)
            require(os.path.isdir(path))
        elif role == "binary":
            capture(path)
        else:
            require(os.path.basename(path) not in ("", ".", ".."))
            require(os.path.isdir(os.path.dirname(path) or "."))
    with check("transfer.confirmation.missing"):
        confirm(fd, role, path)
    return [path]

STEPS = {"--identity": identity, "--transfer": transfer, "--location": location, "--anchor": anchor,
         "--lookup": saved_binding, "--provision": provision, "--audit": audit, "--setup": setup}

def main(args):
    step = STEPS.get(args[0]) if args else None
    with contextlib.ExitStack() as stack:
        output = step(stack, args[1:]) if step else reader(stack, args)
    data = "".join(value + "\n" for value in output).encode("utf-8")
    require(data.count(b"\n") == len(output))
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()

try:
    main(sys.argv[1:])
except Refusal as refusal:
    sys.exit(str(refusal))
except (Exception, KeyboardInterrupt):
    sys.exit("reader.internal")
HANDFEST_READER_PY

_hf_refuse() {
  printf '%s\n' "$1" >&2
  return 1
}
# Run one program with the shared checks and accept only COUNT nonempty lines
# before the end marker. The program text is always given by its caller.
_hf_run() {
  local count="$1" program="$2" raw line rc=0
  local -a got=()
  shift 2
  _hf_lines=()
  raw="$(python3 -I - "$@" <<<"${_HF_LIB_PY}${program}" && printf '%s' END-PROFILE-V1)" || rc=$?
  [[ "$rc" == 0 ]] || return "$rc"
  while IFS= read -r line; do got+=("$line"); done <<<"$raw"
  [[ "${#got[@]}" == "$((count + 1))" && "${got[count]}" == END-PROFILE-V1 ]] || { _hf_refuse reader.result.invalid; return 1; }
  for line in "${got[@]}"; do
    [[ -n "$line" ]] || { _hf_refuse reader.result.invalid; return 1; }
  done
  [[ "$count" == 0 ]] || _hf_lines=("${got[@]:0:count}")
}
_hf_call() {
  local count="$1"
  shift
  _hf_run "$count" "$_HF_READER_PY" "$@"
}

# Standalone steps. They need neither assignment.
# In the trusted source shell encode a path as printable data.
handfest_encode_path() {
  [[ $# == 1 && -n "$1" ]] || return 1
  python3 -I - "$1" <<'HANDFEST_ENCODE'
import os, sys
data = os.fsencode(sys.argv[1])
if not 0 < len(data) <= 65536:
    sys.exit(1)
print(len(data))
for i in range(0, len(data), 64):
    print(data[i:i+64].hex())
print(".")
HANDFEST_ENCODE
}
# Keep a relative operand that starts with a dash from reading as an option.
handfest_file_arg() {
  unset handfest_arg
  [[ $# == 1 && -n "$1" ]] || return 1
  if [[ "$1" == -* ]]; then handfest_arg="./$1"; else handfest_arg="$1"; fi
}
# Receive that data in the operator terminal and confirm it. Sets handfest_path.
handfest_receive_path() {
  unset handfest_path
  local -a _hf_lines=()
  [[ $# == 1 ]] && _hf_call 1 --transfer "$1" || return 1
  handfest_path="${_hf_lines[0]}"
}
# Print six public fields for an independent comparison. Sets handfest_captured_id.
handfest_capture_identity() {
  unset handfest_captured_id
  local -a _hf_lines=()
  [[ $# == 1 ]] && _hf_call 1 --identity "$1" || return 1
  handfest_captured_id="${_hf_lines[0]}"
}

# Bound steps. Both assignments and the operator record must match.
_hf_clear() {
  unset handfest_bin handfest_bin_id profile_path handfest_init_dir handfest_first_path
  unset principal_name_q principal_key_id agent_name_q agent_key_id signer_kind signer_hint
  unset mandates_dir ledger_path policy_map_path
}
_hf_bound() {
  [[ -n "${handfest_home-}" && -n "${handfest_root_id-}" ]] || _hf_refuse reader.root.identity
}
# HANDFEST_READER_PROVISION_BEGIN
# Operator only. Stop readers and confirm the exact six fields independently first.
handfest_provision() {
  local -a _hf_lines=()
  [[ $# == 2 && -n "$1" && -n "$2" ]] || return 1
  _hf_bound && _hf_call 0 --provision "$handfest_home/profile.json" "$1" "$handfest_root_id" "$2"
}
# HANDFEST_READER_PROVISION_END
# HANDFEST_READER_PRELUDE_BEGIN
# Load the operator record, then run one operation. The caller declares bin, id and _hf_lines.
_hf_operation() {
  local count="$1"
  shift
  _hf_clear
  _hf_bound && _hf_call 2 --lookup "$handfest_home/profile.json" "$handfest_root_id" || return 1
  bin="${_hf_lines[0]}" id="${_hf_lines[1]}"
  _hf_call "$count" "$handfest_home/profile.json" "$bin" "$handfest_root_id" "$id" "$@"
}
_hf_publish() {
  profile_path="$handfest_home/profile.json" handfest_bin="$bin" handfest_bin_id="$id"
  principal_name_q="${_hf_lines[0]}" principal_key_id="${_hf_lines[1]}"
  agent_name_q="${_hf_lines[2]}" agent_key_id="${_hf_lines[3]}"
  signer_kind="${_hf_lines[4]}" signer_hint="${_hf_lines[5]}"
  mandates_dir="${_hf_lines[6]}" ledger_path="${_hf_lines[7]}" policy_map_path="${_hf_lines[8]}"
}
# Public fields for prefill and adoption. Every operating input must exist.
handfest_load_public() {
  local bin id
  local -a _hf_lines=()
  _hf_clear
  [[ $# == 0 ]] && _hf_operation 9 ordinary || return 1
  _hf_publish
}
_hf_load_audited() {
  local bin id
  local -a _hf_lines=() fields=()
  _hf_operation 9 ordinary || return 1
  fields=("${_hf_lines[@]}")
  _hf_call 0 --audit "$handfest_home/profile.json" "$bin" "$handfest_root_id" "$id" "$1" || return 1
  _hf_lines=("${fields[@]}")
  _hf_publish
}
# The same fields after a read-only audit of the selected ledger.
handfest_load_audited() { _hf_load_audited read; }
# The same fields when this operator can also write that ledger. For revocation.
handfest_load_writable() { _hf_load_audited write; }
# HANDFEST_READER_PRELUDE_END

# Setup inspection. Each reports one missing file and permits nothing.
_hf_inspect() {
  local bin id
  local -a _hf_lines=()
  _hf_operation 1 "$1" || return 1
  [[ "${_hf_lines[0]}" == "$2" ]] || _hf_refuse reader.result.invalid
}
handfest_inspect_ledger() { _hf_inspect inspect-ledger MISSING-LEDGER-V1; }
handfest_inspect_policy() { _hf_inspect inspect-policy MISSING-POLICY-V1; }
# First writes. Human only, after independent first-use history and fresh consent.
# Each sets handfest_first_path to its single checked destination.
_hf_first() {
  local tag="$1" suffix="$2" bin id path
  local -a _hf_lines=()
  shift 2
  _hf_operation 2 "$@" || return 1
  path="${_hf_lines[1]}"
  [[ "${_hf_lines[0]}" == "$tag" && "$path" == /*"/$suffix" && "${path%"/$suffix"}" -ef "$handfest_home" ]] ||
    { _hf_refuse reader.result.invalid; return 1; }
  handfest_bin="$bin" handfest_bin_id="$id" handfest_first_path="$path"
}
handfest_first_ledger() {
  _hf_clear
  [[ $# == 1 ]] || { _hf_refuse reader.actor.invalid; return 1; }
  _hf_first FIRST-LEDGER-V1 state/handfest-ledger.sqlite first-ledger "$1"
}
handfest_first_policy() { _hf_first FIRST-POLICY-V1 policy-map.json first-policy; }
handfest_first_witness() { _hf_first FIRST-WITNESS-V1 state/witnessed-ledger.sqlite first-witness; }

# HANDFEST_BOOTSTRAP_CHECK_BEGIN
# Refuse a proposed agent or signer file that reaches the reserved record name.
# Pass existing or new, then each absolute location and public companion.
handfest_check_location() {
  local -a _hf_lines=()
  [[ $# -ge 2 && -n "${handfest_home-}" && -n "${handfest_root_id-}" ]] ||
    { _hf_refuse setup.reader-name.reserved; return 1; }
  _hf_call 0 --location "$handfest_home/profile.json" "$handfest_root_id" "$@"
}
# Set handfest_file to one checked absolute operand with a physical parent.
# KIND is principal, ssh, agent or new. Then PATH, which may be relative.
handfest_anchor_file() {
  local -a _hf_lines=()
  unset handfest_file
  [[ $# == 2 ]] && _hf_bound || return 1
  _hf_call 1 --anchor "$handfest_home/profile.json" "$handfest_root_id" "$1" "$2" || return 1
  handfest_file="${_hf_lines[0]}"
}
# Human only. Sets handfest_init_dir when the selected home has no profile.
# The optional --reuse-agent needs a fresh terminal confirmation.
handfest_prepare_init() {
  local bin id physical rc=0
  local -a _hf_lines=()
  _hf_clear
  [[ $# == 0 || ( $# == 1 && "$1" == --reuse-agent ) ]] || return 1
  _hf_operation 9 bootstrap || rc=$?
  [[ "$rc" == 3 ]] || { [[ "$rc" != 0 ]] || _hf_refuse setup.profile.present; return 1; }
  physical="$(CDPATH= cd -P -- "$handfest_home" && pwd -P && printf '.')" || return 1
  physical="${physical%$'\n.'}"
  _hf_call 1 --setup "$handfest_home/profile.json" "$bin" "$handfest_root_id" "$id" "$physical" "$@" || return 1
  handfest_bin="$bin" handfest_bin_id="$id" handfest_init_dir="${_hf_lines[0]}"
}
# HANDFEST_BOOTSTRAP_CHECK_END
