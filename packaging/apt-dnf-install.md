# APT and DNF installation, not offered for v0.1.0

**Neither repository is offered for `v0.1.0`, and neither exists.** These recipes are kept for the day the repositories are switched on. The packaging suite still runs them against stand-ins. [How to switch them on](README.md#switching-apt-and-dnf-on)

### Linux — Debian / Ubuntu (APT, glibc `>= 2.39`)
```bash
tmp=$(mktemp) \
  && curl -fsSL https://feedback-loop-ai.github.io/handfest/handfest-archive-keyring.asc -o "$tmp" \
  && sudo install -d -m 0755 /usr/share/keyrings \
  && sudo install -m 0644 "$tmp" /usr/share/keyrings/handfest-archive-keyring.asc \
  && rm -f "$tmp" \
  && echo "deb [signed-by=/usr/share/keyrings/handfest-archive-keyring.asc] https://feedback-loop-ai.github.io/handfest/apt stable main" \
    | sudo tee /etc/apt/sources.list.d/handfest.list >/dev/null \
  && sudo chmod 0644 /etc/apt/sources.list.d/handfest.list \
  && sudo apt-get update \
  && sudo apt-get install -y handfest
```

### Linux — Fedora / RHEL / openSUSE (DNF, glibc `>= 2.39`)
```bash
tmp=$(mktemp) \
  && curl -fsSL https://feedback-loop-ai.github.io/handfest/rpm/handfest.repo -o "$tmp" \
  && sudo install -m 0644 "$tmp" /etc/yum.repos.d/handfest.repo \
  && rm -f "$tmp" \
  && sudo dnf install -y handfest
```
