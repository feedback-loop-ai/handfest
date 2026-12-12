# HF-901 data model

## State and constraints

| Transient state | Invariant |
| --- | --- |
| Synthetic fixture key and derived KeyId | A fixed software Ed25519 seed yields canonical public bytes and `ssh-sk-ed25519:<lowercase hex>`. Derive the expected identifier from the fixture key, independently of lookup output. `Passkey` comes from the existing anchor contract. |
| Temporary paths | Each resolver and case has its own disposable paths. The direct filename ends in `.pub`. The handle is a readable, nonempty regular file with synthetic bytes. Its valid public companion is exactly `<handle>.pub`. The orphan has the same readable handle shape and no companion. Use fresh files for the intentionally read and untouched controls. |
| Access observation | Record the effective armed access time after all writes. Accept only if the positive controls advance and the untouched control remains equal. Handle success requires `companion_after > companion_before` and `handle_after == handle_before`. Orphan refusal requires `handle_after == handle_before`. Snapshot using metadata before any signing or other content access. |
| Public-key line | SSH type and standard Base64 blob are textual fields. Preserve raw bytes in the optional comment. Use the existing valid fixture and existing refusal cases for control bytes, missing fields, weak keys, non-canonical encodings and invalid points. |
| SSHSIG envelope and negative pair | Use the existing fixed fixture key, application and counter. The valid mandate signature includes flags `0x05` in the signed bytes. The paired refusal keeps the envelope, bound key, encoding and UP+UV flags valid and changes one signed input only. Inner framing controls truncate only inner fields while preserving outer lengths. |
| Fake command inputs and outputs | Arguments retain the original signing pathname, namespace and command. The fake consumes an exact expected payload and emits the existing armor. The CLI end-to-end test builds its own temporary directory whose path contains a literal dollar sign followed by a name. Set the fake `PATH` and remove `cache` only in the sign child's environment so a literal dollar sign followed by a name is a deterministic shell-quoting check. |
| Ruling evidence | One Markdown entry per member finding retains member, original severity, source and test locators, exact replay command, observed assertion, passing or sensitivity control, disposition and limits. Record actual platform, gate outcomes and the tested implementation revision locally. |

Temporary files are test-owned and cleaned with their directories. The evidence record is the only new durable output. No public format, ledger schema or migration applies.
