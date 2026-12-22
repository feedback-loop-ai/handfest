INSERT INTO revocations (
    seq, prev_entry_hash, entry_hash, revocation_id, canonical_words,
    anchor_id, assurance, actor_kind, signer_key,
    valid_from, valid_until, signature_hex
) VALUES (
    1,
    NULL,
    'sha256:c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0',
    'sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7',
    'HANDFEST REVOKE v1
BY human "Élodie🌲" (key: ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc)
TARGET mandate sha256:36114a7dcd1818dfe0afbcffdf888726019136b8fa878ccfbd8a418bb5928efa
EFFECTIVE 2026-11-24T18:00:00Z
REASON "hf107 baseline revocation"
',
    'hf107-anchor-é🌲',
    'local_key',
    'human',
    'ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc',
    1795543200,
    1795568400,
    'b01ffeeae887df5bc901e982fb08ea0845e4c2ea72c9b5a072e031fa3067cc60d85f511ff0689cd90960375f5842723ba001940b717bf4d5f0a58149a7710e02'
);
DELETE FROM sqlite_sequence WHERE name = 'revocations';
INSERT INTO sqlite_sequence (name, seq) VALUES ('revocations', 1);
