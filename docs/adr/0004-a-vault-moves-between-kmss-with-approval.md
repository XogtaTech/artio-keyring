# 4. A vault moves between KMSs, with the approval of the one it leaves

Proposed, 2026-12-25. Needs the owner's security review before merge.

## Context

A vault whose KEKs a KMS opens ([ADR 0003](0003-keks-are-wrapped-by-a-kms.md)) may have
to leave it: a key server is replaced, or a cloud is. Two things then matter. A KMS that
is lost, or encrypted by an attacker, must not take the vault with it, so there has to be
a way back. And someone who takes over the vault host and the operator's machine must not
be able to move the vault to a KMS of their own and lock its owner out.

## Decision

**Through Artio, nobody moves a vault to another KMS, or retires the previous one,
without a signature by the approver of the KMS it leaves.** This starts once the hex
files are destroyed: until then whoever has those has the KEKs.

### Key sets

A set is one directory: `set.json` (vault, KMS, its key for each kind), a file for each
wrapped key, `identity/`, and for a set made by a move the signed approval. The vault
reads one link:

```
kms/active -> <name>/current/    the set in use
                     previous/   the one the vault came from, while it is kept
```

Every change builds another `<name>`, opens every key in it with the vault's own identity
and compares it, and moves the link once. Nothing is written to a directory the link
names. Killed at any step, the vault has the set it had. A start reads `current` alone;
if the previous one is missing and was not retired, it warns.

### The keys say who decides

Each wrapped key names, inside its seal, the public key of its KMS's approver, and that
of the previous KMS's with the number of the move. So a vault that has a previous KMS
cannot be made to forget it by deleting files or restoring an older copy. A set may have
keys with and without one same previous KMS, because a key made after it was retired no
longer names it, and no other mix. No command takes an approver as a flag for a vault
that has one.

### The approver

An approver has an Ed25519 key, whose private half is wrapped under a KMS key that only
their identity may use. Before a vault is tied to an approver, that key signs a test
message. Whoever has opened the private half once can have kept it: when an approver
leaves, the vault moves to a new approver key, by the same steps with the same KMS, and
then that KMS retires the old version of the approver's KMS key.

### Moving

| | Where | |
|---|---|---|
| 1 | vault host | `key-set request-switch` with the target's settings prints the request |
| 2 | approver of the KMS in use | `key-set approve` shows it in words, and signs it after a yes |
| 3 | vault host | `key-set switch -approval` wraps every key under the target, opens each again and compares. Nothing has changed yet |
| 4 | vault host | `key-set activate`, and a restart |

The approval covers the vault, the exact set it leaves (a digest of it), the target's
KMS, and for each kind its key, where that key is and the CA it is verified with, the
target's approver, an expiry and a random number. The host accepts it once, for the
request that is open there. The first move, from hex, has no approver to ask: whoever
runs it has the keys in the clear.

`key-set back` returns to the previous set. It needs that KMS alone, not the new one, and
no approval. The set it leaves is given up: it stands in the way of nothing, and going
there again is a new move. Every key made since the move is in both sets, so none is
lost.

### While the previous KMS is kept

- `check` opens every key through both. A previous KMS that does not answer is a warning.
- A new key is wrapped under both, or none is made.
- A third KMS is refused.
- `retire`, with its approver's signature, ends this. The signature names the vault, that
  approver and that move, and stays in the set; a rotation in between does not void it.
  Afterwards there is no way back, whatever is restored. It works with the previous KMS
  gone, as long as its approver can sign.
- **A previous KMS that is gone and not retired leaves the vault running and its KEKs
  not rotatable.** There is no override, because one would be the way around the approver.
  Retire a KMS before it is decommissioned.

There is no command from a KMS to hex files.

## What it does not do

It is a rule of Artio's programs. The vault's identity with its set opens the KEKs, also
in someone else's code on another machine: bind that identity to the vault host's address
where the KMS can. Root on a running host can read the KEKs from memory or replace the
program.

A previous KMS that is kept is a recovery path and a second way in; its approver can go
back and move the vault elsewhere. Which matters more is the owner's to decide.

A read-only site has a set of its own. Retire a KMS when every site has left it.

A move needs both KMSs. It is planned work and no way out of a KMS that is lost; `back`
is.

Recommended and not enforced: separate administrators for the two KMSs; no right to
delete keys for the vault, the custodian or the approver; a waiting period for deletion;
copies of the sets and of the database that cannot be altered. The expiry is checked on
the vault host's clock.
