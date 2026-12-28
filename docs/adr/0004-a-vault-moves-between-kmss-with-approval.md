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
files are destroyed: until then whoever has those has the KEKs. So the vault records with
`key-set forgotten` that they are gone, and `request-switch` and
`switch` refuse before that. It is the operator's statement: the command sees the variables
it was given and no backup. A first set begins without it.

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

Each wrapped key names, inside its seal, the public key of its KMS's approver, the place
of its KMS key, and the previous KMS's approver with the number of the move. The place is
a digest of the KMS, the key's name, the address and the certificates in the CA file.
Without it, settings that name somebody's own server would open the keys as long as that
server passes everything on, and a rotation through it would take the vault there. So a vault that has a previous KMS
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

The approver's KMS key must be one that neither the vault nor a custodian may use. Our
programs cannot see that: it is in the KMS's policy, and is the whole separation.

### Moving

| | Where | |
|---|---|---|
| 1 | vault host | `key-set request-switch` with the target's settings prints the request |
| 2 | approver of the KMS in use | `key-set approve` shows it in words, and signs it after a yes |
| 3 | vault host | `key-set switch -approval` wraps every key under the target, opens each again and compares. Nothing has changed yet |
| 4 | vault host | `key-set activate`, and a restart |

The approval covers the vault, the exact set it leaves (a digest of it and of its history,
which has every move the vault came back from), the target's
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

### The CA of a KMS

A CA is part of the place. When a KMS gets its certificate from another CA, the vault
moves to the same KMS with another CA file, which the approver signs:

1. before the KMS changes, to a file with the present CA and the next one;
2. after it, to a file with the next one alone, if the old one is to go.

If the pinned CA ends first, the vault runs on and does not start again. `check` and
`status` say so from 90 days before, for the previous KMS too. For a KMS on the owner's
own network name a CA file: without one it is verified with the system's roots, and then
any public CA can speak for it. Renewing a credential changes no place and needs nobody.

### An identity that belongs to the machine

On a cloud the KMS can take the login the platform gives the machine or the pod. The
vault, the custodian and both sides of a move are then one login. The move is as safe:
it rests on the approver's signature, whose key that login must not be able to use. The
custodian is no longer somebody else, so whoever has the vault host can wrap keys as
well, and `key-set` says so when it happens. Use a credential of their own for the
custodian where that matters.

### Every command

All take one lock on the key directory. What prepares opens every key it wrote with the
vault's own identity and compares it. `activate` is where a change happens.

| Command | Takes | Checks it against | So it is no way round, because |
|---|---|---|---|
| `init` | the keys in hex, a target, its approver's signed test | that there is no set yet | whoever runs it has the keys in the clear |
| `request-switch`, `request-retire` | a target | the set in use, which has to open | it only writes a question |
| `approve` | a request | the approver named in it | it runs where the approver's key is, after a yes |
| `switch` | a target, a custodian, an approval | the approval against the pin in the keys, the open request, the expiry, the set in use, and every part of the target; the custodian's place against the target's | anything not in the approval is a refusal |
| `retire` | an approval | the pin of the previous KMS in the keys, the vault and the move; and, if that KMS answers, that its set has the same keys | another vault's or an earlier move's names something else |
| `back` | nothing | the previous set against the pin in the keys in use, and that nobody retired it | it goes only where the vault was; the move it undoes is then in the set's history, so its approval is of a vault that is no more |
| `add`, `rewrap` | a custodian, and the previous KMS's | their places against the ones in the keys | they wrap where the vault is already |
| `remove` | versions | the database: no row is under one. The newest stays | it wraps nothing |
| `identity` | a credential, for either KMS | its place against the one in the keys; it has to open them | the same KMS, by another credential |
| `activate` | a prepared directory | that it opens, with every key that the set in use has and the same ones, and so for the previous set; that it was made from the state there is now; and again the approval, its expiry and the open request, or that the previous KMS is not retired | a directory kept from before, or from a copy, is of another state |
| `tidy` | nothing | that the set in use opens, and that each key of an earlier one is in it, compared and not by name; for one that was removed, that the database says once more that no row needs it | it removes files only. A vault that was not restarted since `remove` goes on writing rows under that version, so restart it first |
| `check`, `status`, `digest` | nothing | | they change nothing |

There is no command from a KMS to hex files.

### A set that cannot be compared

A key that is stored byte for byte as in the other set needs no second opening. Every other one does, and the KMS of
that set has to answer. When it does not, `activate` changes nothing and `tidy` keeps the earlier set and says why. **That
a KMS is silent is no reason to delete anything.**

- `back` needs no word: the way back is compared with the previous set, as the KMS in use may be what is lost.
- A KMS that is lost for good: a person states that with `-kms-lost` and the name of the directory, to `activate` for the
  set in use and to `tidy` for an earlier one. Nothing can check it, so it counts for that one set. It does not help a set
  that opens to another key, a prepared set or a set in use that does not open, or an earlier set whose KMS is the one in
  use: that has just answered.
- A set in use that turns out damaged: the vault does not start on it, and `tidy` deletes nothing. If an earlier directory
  is there, stop the vault, let the link `active` name that one again, see with `check` that it
  opens, and with `artio-keyringd -check-keks` that it has every version that rows are under: one may have been added since.

### A vault whose database keeps a record of its key versions

Artio Custody is one. It uses the same package and gives its command more to ask
(`set.Command`; of these the Keyring has only the one about another copy):

- `add` makes a version above every one the set has, had, or that the database knows of. An
  older set that was put back would else give a used number to another key.
- `activate` tells the database first which keys come and which go, and stops if it objects.
- `remove` takes the newest version as well, if the database says that it was never in use.
  The last key of a kind stays.
- No move to another KMS begins while the keys have another copy outside any KMS, which no
  approver is asked for. `forgotten` records that it was destroyed.
- `check -kind` opens one kind of key, where each service has a login for its own.

## What it does not do

It is a rule of Artio's programs. The vault's identity with its set opens the KEKs, also
in someone else's code on another machine: bind that identity to the vault host's address
where the KMS can. Root on a running host can read the KEKs from memory or replace the
program.

A previous KMS that is kept is a recovery path and a second way in; its approver can go
back and move the vault elsewhere. Which matters more is the owner's to decide.

A read-only site has a set of its own, copied by hand for now. Retire a KMS when every
site has left it.

`tidy` cannot tell whether the vault was started again since `remove`. One that was not can
write its first row under the old version after the database was asked. So restart first.
Open, and planned: the database keeps the versions with a mark for a retired one, each of
the three statements that write under a KEK has "not retired" as a condition, and `remove`
sets the mark, waits for the writes under way, and then reads the rows. No restart has to be
proved then. Artio Custody does this.

A new KEK gets the number after the highest one in the set. A set that was put back from an older
copy does not know of a later one, so a new KEK can take a number that rows already use, and the
rows of the two cannot be told apart. `kms/set` has a hook against it, `Highest`, which asks the
database; Artio Custody's `tok-keys` sets it, and `artio-keyringd key-set` does not. Open, and
planned: it does, with the highest version in `subject` and in `retained_copy`. The start's check
of the KEKs against rows is what notices it until then, after the KEK was made.

A move needs both KMSs. It is planned work and no way out of a KMS that is lost; `back`
is.

Recommended and not enforced: separate administrators for the two KMSs; no right to
delete keys for the vault, the custodian or the approver; a waiting period for deletion;
copies of the sets and of the database that cannot be altered. The expiry is checked on
the vault host's clock.
