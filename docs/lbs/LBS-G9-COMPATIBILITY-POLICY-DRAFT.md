# LBS CompatibilityPolicy — G9 DRAFT (historical-only / no-migration)

> **DRAFT — UNSIGNED — NOT ADOPTED — NOT IN EFFECT.**
> This is an unsigned preparation artifact for owner review. It is not
> adopted, not signed, and has no effect. Nothing in this document
> authorizes migration, re-sealing, decoding under new semantics, or any
> change to historical bytes or meanings.
> **Q6 remains GATE FAIL. G8 and G9 remain OPEN** until the owner actually
> reviews and signs.

Companion artifacts (factual references only):

- Inventory: `docs/lbs/LBS-G9-HISTORICAL-SCHEMA-INVENTORY.md` (same draft series;
  generated from base commit below).
- Base commit: `7f27ea3c5de3ae3565c38ccc8a78dd2442759f40`.
- Design spec (not adopted): `LBS-CONSOLIDATED-SPEC-REV3-DRAFT-2026-12-31.md`,
  SHA-256 `b6b027e035f8d9f7539891888169cf1b4cd4de7e1548c7027bd9428183d8d250` (128975 bytes)
  (command: `sha256sum LBS-CONSOLIDATED-SPEC-REV3-DRAFT-2026-12-31.md`).
  No reference or sign-off carries over from the superseded REV2 digest.

## Draft policy clauses (for owner review — not in effect)

1. **Historical bytes unchanged.** Existing LBS v1 record bytes retain
   their exact present meaning and SHA-256. They are never decoded as
   successor (`lbs-consolidated-design-v1`) types, re-signed under new
   semantics, or compared as if fields were equivalent.
2. **No migration.** No migration of historical records is performed,
   authorized, or scheduled by this draft. Legacy types listed in the
   companion inventory remain historical-only.
3. **No re-sealing.** No record is re-sealed under a new schema, domain,
   or signature scheme by virtue of this draft.
4. **No invented evidence.** No migration record, review, authority, or
   provenance is invented. A migration record, if one were ever created,
   documents a reviewed transformation only; it does not supply absent
   source, decision, consent, or Registration evidence.
5. **W1 unchanged.** W1 serialization, contract, and field meanings are
   unchanged by this draft; no LBS result populates any W1 field
   (including K13 semantics).
6. **Fail-closed default.** Any future proposal that would decode,
   transform, or re-seal historical bytes is rejected by default unless
   and until the process in clause 7 is completed and separately
   authorized.

## If migration is ever needed (future process — not authorized here)

A migration would require, at minimum, all of the following, none of
which this draft grants:

- An explicit, reviewed `MigrationRecord` binding old type/version/seal,
  new type/version/seal, source provenance refs, the compatibility
  policy under which it was made, independent review refs, the
  authorizing `MigrationAuthority`, and a timestamp — signed by an
  authorized migration authority and externally reviewed.
- A separate, explicit owner authorization for that migration (this
  draft is not that authorization).
- An approved compatibility matrix/policy (the signed version of a
  document of this kind) adopted before any migration event exists.

Until each of those exists and is independently reviewed, the correct
handling of every historical record is: **retain bytes and meaning
unchanged; do not migrate, decode-as-successor, or re-seal.**

## Owner review / signature (ALL FIELDS INTENTIONALLY BLANK)

- Policy owner (name/identity): ______________________________________
- Independent reviewer (name/identity): _____________________________ 
- Reviewer signature: _________________________________________________
- Owner signature: ____________________________________________________
- Date signed: ________________________________________________________

## Status

DRAFT — UNSIGNED — NOT ADOPTED — NOT IN EFFECT. Q6 remains GATE FAIL.
G9 remains OPEN. This draft makes no claim of adoption, signature, or
effect, and authorizes no migration.
