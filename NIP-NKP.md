# Numeric Key Pairing
 
**NIP-NKP — Numeric Key Pairing.** Also known as **Glue Codes**. Provisional inner event kind: `1273`, carried inside NIP-59 gift wraps.
 
**Glue Codes** is a decentralized, PIN-style **pairing** protocol. Two peers who can share a brief out-of-band moment (in person, a voice call, or simply a displayed code — a vending-machine screen, a checkout page) bootstrap a **mutually-authenticated shared key** and learn **each other's real public keys** — with **no central operator**, no QR scanning needed, and no comparing of long gibberish strings. The only things a human ever handles are two short numbers (three if someone else joins).
 
**Scope.** NKP is a protocol for anything. Its core is simply **pairing**: at the end, each peer knows the other's verified public key. From there the peers can stop, continue a short-lived **session** carrying any data they like, or **hand off** to any other protocol (DMs, follows, payments, …). See §3a.
 
**Uses.** Exchanging or verifying contacts (pure pairing, then hand off to DMs or a follow); a payment request, note or link sent in a short session; device authorization and NIP-46 remote signing, where a session message carries the grant and the identity binding tells the signer exactly which client key it authorized.
 
---
 
## 0. Roles & terminology
 
| role | what it does |
|---|---|
| **peer_initiator** | generates the code, posts a commitment first and reveals its share later, reads (or shows) both the code and the `PairTag` |
| **peer_responder** | types in the code, posts its share, types in the `PairTag` it hears |
| **peer_attacker** | anyone on the relay; may post its own shares or relay others', posing as either side |
 
Both peers want the same outcome; "initiator / responder" is only ordering, not privilege.
 
The goal of a successful pairing:
 
> Both peers hold the **same secret key `K`** and each other's **verified public key**, bound to that `K`. A network attacker — who can read, copy, flood and relay everything — can neither learn `K` nor sit between them, nor make the responder accept a false pairing. The initiator always learns the true npub of whoever completed the pairing: if an overhearer finished first, that is who it sees, under their own key, never someone else's.
 
---
 
## 1. What problem this solves
 
Pairing two parties with no prior relationship and no trusted third party usually means a QR scan (needs a camera; awkward over a call) or comparing a long fingerprint by voice (error-prone; users skip it). Glue Codes needs one short spoken code and one short typed number.
 
A 6-digit code (~20 bits) cannot itself be the secret: anyone could enumerate all 10⁶ codes. It is a **public rendezvous token**, and security comes from a Diffie–Hellman exchange on a code-derived generator (§2.2), a short authentication string confirmed out-of-band with commit-before-reveal (§2.3), and an identity binding inside the key-authenticated channel (§2.4). This is the ZRTP / Signal-safety-number family, extended so that each side ends up with the other's verified public key, not merely a shared secret.
 
---
 
## 2. Core building blocks
 
### 2.0 The out-of-band (OOB) channel
"Out-of-band" means any channel that is not the Nostr relays: in person, a live voice call, one person with two devices, or a screen such as a vending machine or a checkout page served over TLS. The relays carry the handshake; the OOB channel carries the human-visible numbers. It provides **authenticity and human presence, never confidentiality**.
 
- **The `code` — initiator → responder.** It only has to reach the responder so both derive the same `MB`/`G`. It is **public**: displaying it where others can read it is fine.
- **The `PairTag` — read one way, authenticates both.** The initiator reads it, the responder types it and its app checks it against its candidates; nothing is confirmed back — the initiator completes when the matching identity proof arrives (§3). If someone else joined, the initiator aborts with a fresh code or asks for the responder's share number (§2.3a), sent back over the same channel. This is the security-critical step: it must use a channel the attacker **cannot substitute values on**, where each side trusts it is talking to the intended counterpart (co-present, or a recognized voice call). It is mandatory and never skipped — and because the responder types rather than glances, it can't be waved through by habit.
 
Pure remote pairing, with nothing trustworthy to compare over, is out of scope; an existing authenticated channel — e.g. the TLS session of the checkout page that showed the code — can stand in for the comparison.
 
### 2.1 Rendezvous mailbox (a shared destination key, addressed — never authored-as)
Both peers derive a shared **mailbox key** from shared public inputs, through one deliberately slow step:
 
```
seed = Argon2id( code ‖ window )               // fixed parameters (§2.6): ~0.2 s on a typical phone
MB   = pubkey_from( HKDF(seed, "nkp-mb") )     // a destination address to SEND to
G    = hash_to_curve( HKDF(seed, "nkp-g") )    // the CPace generator (§2.2)
```
 
Every handshake message is gift-wrapped (§2.5) and **addressed (p-tagged) to `MB`**, signed by a key of the sender's own. (Session messages go to their own mailbox, §3a.) **Nobody ever publishes as `MB`**: every wrap is authored by the sender's own key, so nobody else can delete (NIP-09) or forge a peer's events.
 
> **Wrapping to `MB` is transport-only, not confidential against a code-knower.** `MB`'s private key derives from the code, so anyone who knows the code can open anything sent to `MB`. That's fine: the shares are public DH values, and identity proofs are sealed under `K` (§2.4), which no attacker can compute. **Confidentiality and integrity come from `K` and the signature sealed under it** — never from the wrap or its author.
 
**Why Argon2 (making the meeting point expensive to watch).** The code has only 10⁶ values per window, so with a plain hash an attacker could derive all 10⁶ `MB`s each minute on under one core and match them against relay `p` tags — spotting every live pairing and its code. At the §2.6 parameters (~0.2 s per phone) that table instead costs some 800–3,300 cores running nonstop with 50–200 GB of memory. Argon2 does **not** make `MB` secret — security never relied on the code being secret — it only prices mass watching, and `MB`/`G` can't be had without it. Values derived from `K` use plain HKDF, since `K` is unguessable.
 
**Inner kind.** Every NKP message is a `kind:1273` rumor inside a NIP-59 gift wrap (§2.5); outside it is a `kind:1059` gift wrap. A `t` tag gives the step: `commit`, `share`, `id`, `extend`, and after pairing `session` (§3a). Gift wraps are stored events, published to several relays: a peer that subscribes late still fetches the commitment and shares, and a stored event in many places can't be silently dropped (§4.2).
 
**Expiration.** Handshake wraps (commitment, shares, identity proofs, `extend`) carry a NIP-40 `["expiration", window_end + 5 min]` tag on the outer wrap, so relays that honour it purge handshake traffic five minutes after the window closes. That leaves room for the ~2-minute handshake timer and the extension ladder, and no used-up shares or identity proofs linger. Session wraps carry a different expiration: the session end set by the initiator (§3a).
 
### 2.1a Timing — three clocks
- **Window:** `window = floor(now / 60s)`, absolute wall-clock time (roughly NTP-synced). It lets both sides derive the same `MB` and `G` before they communicate. A peer subscribes to the current and previous window and adopts whichever the counterpart's events arrive on, which tolerates about a minute of clock skew. A shorter window adds no security.
- **Handshake timer:** a ~120 s countdown from the `created_at` of the initiator's first event, so both sides expire together. It bounds a stalled handshake, and extends on ladder activity and during the share-number step (§2.3a); it never shrinks. On expiry: **hard reset** — zero the scalars, `K`, the handshake keys and pending state, and drop the subscription.
- **Settle time:** initiator-local, at least ~3 s after it first shows a `PairTag` before it accepts an identity proof (§2.6, §3 step 9). A second candidate arriving in that window diverts the initiator to the share-number step or an abort instead of completing silently with the first.
 
### 2.2 Key exchange (CPace-style)
Both sides derive a generator from the code (through the Argon2 seed of §2.1):
 
```
G = hash_to_curve( HKDF(Argon2id(code ‖ window), "nkp-g") )
```
 
> `G` is **derived, not constant**: it binds each exchange to its own code and window, so shares from another pairing or another minute never combine with these.
 
Each side rolls a **256-bit private scalar** and publishes a share (the initiator only after its commitment, §2.3):
 
```
peer_initiator:  i random 256-bit,  I_pub = i·G
peer_responder:  r random 256-bit,  R_pub = r·G
```
 
Each computes the same key without transmitting it:
 
```
peer_initiator:  K = i · R_pub  =  i·r·G
peer_responder:  K = r · I_pub  =  r·i·G
```
 
Each peer MUST reject a share that is not a valid curve point, or is the point at infinity.
 
The private scalars never leave the devices, and each peer wipes its own once the real candidate is known: from then on `K` is all it needs. Computing `K` from the two public shares alone is the Diffie–Hellman problem, so publishing them leaks nothing.
 
**A copied share is inert.** The copier lacks the scalar behind it, so it can't compute `K` or open/forge anything sealed under `K`. Copying `I_pub` just relays the initiator's own share — an *identical twin* yielding the identical `K`; a re-posted identity proof still opens only under the original `K` and names the original key. Hence **trust flows through key material, never authorship** (§6, rule 1).
 
### 2.3 The confirmation number (PairTag) — and why pairing needs it in *both* directions
The spoken number is a short fingerprint of the **shared key `K`**:
 
```
PairTag = first 6 digits of  hash( K ‖ I_pub ‖ R_pub ‖ code ‖ window )
```
 
The initiator reads it aloud (or shows it); the responder types the digits, and its app confirms whether they match a candidate it computed (§3, step 7). A match proves **both endpoints hold the *same* `K`** — which authenticates the channel in **both directions at once** (a share fingerprint would authenticate only one). A man-in-the-middle necessarily holds a *different* key with each side (one-sided keys, §4), so its two PairTags differ, and the comparison catches the mismatch.
 
**Commit before reveal.** The initiator does not post its share first; it posts a **commitment**, a hash of it, and reveals the share only after the responder's share is in:
 
```
msg 1  initiator → MB:  C = SHA-256("nkp-commit" ‖ I_pub)
msg 2  responder → MB:  R_pub
msg 3  initiator → MB:  I_pub          (responder checks it hashes to C)
```
 
Without this order, a man-in-the-middle that sees `R_pub` could grind its own keys until its two one-sided `PairTag`s agree on the shown digits — ~10⁶ tries, a second of work. With it, both its keys are fixed before it can compute either number (its responder-side key by a commitment posted before `R_pub` existed, its initiator-side key before `I_pub` is revealed), so the two numbers are independent and agree only by a 1-in-10⁶ guess. Enforced on both sides (§6, rule 6).
 
**Filtering under injection.** A fake share gives a *different* `K` → a *different* `PairTag`. On the responder's side that's harmless: it checks the number it's told against all its candidates, and only the real one matches. On the initiator's side it isn't — one `PairTag` per candidate would make it choose which to read, and a lucky fake read first would pass — so the initiator never chooses: **one** candidate, it reads that; **more**, it aborts or asks for the share number (§2.3a). Responder-side collisions are resolved by the **extension ladder** (§5): 6 → 8 → 10 → 12, never a list, abort at 12.
 
### 2.3a Share-number option (instead of aborting)
When the initiator holds more than one responder candidate — an attacker, or a second person who typed the same code — apps MAY offer this instead of aborting. Each responder has a **share number**, a fingerprint of its own share only:
 
```
ShareTag(R) = digits of  hash( "nkp-share" ‖ R_pub ‖ code ‖ window )
```
 
It does not depend on which initiators the responder holds, so every responder has exactly one, and every fake responder has a different one.
 
1. The moment a second responder appears, the initiator's app withdraws any `PairTag` it is showing (it can no longer complete by it) and shows: "Someone else joined — ask for their share number, or start over."
2. The responder reads its share number; the initiator types it, and its app keeps the one candidate whose share number matches. Two matches → the initiator sends `extend` and the responder reads more digits (6 → 8 → 10 → 12, then abort); no match → a few retries for typos, then a fresh code.
3. The initiator now holds one candidate, and §3 step 7 continues normally: it reads that candidate's `PairTag`.
 
**On the responder's side.** Responder shares at the meeting point are visible to every peer that holds the code, so the responder's app usually sees another responder join too. It SHOULD then offer to show its own share number, and SHOULD keep it available on request in any case, since it may not see every share the initiator sees.
 
**Late responders.** A share arriving after the reveal is never used for a `PairTag` (§6, rule 6), but still counts as another responder — in every app — until the initiator has picked one by share number or accepted a proof; after that, further shares are ignored. So a head start (posting a fake share first, hoping the real one arrives too late) only triggers this step or an abort, never a pairing. For a late real responder to recover this way, the initiator SHOULD keep the code visible (at least a small label) until pairing completes or is abandoned — a racer can move the screen on while the code is still being read, and the real responder must still be able to enter it. And because the initiator may read a racer's `PairTag` first, responders SHOULD allow a few retries (e.g. 3) so one such *no match* still leaves room to enter the real number.
 
**Why it is safe.** The initiator picks by a number the real responder reads off its own screen; an attacker can't steer that, only grind a look-alike share number after the real share is public (seconds for an on-time share — enough for 6 digits, never 8). A look-alike just adds a second match, so the ladder climbs; forcing an abort means matching all 12 digits in that window — tens of thousands of cores on one pairing. A false pairing still needs the real responder kept away entirely (§4.2).
 
A screen initiator that cannot type a number aborts instead.
 
### 2.4 Identity binding — the end state "we each know exactly who the other is"
`PairTag` confirms the two co-present peers share `K`. It does **not**, by itself, tell either peer the other's **Nostr public key**, and *who signed an event* proves nothing, since anyone can re-post a copied share under its own key (§2.2).
 
The binding instead rides **inside the key-authenticated channel**. Each peer builds a small **inner identity event** — an ordinary Nostr event, signed by its **real** key, never published on its own — and seals it under its direction key, derived from `K`:
 
```
inner(X) = Nostr event signed by X's real key (npub_X):
             kind 1273, content "",
             tags  ["t","id"], ["share_i", I_pub], ["share_r", R_pub], ["window", window]
                   (+ ["session_end", t] in the initiator's proof only — §3a)
 
IdentityProof(X) = AEAD_seal( k_id(X), serialize(inner(X)), ad = I_pub ‖ R_pub ‖ window )
 
k_id(initiator) = HKDF(K, "nkp-id i->r")     k_id(responder) = HKDF(K, "nkp-id r->i")
```
 
`IdentityProof(X)` is the `content` of a `kind:1273` rumor tagged `["t","id"]`, gift-wrapped to `MB` from X's handshake key (§2.5).
 
Two facts combine. The seal opens only for a holder of `K` (an authenticated cipher, §2.6 — a successful open is what proves the sender holds `K`), so a share-copier can neither forge nor read a claim. The inner signature proves control of `npub_X` and, by covering `I_pub`, `R_pub` and `window`, binds it to this pairing. Together: *the party I share `K` with — the one the human check confirmed — controls `npub_X`, here.* This sits **on top of** the human check, never instead of it: without it an attacker could run two consistent pairings and sit in the middle.
 
**Works with any signer.** The inner event is produced with a plain `signEvent` call (NIP-07 extension or NIP-46 remote signer): **one approval per pairing**. The app holds `K` and does the sealing itself, so the signer never needs to know about NKP.
 
**Identity proofs carry no data.** `content` of the inner event is always empty. Application data travels only in session messages (§3a), so nothing moves until **both** identities are verified.
 
> **The inner event is a transferable signature.** Each peer ends up with the other's real signature over (`I_pub`, `R_pub`, `window`) and could show it to others. It names only random one-off values, so it reveals little, but it is not deniable. Apps needing deniability can swap the signature for a MAC keyed by the ECDH of the two identity keys (out of scope here).
 
**A peer without a long-term identity.** Some peers have no npub they want to attach — a single-key or watch-only wallet, or a user who does not want this pairing linked to their profile. Such a peer MAY sign the inner event with a **one-off key** generated for this pairing and wiped afterwards. Nothing else changes: the `PairTag` still binds the two devices, and the `K`-sealed proof still binds the signing key to this pairing. The counterparty cannot tell a one-off key from a long-term one, so it **MUST NOT** treat a verified key as a lasting identity unless it recognizes it from elsewhere (a follow, a saved contact, an earlier pairing). Throughout this spec, "real key" means the identity key the peer chose to sign with, which may be one-off.
 
One key per direction means a proof can never be reflected back to its sender as if the counterpart had written it; a peer also rejects any proof signed by its own npub.
 
Both peers send an `IdentityProof`, so the binding is **mutual**. After each verifies the other's (open with the counterpart's direction key, check the inner event's `id` and signature, check its `share_i`, `share_r` and `window` match its own pairing), each holds proof of the other's identity key.
 
### 2.5 Envelope — NIP-59 gift wraps with pairing keys
Every NKP message travels as a NIP-59 gift wrap: wrap (`kind:1059`) → seal (`kind:13`) → rumor (`kind:1273`, unsigned, with its `t` tag). From outside, an NKP message is a `kind:1059` gift wrap; a close watcher may still tell it apart (real timestamps, short expirations, a proof-of-work tag if present, and, for code-knowers or table-watchers, a known meeting point). NKP uses NIP-59 with these deliberate differences:
 
- **No real key on the outside.** Stock NIP-59 signs the seal with the author's real key; NKP signs both seal and wrap with a **pairing key** (a throwaway). A wrap to `MB` is openable by any code-knower, so a real-key seal would expose who is pairing. Real identity appears only inside the `K`-sealed proof (§2.4), signed once per pairing.
- **One pairing key per peer per phase**, not a fresh random key per wrap:
  - **handshake key** (`H_I`, `H_R`) — signs every handshake wrap from that peer, on `MB`;
  - **session key** (`S_I`, `S_R`) — a *different* fresh key, signs every session wrap from that peer, on the session mailbox (§3a). Never reusing the handshake key in the session means a watcher cannot link a session back to its pairing.
 
  A stable key per phase costs no privacy (the 3 + 2 message shape is fixed anyway) and allows **spam lessening**: once the real candidate is known, a peer accepts identity proofs only from the keys that carried that candidate's share (initiator side: its commitment and reveal) — **every** such key, not just the first, so a copier who re-wraps the real share can't lock the real peer out. It is never a security check (§6).
- **Real `created_at`** on every layer. NIP-59's randomized timestamps are not used, because the window and expiration logic depend on real time.
- **No relay AUTH.** Clients MUST NOT authenticate (NIP-42) for NKP traffic with any key — an AUTH ties a key to a connection. Relays that require AUTH to read or write gift wraps are skipped, so clients must choose relays that serve `kind:1059` without it.
- **No inbox relays, no self-copies.** Those belong to NIP-17, not NIP-59. Each NKP message is one wrap, addressed to `MB` (or the session mailbox).
- **Proof-of-work (SHOULD).** Senders SHOULD attach NIP-13 proof-of-work to each wrap, at a difficulty of their choosing. Receivers MUST NOT reject a wrap only for lacking it, but SHOULD open higher-difficulty wraps first under load (one hash on the wrap's `id`, before any decryption), so a flooder pays for every wrap it wants noticed.
- **Relay choice is the clients'.** Both peers must publish to and read from at least one common set of relays. How clients agree on it (app defaults, a shared list, a hint) is outside NKP.
 
**Authorship carries no trust.** The wrap, seal and rumor are all authored by the sender's handshake key, and the rumor carries that key as its `pubkey` with a valid `id` (the NIP-59 convention). A receiver treats the seal's key as the sender and MUST NOT require the rumor's `pubkey` or `id` to carry any meaning beyond that — a sender can put anything there, so a check on them adds no security and only breaks interoperability (§6, rules 1 and 4). Only the share value, the `K`-sealed identity proof and its inner signature decide anything.
 
**No DM clutter.** Wraps are addressed to `MB` or the session mailbox, never to anyone's real key, so no DM client ever fetches them; and an NKP rumor is `kind:1273`, which a DM client would ignore even if it unwrapped one.
 
**What observers see.** Anyone on the relays: wraps from unknown keys to unknown keys, expiring soon. Someone who knows the code (or pays for the full Argon2 table): that a pairing happened at `MB`, and the two shares. Nobody but the two peers learns `K`, the identities, or anything said in the session.
 
### 2.6 Parameters (fixed for interoperability)
Every value below is fixed by this spec, except proof-of-work and the settle time, which each client chooses. Two clients that differ in any fixed value will not pair.
 
| item | value |
|---|---|
| curve | secp256k1 |
| `code ‖ window` encoding | the 6 code digits as ASCII, then `:`, then `window` in decimal ASCII — e.g. `123456:29969100` |
| `seed` | `Argon2id(password = code ‖ window, salt = "nkp-v1-salt", m = 64 MiB, t = 3, p = 1, output 32 bytes)` — about 0.2 s on a typical phone |
| HKDF | HKDF-SHA256 (RFC 5869), empty salt, `info` = the label given in this spec (e.g. `"nkp-mb"`), 32-byte output |
| `MB`, `MS` keys | HKDF output read as a big-endian integer mod n (0 rejected); public key x-only (BIP-340) |
| `G` | RFC 9380 hash-to-curve, suite `secp256k1_XMD:SHA-256_SSWU_RO_`, DST `NKP-V1-G`, message = `HKDF(seed, "nkp-g")` |
| `i`, `r` | uniform random in [1, n−1] from a cryptographically secure RNG, fresh per pairing |
| commitment | `SHA-256("nkp-commit" ‖ I_pub (33 bytes))`, lowercase hex, as the rumor `content` of a `t:commit` message |
| shares | compressed SEC1 point (33 bytes), lowercase hex, as the rumor `content` of a `t:share` message; rejected if not a valid point or the point at infinity |
| `K` | x-coordinate of `i·r·G`, 32 bytes |
| `PairTag` | `SHA-256(K ‖ I_pub ‖ R_pub ‖ code ‖ window)`, shares as 33 bytes each, code and window encoded as above; first 8 bytes as a big-endian integer, mod 10¹², zero-padded to 12 digits; show the first 6, then 8, 10, 12 |
| share number | `SHA-256("nkp-share" ‖ R_pub (33 bytes) ‖ code ‖ window)`, digits taken exactly as for `PairTag` |
| AEAD | ChaCha20-Poly1305 (RFC 8439), random 12-byte nonce; `content` = base64(nonce ‖ ciphertext ‖ tag) |
| identity seal | key `HKDF(K, "nkp-id i->r")` for the initiator's proof, `HKDF(K, "nkp-id r->i")` for the responder's; associated data = `I_pub` (33 bytes) ‖ `R_pub` (33 bytes) ‖ `window` (8-byte big-endian); plaintext = the inner event's JSON exactly as returned by the signer |
| session | keys `HKDF(K, "nkp-session i->r")` and `HKDF(K, "nkp-session r->i")`; mailbox key `HKDF(K, "nkp-session-mb")` |
| `extend` | rumor `t:extend`, `content` = `{"len": 8}` (8, 10 or 12) |
| proof-of-work | optional (SHOULD), NIP-13 on the outer wrap; difficulty chosen by the client; receivers prioritize by it, never require it |
| settle time | initiator-local: at least ~3 s after it first shows a `PairTag` before it accepts an identity proof (§3, step 9) |
| expiration | handshake wraps: `window_end + 300` seconds; session wraps: `session_end` |
 
The Argon2 values above are provisional until benchmarked on real phones; once published they are fixed for this version.
 
**Versioning.** The version lives in the derivation labels (`nkp-v1-salt`, `NKP-V1-G`), so different versions compute different meeting points and never meet — failing safely, never half-working. It can't be announced in an event (the meeting point must be known before any event is found); a multi-version responder derives one per version and uses the newest under which it finds a commitment, never downgrading. Clients SHOULD show their version as a small label by the code and `PairTag` (e.g. `v1 · 41-82-07`) — not read or typed — so a mismatch is spotted in seconds when nothing happens.
 
---
 
## 3. The flow
 
Human-spoken values in **bold**; everything else is silent app/relay work. Every message is a `kind:1273` rumor, **gift-wrapped to `MB` from the sender's handshake key** (§2.5). `npub_I` and `npub_R` are the peers' real Nostr keys; `I_pub` and `R_pub` are their CPace shares.
 
| # | Actor | Action |
|---|-------|--------|
| 1 | peer_initiator | Taps generate. App picks **`code`** (6 digits), fixes `window`, runs Argon2 once, derives `MB` and `G`, picks `i`. |
| 2 | peer_initiator | **[msg 1]** Posts its commitment `C` (a hash of `I_pub`, not the share itself). Reads **`code`** aloud. |
| 3 | peer_responder | Enters the code → runs Argon2, derives `MB` and `G`; adopts the initiator's window. Waits until its relays have returned their stored events (EOSE) and at least one commitment is present, then notes every commitment present. |
| 4 | peer_responder | **[msg 2]** Posts its share `R_pub`. Commitments arriving after this are ignored. |
| 5 | peer_initiator | On the first responder share, waits a short grace (~2 s) for others, then **[msg 3]** reveals `I_pub` once. Shares after the reveal are never used for a `PairTag` — they only count as another responder (§2.3a). |
| 6 | Both | Each computes `K` (and `PairTag`) for every candidate: the initiator for each responder share it kept, the responder for each revealed `I_pub` that hashes to a commitment it noted. No human step yet. |
| 7 | Both | **Check number.** One candidate (normal): the initiator reads its **`PairTag`**, the responder types it and its app reports *match* / *no match* against all its candidates; two matches → it sends `extend` and the initiator reads more digits (§5). **More than one** candidate (someone else joined, on time or late): the initiator reads nothing — it aborts with a fresh code, or runs the share-number step (§2.3a) and then reads the survivor's `PairTag`. Both wipe their scalars once the real candidate is known. |
| 8 | peer_responder | **[msg 4]** Right after the match, sends `IdentityProof(R)` for the matched candidate: an inner event signed by `npub_R` (one signer approval), sealed under its direction key. No content. |
| 9 | peer_initiator | Accepts the proof only while holding exactly one candidate, and not before a short **settle time** (~3 s) after first showing the `PairTag`; an earlier proof is held, and discarded if a second candidate appears. Verifies it (open, inner signature, `share_i`/`share_r`/`window`) → authenticates `npub_R`. |
| 10 | peer_initiator | **[msg 5]** Sends `IdentityProof(I)`, same shape, signed by `npub_I`. If it wants a session, its inner event also carries `session_end` (§3a). |
| 11 | peer_responder | Verifies it → learns and authenticates `npub_I`. **Pairing complete.** |
 
**Message count: 5** (commitment, two shares, two identity proofs). The human handles **two short numbers total**, both read by the initiator and typed by the responder — the **code** (where to meet) and the **`PairTag`** (one comparison that authenticates both directions). The share-number step adds a third: the responder's share number, read by the responder. A screen initiator with no keypad (vending machine, checkout page) can't type a share number, so when a second candidate appears it aborts instead. Clients SHOULD show the initiator who completed the pairing (the verified `npub_R`, or better its profile name and picture): that is how a race by someone who overheard the code becomes visible (§4.2). A human-facing pairing (meeting someone, authorizing a signer) really wants it; an unattended initiator that acts only on the verified key (a machine crediting an account, a door checking a list) MAY omit it. Either way the app acts on the verified npub, never on the assumption that it is the intended or physically-present person (§4.2).
 
### 3a. After pairing — session, handoff
NKP's core ends at step 11: each peer holds the other's verified public key, and both hold `K`. What happens next is the application's choice:
 
- **Nothing (pure pairing).** The initiator's identity proof has no `session_end`. The verified public key is the whole deliverable; both peers wipe `K` and their handshake keys right after msg 5.
- **Session.** Temporary back-and-forth carrying any data: a payment address, a verification token, a note, a link, an invite, acks, receipts.
  - **Length.** The initiator sets `["session_end", <unix time>]` once, inside its **sealed inner identity event** (msg 5) — signed and `K`-sealed, so a code-knower re-wrapping the outer event can't alter it. No `session_end` = no session. The responder MAY decline, or cap `session_end` at its own limit (its wraps then expire earlier), and can always leave early by wiping. Nobody is held longer than they want.
  - **Session mailbox.** The session leaves `MB`: both peers derive `MS = pubkey_from(HKDF(K, "nkp-session-mb"))` and gift-wrap every session message to `MS` from their **session key** (§2.5). `K` is secret and 256-bit, so no code-knower or table-watcher can find, link or spam `MS`, and `MB` goes quiet once pairing ends.
  - **Session events.** Rumor `kind:1273`, `["t","session"]`; outer wrap `["p", MS]`, `["expiration", session_end]`. They carry no `session_end` tag; their `expiration` is what tells relays when to drop them.
  - **Content** is `base64(nonce ‖ AEAD(k_dir, plaintext))`, one key per direction (`HKDF(K,"nkp-session i->r")` / `"r->i"`), so a message never opens with the other side's key and can't be reflected back. Plaintext is `{"seq": n, "text": "…"}`: `text` is the payload (plain or app JSON), `seq` drops duplicates.
  - **No identity signature per message.** Only the two paired devices hold `K`, so a message that opens with the counterpart's direction key came from the counterpart. The identity signature is needed once, at pairing.
  - **End.** When `session_end` passes, each peer wipes `K`, both direction keys, its handshake/session keys, any saved record and its subscriptions. Anything worth keeping is stored locally as plaintext on arrival; nothing relies on `K` surviving.
  - **Saved session record (optional).** To resume after a restart, keep `MS`, the counterpart's npub, the session key, `K` and `session_end` in secure storage (`K` and the session key are the secrets; `K` can't be rebuilt from public values). Delete at `session_end`.
- **Handoff.** Sessions are for short-lived operations (relays still see wraps arriving at `MS`, and `K` must be held throughout). Anything long-lived leaves NKP and continues on other protocols using only the verified public keys — no NKP state, no `K`: move to DMs (NIP-17), follow or add to contacts, zaps or payments, NIP-46 remote signing, or the application's own protocol.
 
---
 
## 4. Security model
 
The harm being prevented is **pairing with the wrong party** — an attacker inserting itself so that one or both peers end up sharing a key with, or authenticating the identity of, the attacker instead of the real counterpart.
 
**The organizing fact: every key an attacker can form is one-sided.** If an attacker handshakes with peer_initiator it shares some `K_IA`; if it handshakes with peer_responder it shares some `K_RA`. It never holds the one `K` the two honest peers share. So:
 
### 4.1 What Glue Codes stops
- **Passive eavesdropping** — `K` needs a scalar that never leaves a device (discrete log); the channel and sealed claims are unreadable on the wire.
- **Impersonation by a fake share** — it forms only a one-sided key, so its `PairTag` never matches on the other side and its proof never opens for the real peer (§2.3).
- **Man-in-the-middle** — a relay holds `K_IA` with one peer and `K_RA` with the other; its two `PairTag`s are independent (commit before reveal, §2.3), so the comparison mismatches except by a 1-in-10⁶ guess (§4.2 for the residue).
- **Cross-session replay** — `G`, `MB` and every tag bind to `code ‖ window`; a value from an earlier pairing matches nothing later.
 
### 4.2 Residual paths: racing the responder, or a blind guess
Commit before reveal (§2.3) fixes every key an attacker uses before it can compute any number, so it cannot steer a `PairTag`; and the initiator never chooses between candidates by itself (§6, rule 7).
 
- **If the real responder's share reaches the initiator alongside a fake** before an identity proof is accepted — on time or late — the initiator aborts, or picks the real one by share number (§2.3a). Never a false pairing.
- **Racing the real responder.** Someone who heard the code can post a responder share first and send its own identity proof before the real one arrives; if the initiator still holds only that candidate when the settle time ends (§3, step 9), it completes with that party. Not impersonation: the proof is the racer's own key, so the initiator learns and shows the racer's real npub and the real responder sees *no match*. Pairing is mutual, so msg 5 also reveals the **initiator's** npub to the racer — a non-issue for a store/machine/door, but where the initiator's identity is sensitive an app SHOULD gate msg 5 on a human confirmation (which a no-input screen can't do, so it aborts instead). The settle time closes the window for a real responder arriving within it, and showing who completed makes a lost race obvious. Apps act on the verified npub — never on the assumption that it is the person standing there.
- **Fooling the responder** (sitting between the two) needs more: the initiator must be reading the attacker's `PairTag` — the attacker won the race, or the real responder's share is censored or eclipsed at the relays — *and* the responder's app must match it, which happens only by a **1-in-10⁶ blind guess**. Every losing attempt shows up as *no match* and a hard stop. This is the same bar as Bluetooth's 6-digit numeric comparison: one-in-a-million per attempt, every failure visible. Multi-relay publication (§7) narrows the censorship route.
- **Operational corollary:** "I was told a number but hold no candidate that matches it" is the signature of these paths. It must be a **hard stop** (start a fresh code), never an unbounded retype loop, and a candidate that appears *after* a failed match must never be accepted by `PairTag` — only through the share-number step (§2.3a).
 
### 4.3 The load-bearing assumption
The `PairTag` — and, when used, the share number — must be compared over a channel the attacker cannot control (§2.0). Everything else rests on that.
 
### 4.4 Out of scope (a different problem, not a Glue Codes failure)
- **Endpoint compromise.** Malware on either device is inside the trust boundary; no handshake helps.
- **A dishonest-but-authentic peer.** Glue Codes proves *you paired with this specific key-holder and here is their public key.* It does not vouch that they are honest or that their stated identity means what you hope. It authenticates *who*, not *trustworthy*.
- **A faked voice channel.** If a peer is fooled about who is on the other end of the call, the spoken number authenticates *that* party. In person this does not arise.
- **Identity disclosure to the counterparty is by design.** Your proof is a signature by your identity key, so the party you pair with learns it and holds transferable proof you took part (§2.4) — the point for contact exchange, but unwanted for, say, a payment-address handover, where a one-off key (§2.4) keeps the pairing off your profile. A property to choose, not a failure.
 
---
 
## 5. Collisions & the extension ladder
 
Genuine collisions — two honest pairings showing the same `PairTag` digits by chance — are astronomically rare (1-in-10⁶ at 6 digits) and *not* a security event. The ladder also handles the rare lucky attacker match (§4.2).
 
`PairTag` is the first N digits of a longer 12-digit fingerprint (§2.6) both sides already hold, so "more digits" is a display operation, not a new derivation. The same applies to the share number (§2.3a). When two candidates share the shown digits, the number grows:
 
```
6 → 8 → 10 → 12    (increment 2; each rung cuts a lucky match's odds ×100; still ONE number)
```
 
**Hard cap at 12 → abort.** Surviving to 12 is a 1-in-10¹² event by chance; treat it as an attack. Never loop: a forced-retry loop is itself a DoS lever. Show a warning only on a **second** abort-to-12 for the same user within ~10 minutes, and keep it calm ("pairing was interfered with; try again somewhere else") — an attacker can trigger it, so it must not alarm or block more than that.
 
> **The typing side sends `extend {len}`.** A collision is seen only by whoever typed the number and found two matches (the responder for a `PairTag`, the initiator for a share number, §2.3a); the reader can't see that screen, so it's told over the relay how many digits to read. Safe in the clear — it reveals only a length, and forcing extensions only lengthens the number.
 
---
 
## 6. Implementation rules
 
These are protocol-agnostic and load-bearing.
 
1. **Trust flows through key material, never authorship. Dedupe candidates by VALUE, not author** (initiator candidates on `I_pub`, responder on `R_pub`). Treating a verbatim copy as a *second* candidate manufactures a phantom collision the ladder can't resolve (identical at every digit → spurious abort) — a free copy-paste DoS.
 
2. **No step may be gated on who sent a previous step.** An attacker can relay any share verbatim, so a candidate's stored author is just whoever's copy arrived first — often the attacker; filtering later steps by it rejects the *real* peer. The only admissible checks are on key material: the `PairTag` match, the AEAD, the identity signature. The §2.5 spam-lessening filter is compatible (it accepts every key that carried the matched value).
 
3. **Dedupe atomically w.r.t. the event loop.** Deriving `K` is async; a `check-then-await-then-insert` lets two copies of one share both pass the duplicate test, recreating the phantom collision. **Reserve the candidate slot synchronously, then fill it**, and make window adoption happen once with concurrent callers waiting on it.
 
4. **Confirm identity by what only the key-holder could produce, never by who signed the outer event.** The `IdentityProof` is valid only because it opens under `K` *and* its inner event is signed by the claimed key and bound to this pairing's shares (§2.4). The wrap and seal authors — handshake or session keys — prove nothing.
 
5. **"Number heard, no matching candidate" = stop, not retry** (§4.2). Bounded retries for typos, then a hard stop and a fresh code. Never accept a candidate that arrives after a failed match by `PairTag`; it can only be chosen by share number (§2.3a).
 
6. **Enforce commit before reveal** (§2.3). The responder accepts a revealed `I_pub` only if it hashes to a commitment it held *before* posting `R_pub`. The initiator reveals once and never uses a post-reveal share for a `PairTag` — such a share only counts as another responder, until one is picked by share number or a proof is accepted (§2.3a). Relaxing either side brings back the cheap grind.
 
7. **The initiator never chooses between candidates.** One → read its `PairTag`; more than one → abort, or the share-number step (§2.3a), and accept no proof while more than one exists. Reading them one at a time and stopping at the first match would let a lucky fake win silently.
 
---
 
## 7. Denial-of-service defense
 
Flooding can at most **deny service** (force a retry / fresh code) — never defeat the `PairTag` or forge a pairing. Three layers:
 
1. **Watching cost** — to spam a pairing, an attacker must first find its `MB`: overhear the code, or keep the full table of 10⁶ meeting points per minute, which Argon2 prices at hundreds to thousands of cores running nonstop (§2.1). Sessions are out of reach entirely: `MS` derives from `K` (§3a).
2. **Proof-of-work as priority and the handshake-key filter** (§2.5) — honest peers that add a little proof-of-work stay ahead of junk under a flood.
3. **Per-source / per-mailbox rate-limits + multi-relay** — caps event count regardless of PoW, and forces an attacker to beat *every* relay a peer queries. A single relay is a single censorship point (§4.2).
 
**What can be blocked.** In apps that abort on a second responder, anyone who knows the code can block that pairing, and a watcher paying for the full Argon2 table every minute (§2.1) can do so network-wide. Apps that offer the share-number step (§2.3a) keep pairing through injection; blocking them takes relay censorship, or tens of thousands of cores aimed at a single pairing. Nobody can forge a pairing, and blocking is loud: people see "someone else joined" or *no match*, never a silent failure. The cost of watching is set by the code length and the Argon2 parameters; each extra code digit multiplies it by 10.
 
---
 
## 8. Glossary
 
| Term | Meaning |
|------|---------|
| **code** | 6-digit rendezvous token, delivered out-of-band. Public, not a secret. |
| **window** | 1-minute slot codes rotate through; gives freshness. |
| **seed** | `Argon2id(code ‖ window)` (§2.6); `MB` and `G` derive from it. Prices mass watching. |
| **MB** | meeting point `pubkey_from(HKDF(seed,"nkp-mb"))`; wraps are addressed to it — transport only, confidentiality comes from `K`. |
| **MS** | session mailbox `pubkey_from(HKDF(K,"nkp-session-mb"))`; known only to the two peers. |
| **G** | generator `hash_to_curve(HKDF(seed,"nkp-g"))`; per pairing, not constant. |
| **i, r** | private scalars (initiator / responder); never sent, wiped once the real candidate is known. |
| **commitment** | `SHA-256("nkp-commit" ‖ I_pub)`, msg 1; `I_pub` is revealed only after `R_pub`. |
| **I_pub, R_pub** | public shares `i·G` / `r·G`. |
| **npub_I, npub_R** | the peers' identity keys; appear only inside sealed proofs, and may be one-off (§2.4). |
| **handshake / session key** | throwaway keys, one per peer per phase, signing that peer's wraps; never reused across phases. |
| **K** | shared key `i·r·G`; computed by both, never sent. Wiped at `session_end`, or after msg 5 for pure pairing. |
| **session_end** | Unix time inside the initiator's sealed proof; absent = no session. |
| **PairTag** | `first6(hash(K ‖ I_pub ‖ R_pub ‖ code ‖ window))` — one comparison authenticates both directions. Extends 6→8→10→12, abort at 12; read only with a single candidate. |
| **share number** | `hash("nkp-share" ‖ R_pub ‖ code ‖ window)` digits; disambiguates responders (§2.3a). |
| **extend** | message from the typing side giving the next display length. Safe in the clear. |
 
