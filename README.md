# Practice 4 — RSA, Diffie–Hellman and Kerberos

**Author:** Guadalupe Rial *(individual)*

**Course:**  Cryptography · Bachelor in Data Science and Engineering · Universidad CEU San Pablo · Academic year 2026/27

---

## 1. How to run everything

All commands are run from inside the `P4_RSA_DH_Kerberos` folder.

Part C needs the `cryptography` package, and also the `p4_kdc.py` file.

```bash
pip install cryptography
```

Run the demo of each part:

```bash
python rsa.py        # Part A: check values, timings and the forgery
python dh.py         # Part B1: check values and the 256-bit safe prime
python mitm.py       # Part B2: the attack and the fix
python client.py     # Part C1: Alice logs in, wrong password fails
python service.py    # Parts C2 and C3: the table, the replay and the cache
```

Run all the tests:

```bash
python -m unittest discover -s tests -t . -v
```

I reused my own `basics.py` from Practice 1 (`egcd`, `modinv` and
`xor_bytes`). The inverse in RSA always comes from my `modinv`, I never
use `pow(e, -1, m)`. All the random numbers come from `secrets`, not
from `random`.

---

## 2. Part A1 — Primality and key generation

`is_probable_prime` first divides by the small primes below 100, which
quickly gets rid of most composite numbers, and then runs 40 rounds of
Miller–Rabin. All the check values from the handout come out right:

| Call | Result |
|---|---|
| `is_probable_prime(561)` | False |
| `is_probable_prime(2**67 - 1)` | False |
| `is_probable_prime(2**89 - 1)` | True |
| `is_probable_prime(2**127 - 1)` | True |

561 is interesting because it's a Carmichael number: it tricks the
Fermat test, but not Miller–Rabin. The tests also check all the numbers
below 10 000 and nine Carmichael numbers.

Key generation times on my laptop (average of 5 runs, `python rsa.py`):

| Key size | Average time |
|---:|---:|
| 1024 bits | 0.321 s |
| 2048 bits | 1.924 s |

2048 bits is about 6 times slower than 1024. I think this is because the
primes are twice as long, so each Miller–Rabin round costs more, and
also because primes are rarer at that size, so you have to try more
random numbers before finding one.

**Why 1024 bits is no longer enough.** The biggest RSA number that has
been factored publicly (RSA-250) already has 829 bits, which is not that
far from 1024, so an attacker with a lot of resources could break a
1024-bit key.

---

## 3. Part A2 — Encrypt and decrypt

With the toy key from the handout (p = 61, q = 53) everything matches:
n = 3233, φ(n) = 3120, d = `modinv(17, 3120)` = 2753,
`encrypt((3233, 17), 65)` = 2790 and `decrypt((3233, 2753), 2790)` = 65.
The tests also encrypt and decrypt 50 random messages with a real
2048-bit key, and check that `encrypt` refuses any message m ≥ n.

**Why is it a problem that textbook RSA is deterministic when the
message is "yes" or "no"?** Deterministic means the same message always
gives the same ciphertext. So if an attacker knows the answer is either
"yes" or "no", they don't need to break anything: they encrypt both
words themselves with the public key (which is public, so anyone has it)
and compare the results with the ciphertext they intercepted. Whichever
one matches is the answer. 

---

## 4. Part A3 — Textbook RSA is malleable

With the toy key, the signature on 2 is 1027 and the signature on 3 is
1857. If I multiply them: 1027 · 1857 mod 3233 = **2902**. That's
exactly the signature on 6, and `verify` accepts it, but I made it
without the private key.

**Why does this work?** Because RSA is multiplicative:
(m₁ · m₂)ᵈ = m₁ᵈ · m₂ᵈ (mod n). In words: the signature of a product is
the product of the signatures. So with two real signatures I can make a
third one for free.

**Why does PSS stop it?** With PSS, you don't sign the message directly.
You first build an encoding from a hash of the message and a random
salt, and that encoding has a fixed structure. If you multiply two of
these encodings, the result doesn't have that structure anymore, so
`verify` rejects it. To get a valid one, the attacker would need a
message whose hash gives exactly that value, which is the same as
breaking SHA-256.

---

## 5. Part B1 — The Diffie–Hellman exchange

With p = 23, g = 5 and private values 6 (Alice) and 15 (Bob), Alice
publishes 8, Bob publishes 19, and both get the shared secret 2, as the
handout expects.

**What could an attacker do if `dh_shared` accepted 1 or p−1?** If the
public value is 1, the secret is 1 to the power of anything, which is
always 1. If it's p−1, the secret can only be 1 or p−1. So Mallory could
swap the real public values for 1 or p−1 and she would already know the
"secret" without doing any math. That's why `dh_shared` raises
`ValueError` for any value outside 2 … p−2.

**Safe prime time.** Generating a 256-bit safe prime with g = 2 took
**2.02 s** on my laptop. This is only one run, and the time changes a lot
each time, because it depends on luck: how many random numbers you try
before both q and 2q + 1 are prime.

**Why 256 bits is not enough.** The security of Diffie–Hellman depends on
one thing: that nobody can calculate the private value from the public
one. An eavesdropper sees p, g and the public values A = gᵃ mod p and
B = gᵇ mod p. If they can get a from A, they can compute the shared secret Bᵃ mod p exactly
like Alice does, and read everything.

With small numbers this is easy: with p = 23 you can just try every
exponent until you find the one that gives 8. With 256 bits, trying them
one by one is impossible, but attackers don't do that. There are much
faster algorithms, and they have already been
used to solve discrete logarithms for primes of 795 bits. A 256-bit prime
is tiny compared to that, so a normal computer could break it.

---

## 6. Part B2 — Mallory in the middle, and the fix

Output of `python mitm.py`:

```
Diffie-Hellman without authentication
Alice sends A =      41298141603184061789288776240281723871152500135680832424920320309239861643101
Bob receives A' =    56400936637451542510810313315607050695496669541984132710052487969630123052885
Bob sends B =        44857172893487976655699163002440261828968800557578584861928005992662300710704
Alice receives B' =  56400936637451542510810313315607050695496669541984132710052487969630123052885
Alice key:           bbb08d739c3617722c86e07474ef186049e2b162a770959ef077bf8e748e4b4f
Bob key:             b36e5d6678170a8bce5d2a0258d7327850e347c9c70e32666186f9a36858bed8
Alice sends:         efc2ec1def5072000cb3d04454aa4d326996de42c613f6f18519cbae40bc
Mallory reads:       b'Transfer 500 EUR to account 42'
Mallory sends:       e71c3c080b716ff9ee681a327892672a709728e9a66d510914e88d835c6a
Bob reads:           b'Transfer 500 EUR to account 42' -> no sign of the attack

Bob signs his public value (Mallory present: False)
Alice: valid signature, accepts B

Bob signs his public value (Mallory present: True)
Mallory replaces B with 20357929649056021787684304541865760725472789040370941184665160550809206451046
Alice: INVALID signature, substitution detected
```

**What happens in the attack.** Bob doesn't receive Alice's value and
Alice doesn't receive Bob's: both receive Mallory's value (that's why A'
and B' are the same number). So Alice ends up sharing a key with
Mallory, and Bob ends up sharing a different key with Mallory. Alice and
Bob have different keys but nothing tells them. When Alice sends her
message, Mallory decrypts it with Alice's key, reads it, encrypts it
again with Bob's key and sends it on. Bob reads exactly what Alice wrote
and has no idea someone was in the middle.

**The fix.** Bob now sends his value B together with a signature on it,
made with his RSA private key. Mallory can still swap B for her own
value, but she can't sign it, because she doesn't have Bob's private
key. Alice checks the signature with Bob's public key, sees it doesn't
match the B she received, and stops the exchange.

**What does "Alice knows Bob's public key in advance" mean in
practice?** It means she got Bob's key in a way Mallory can't interfere
with, not through the same network. In real life this is usually a
certificate signed by a certificate authority that her computer already
trusts (this is how HTTPS works), or checking the key's fingerprint in
person.

**How does Part C get the same protection without any public key?** In
Kerberos, every user and every service shares a secret key with the KDC,
and the KDC acts as a trusted middleman. The ticket is encrypted with the
service's key, and the session key reaches the client encrypted with the
client's key. Only the real client and the real service can open their
part, so there's nothing for Mallory to swap.

---

## 7. Part C1 — The client

Alice logs in with her password `Primavera-2026!`, gets her TGT, and then
uses it to get a ticket for the intranet. With a
wrong password, the login fails.

**Where is the wrong password detected, and by whom?** By the **KDC**,
in the **pre-authentication** step. The client turns the password into a
key and uses it to encrypt the current time. The KDC tries to decrypt
that with the key it has stored for Alice. If the password was wrong, the
keys don't match, AES-GCM notices and raises `InvalidTag`, and the KDC
stops right there. The client never gets an answer back.

---

## 8. Part C2 — The service

Output of `python service.py`:

```
C2 table
Fresh authenticator            -> accepted as alice
   verify_ap_rep: True
Authenticator naming bob       -> rejected: name in authenticator does not match the ticket
Authenticator 301 s in future  -> rejected: authenticator timestamp out of range
Authenticator 120 s in future  -> accepted as alice
Authenticator with random key  -> rejected: authenticator not made with the session key
```

The five cases come out exactly like the table in the handout. The
service only uses its own key, which it gets from its password with
`string2key` and `salt_for` (this is its keytab). It never talks to the
KDC and never reads `kdc.keys`.

**Why doesn't the service need to contact the KDC, and what would it
cost if it did?** Because the ticket already has everything it needs
inside: the client's name and the session key, encrypted with the
service's own key. If the service can decrypt it, it knows the ticket
can only come from the KDC, because nobody else has that key. If it had
to ask the KDC every time:

- every login would be slower (one more message to send and wait for);
- the KDC would get the requests of every service in the organisation;
- if the KDC went down, nobody could use any service, even with a valid
  ticket.

---

## 9. Part C3 — The replay cache

Output of `python service.py`:

```
C3 replay WITHOUT cache (service as in C2)
Original                         -> accepted as alice
Replay by attacker               -> accepted as alice

C3 replay WITH cache
Original                         -> accepted as alice
Same pair again (replay)         -> rejected: replayed authenticator
Fresh authenticator, same ticket -> accepted as alice

C3 simulation: 1 authentication per second for 20 minutes
Authentications: 1200
Entries in cache at the end: 301
```

Without the cache, an attacker who copies a ticket and an authenticator
can just send them again and get in as Alice. With the cache, the service
remembers every authenticator it has accepted, so the exact same one is
rejected the second time. A new authenticator with the same ticket still
works, because it's different.

**Cache size.** After 1200 authentications (one per second for 20
minutes), the cache only has **301 entries**. Old entries are deleted
when they can't be accepted anymore, so at the end only the last 300
seconds plus the current one are left. This way the cache doesn't grow
forever.

**For how long does an entry need to be kept, and why isn't it SKEW
seconds?** It has to be kept until **t + SKEW** (t is the time written
inside the authenticator), because after that the time check rejects it
anyway. But counting from when it arrives, this can be up to
**2 × SKEW = 600 seconds**. The reason is that the time check works on
both sides: an authenticator can arrive with a time up to 300 seconds in
the future, and it's still valid until 300 seconds after that time. If I
deleted it only SKEW seconds after it arrived, there would be a moment
where it's no longer in the cache but still passes the time check, and
the attacker could replay it then.

**What goes wrong with two copies of the intranet behind a load
balancer?** Each copy has its own cache and doesn't know what the other
one has seen. So the attacker sends the copied pair again, and if it
lands on the other copy, that copy has never seen it and accepts it. The
replay works. To fix it, both copies would have to share the same cache,
or the load balancer would have to always send the same client to the
same copy.

---

## 10. What each design has to trust in advance

In Part B, Alice has to trust **Bob's public key**, which in real life
means trusting the certificate authority that signed it. If an attacker
steals Bob's private key, or gets a certificate authority to sign a fake
certificate, they can pretend to be Bob and do the man-in-the-middle
attack again. Old conversations are still safe, though, because each
Diffie–Hellman exchange uses new private values.

In Part C, everyone has to trust **the KDC**, because it has the secret
key of every user and every service. That's why a service can trust
Alice without ever having heard of her. But if an attacker takes over
the KDC, they can create tickets for any user to any service, so they
can basically be anyone in the organisation.

So Part B spreads the trust: there are many keys, and the certificate
authority only signs things. Part C puts all the trust in one single
server, which always has to be online and has to be protected more than
anything else.

---

## 11. Limitations / what does not work

- The handout defines `Service(name, password)`. I added a third,
  optional parameter: `use_cache`, which is `True` by default. If you
  create the service like in the handout, the replay cache is on. With
  `use_cache=False`, the cache is skipped and the service works exactly
  like my C2 version. I only use it in the demo to show that the replay
  attack works before adding the cache
- The safe-prime time is from just one run, and it changes a lot from
  one run to another.

---

## LLM assistance declaration

- **Code (`rsa.py`, `dh.py`, `mitm.py`, `client.py`, `service.py`).**
  Claude helped me rewrite and simplify my functions in a simpler way, and build the demos and experiments. I ran everything on my own laptop, and all the results in this report are mine.
- **`tests/`.** Claude helped me write the test files.
- **This README.** Claude helped me write the answers in a more formal
  and technical way, using the correct terminology.