import hashlib

from basics import xor_bytes
from dh import safe_prime, dh_keypair, dh_shared
from rsa import generate_keypair, sign, verify


def to_bytes(x: int) -> bytes:
    # Convierte un entero a bytes
    length = (x.bit_length() + 7) // 8   # cuántos bytes hacen falta
    return x.to_bytes(length, "big")


def derive_key(secret: int) -> bytes:
    # clave de 32 bytes a partir del secreto compartido
    return hashlib.sha256(to_bytes(secret)).digest()


def H(value: int, n: int) -> int:
    # Hash SHA-256 de un valor público, convertido a número y reducido mod n
    value_bytes = to_bytes(value)
    hash_bytes = hashlib.sha256(value_bytes).digest()
    hash_number = int.from_bytes(hash_bytes, "big")
    
    return hash_number % n # tiene que ser <n


class Party:

    def __init__(self, p: int, g: int):
        self.p = p
        self.private, self.public = dh_keypair(p, g)
        self.key = None

    def receive_public(self, other_public: int):
        # calcula el secreto con el valor público que le llega y deriva la clave
        secret = dh_shared(self.p, other_public, self.private)
        self.key = derive_key(secret)

    def encrypt(self, msg: bytes) -> bytes:
        return xor_bytes(msg, self.key)

    def decrypt(self, ct: bytes) -> bytes:
        return xor_bytes(ct, self.key)


class Mallory: # está en medio: hace un intercambio con Alice y otro distinto con Bob

    def __init__(self, p: int, g: int):
        self.p = p
        self.private, self.public = dh_keypair(p, g)   # su propio par DH
        self.key_alice = None
        self.key_bob = None

    def intercept_from_alice(self, A: int) -> int:
        # se queda con el valor de Alice y calcula la clave que comparte con ella
        self.key_alice = derive_key(dh_shared(self.p, A, self.private))
        return self.public  # a Bob le manda su propio valor

    def intercept_from_bob(self, B: int) -> int:
        # se queda con el valor de Bob y calcula la clave que comparte con él
        self.key_bob = derive_key(dh_shared(self.p, B, self.private))
        return self.public     # a Alice le manda su propio valor

    def relay(self, ct: bytes) -> bytes:
        # descifra con la clave de Alice, lee el mensaje y lo vuelve a cifrar para Bob
        msg = xor_bytes(ct, self.key_alice)
        print("Mallory reads:      ", msg)
        return xor_bytes(msg, self.key_bob)


# el ataque: Alice y Bob no se dan cuenta de que Mallory está en medio

def run_attack(p: int, g: int, msg: bytes = b"Transfer 500 EUR to account 42"):
    print("Diffie-Hellman without authentication")
    alice = Party(p, g)
    bob = Party(p, g)
    mallory = Mallory(p, g)

    # Alice manda A a Bob, pero pasa por Mallory, que lo cambia por el suyo
    print("Alice sends A =     ", alice.public)
    to_bob = mallory.intercept_from_alice(alice.public)
    print("Bob receives A' =   ", to_bob)
    bob.receive_public(to_bob)

    # Bob manda B a Alice, y Mallory también lo cambia
    print("Bob sends B =       ", bob.public)
    to_alice = mallory.intercept_from_bob(bob.public)
    print("Alice receives B' = ", to_alice)
    alice.receive_public(to_alice)

    # Alice y Bob no tienen la misma clave: cada uno comparte la suya con Mallory
    print("Alice key:          ", alice.key.hex())
    print("Bob key:            ", bob.key.hex())

    # Alice cifra el mensaje y se lo manda a Bob
    ct = alice.encrypt(msg)
    print("Alice sends:        ", ct.hex())
    ct2 = mallory.relay(ct)
    print("Mallory sends:      ", ct2.hex())
    received = bob.decrypt(ct2)
    print("Bob reads:          ", received, "-> no sign of the attack")
    return msg, received


# firma RSA 

def run_signed(p: int, g: int, rsa_bits: int = 2048, with_mallory: bool = True) -> bool:
    print("Bob signs his public value (Mallory present:", with_mallory, ") ---")
    bob_pub, bob_priv = generate_keypair(rsa_bits) 
    bob = Party(p, g)
    alice_knows = bob_pub  # Alice conoce la clave pública de Bob

    # Bob manda su valor público B junto con la firma de H(B)
    B = bob.public
    signature = sign(bob_priv, H(B, bob_pub[0]))
    print("Bob sends B =", B, "with its signature")

    # Mallory cambia B por su valor, pero no puede firmarlo xq no tiene la clave de Bob
    if with_mallory:
        mallory = Mallory(p, g)
        B = mallory.intercept_from_bob(B)
        print("Mallory replaces B with", B)

    # Alice comprueba la firma con la clave pública de Bob
    n = alice_knows[0]
    ok = verify(alice_knows, H(B, n), signature)
    if ok:
        print("Alice: valid signature, accepts B")
    else:
        print("Alice: INVALID signature, substitution detected")
    return ok



if __name__ == "__main__":
    p = safe_prime(256)
    g = 2
    print("p =", p, " g =", g, "\n")

    run_attack(p, g)
    print()
    run_signed(p, g, with_mallory=False)   # sin Mallory: Alice acepta
    print()
    run_signed(p, g, with_mallory=True)    # con Mallory: Alice lo detecta