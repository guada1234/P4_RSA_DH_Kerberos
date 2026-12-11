import secrets
import time

from rsa import is_probable_prime   # test de Miller–Rabin


def safe_prime(bits: int) -> int:
    """p = 2q + 1 with p and q both prime. Use your own is_probable_prime."""
    while True:
        q = secrets.randbits(bits - 1)   # número aleatorio de bits - 1 bits

        q = q | 2 ** (bits - 2)          # bit más alto a 1 -> exactamente bits - 1 bits
        # Si es par, le sumamos 1 para que sea impar
        if q % 2 == 0:
            q = q + 1

        p = 2 * q + 1                    # así p tiene exactamente `bits` bits

        # p y q tienen que ser primos los dos
        if is_probable_prime(p) and is_probable_prime(q):
            return p


def dh_keypair(p: int, g: int) -> tuple[int, int]: # (private, public)
    private = secrets.randbelow(p - 3) + 2   # valor privado aleatorio en [2, p - 2]
    public = pow(g, private, p)              # valor público: g^privado mod p
    return private, public


def dh_shared(p: int, other_public: int, mine_private: int) -> int:
    # Si el valor público del otro se sale de [2, p - 2], el secreto sería predecible: lo rechazamos
    if other_public < 2 or other_public > p - 2:
        raise ValueError("public value must be in [2, p - 2]")
    
    secret = pow(other_public, mine_private, p) # seecreto compartido: (público del otro)^(mi privado) mod p
    return secret



if __name__ == "__main__":
    # Valores de comprobación: p = 23, g = 5, privado de Alice 6, de Bob 15
    print("B1 check values: p = 23, g = 5")
    p = 23
    g = 5
    A = pow(g, 6, p)                
    B = pow(g, 15, p)       
    print("Alice publishes", A, " Bob publishes", B)
    print("Alice's secret:", dh_shared(p, B, 6))   # 2
    print("Bob's secret:  ", dh_shared(p, A, 15))  # 2

    # Primo seguro de 256 bits con g = 2, midiendo cuánto tarda
    print("\nB1 256-bit safe prime, g = 2")
    start = time.perf_counter()
    p = safe_prime(256)
    elapsed = time.perf_counter() - start
    print("p =", p)
    print("generated in", round(elapsed, 2), "s")

    # Intercambio completo: cada uno genera su par y calcula el secreto
    a, A = dh_keypair(p, 2)     
    b, B = dh_keypair(p, 2) 
    secret_alice = dh_shared(p, B, a)
    secret_bob = dh_shared(p, A, b)
    print("same secret:", secret_alice == secret_bob)