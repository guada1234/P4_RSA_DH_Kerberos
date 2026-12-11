import secrets   
import time    

from basics import egcd, modinv  


SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
                53, 59, 61, 67, 71, 73, 79, 83, 89, 97]



def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller–Rabin, after trial division by small primes."""
    # 0, 1 y los negativos no son primos
    if n < 2:
        return False

    #  si n es uno de los primos pequeños, es primo;
    # si es divisible por alguno de ellos, es compuesto
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Escribimos n - 1 = 2^r * d, con d impar:
    # dividimos entre 2 mientras se pueda y contamos cuántas veces (r)
    r = 0
    d = n - 1
    while d % 2 == 0:
        d = d // 2
        r = r + 1


    for _ in range(rounds):
        # Base aleatoria a en el intervalo [2, n - 2]
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)              # x = a^d mod n

        # si x es 1 o n - 1: pasamos a la siguiente
        if x == 1 or x == n - 1:
            continue

        # eelevamos x al cuadrado hasta r - 1 veces buscando n - 1
        found = False
        for _ in range(r - 1):
            x = pow(x, 2, n)          # x = x^2 mod n
            if x == n - 1:
                found = True
                break

        # si nunca llegamos a n - 1, la base a demuestra que n es compuesto
        if not found:
            return False

    return True


def random_prime(bits: int) -> int:
    """A random prime of exactly `bits` bits."""
    while True:
        n = secrets.randbits(bits)  # número aleatorio de bits

        n = n | 2 ** (bits - 1)     # bit más alto a 1 -> exactamente `bits` bits
        # Si es par, le sumamos 1 para que sea impar (los pares no son primos)
        if n % 2 == 0:
            n = n + 1
        # Si pasa el test de primalidad lo devolvemos; si no, probamos otro
        if is_probable_prime(n):
            return n


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[tuple, tuple]:
    """Returns ((n, e), (n, d)). d comes from YOUR modinv."""
    while True:
        # Dos primos de la mitad de bits cada uno
        p = random_prime(bits // 2)
        q = random_prime(bits // 2)
        n = p * q                        # módulo público
        phi = (p - 1) * (q - 1)          # función phi de Euler

        # p y q tienen que ser distintos
        if p == q:
            continue
        
        # el producto de dos primos de k bits puede tener 2k - 1 bits: lo repetimos
        if n.bit_length() != bits:
            continue
       
        # e tiene que ser coprimo con phi para que exista su inverso
        if egcd(e, phi)[0] != 1:
            continue
        
        d = modinv(e, phi) # d = e^(-1) mod phi
    
        return (n, e), (n, d) # clave pública  y  (n, d)


def encrypt(pub, m: int) -> int:
    n, e = pub
    # El mensaje tiene que estar en [0, n); si no, no se puede recuperar al descifrar
    # si m >= n, al descifrar obtendríamos m mod n, que no es el mensaje original
    if m < 0 or m >= n:
        raise ValueError("m must be in [0, n)")
    
    return pow(m, e, n) # c = m^e mod n


def decrypt(priv, c: int) -> int:
    n, d = priv
    return pow(c, d, n) # m = c^d mod n


def sign(priv, m: int) -> int:
    n, d = priv
    return pow(m, d, n) # Firmar es "descifrar" con la clave privada: s = m^d mod n


def verify(pub, m: int, s: int) -> bool:
    n, e = pub
    # Recuperamos el mensaje a partir de la firma: s^e mod n
    recovered = pow(s, e, n)

    # la firma es válida si el mensaje recuperado coincide con el original
    if recovered == m % n:
        return True
    else:
        return False


def forge_product(pub, m1, s1, m2, s2) -> tuple[int, int]:
    """Given valid signatures s1 on m1 and s2 on m2, return (m, s): a valid
        signature on a message that was never signed. No private key."""
   
    n = pub[0]              # solo necesitamos n, no e
    m = (m1 * m2) % n       # mensaje falsificado: producto de los dos mensajes
    s = (s1 * s2) % n       # su firma: producto de las dos firmas
    return m, s



if __name__ == "__main__":
    print("A1 check values")
    print(is_probable_prime(561))        
    print(is_probable_prime(2**67 - 1))   
    print(is_probable_prime(2**89 - 1))   
    print(is_probable_prime(2**127 - 1))  


    print("\nA2 toy key p = 61, q = 53")
    n = 61 * 53                           
    phi = 60 * 52                         
    d = modinv(17, phi)                   
    print("n =", n, " phi =", phi, " d =", d)
    c = encrypt((n, 17), 65)              # 2790
    print("encrypt(65) =", c, " decrypt =", decrypt((n, d), c))

    # Falsificación: con las firmas de 2 y 3 sacamos la de 6
    print("\nA3 forgery")
    s2 = sign((n, d), 2)                  
    s3 = sign((n, d), 3)                  
    m, s = forge_product((n, 17), 2, s2, 3, s3)
    print("sign(2) =", s2, " sign(3) =", s3)
    print("forged signature on", m, "=", s, " verify:", verify((n, 17), m, s))

    # Tiempo medio de generar claves de 1024 y 2048 bits (5 ejecuciones)
    print("\nA1 timings (average of 5 runs)")
    for bits in [1024, 2048]:
        start = time.perf_counter()
        for _ in range(5):
            generate_keypair(bits)
        average = (time.perf_counter() - start) / 5
        print(bits, "bits:", round(average, 3), "s")