import time
from cryptography.exceptions import InvalidTag 

from p4_kdc import (build_realm, enc, dec, pack, unpack, string2key, salt_for, SERVICE)


def as_exchange(kdc, principal: str, password: str) -> tuple[bytes, bytes]:
    """Pre-authenticate. Returns (tgt, session_key)."""
    client_key = string2key(password, salt_for(principal)) # clave de largo plazo del cliente, derivada de su contraseña

    preauth = enc(client_key, pack({'t': time.time()})) # ciframos la hora actual con la clave de largo plazo del cliente

    tgt, enc_part = kdc.as_req(principal, preauth) # # el KDC nos da el TGT y la clave de sesión cifrada

    # desciframos nuestra parte para sacar la clave de sesión 
    data = unpack(dec(client_key, enc_part))
    session_key = bytes.fromhex(data['skey'])
    return tgt, session_key


def make_authenticator(key: bytes, cname: str, t: float | None = None) -> tuple[bytes, float]:
    """enc(key, pack({'cname': cname, 't': t})), and the t it used."""
    # si no nos dan una hora, usamos la hora actual
    if t is None:
        t = time.time()
    
    # el autenticador es nuestro nombre y la hora, cifrados con la clave de sesión
    authenticator = enc(key, pack({'cname': cname, 't': t}))
    return authenticator, t


def tgs_exchange(kdc, tgt, session_key, cname, service) -> tuple[bytes, bytes]:
    """Returns (service_ticket, service_session_key)."""
    # autenticador nuevo con la clave de sesión del TGT
    authenticator, _ = make_authenticator(session_key, cname)
    ticket, enc_part = kdc.tgs_req(tgt, authenticator, service) 

    data = unpack(dec(session_key, enc_part)) # desciframos nuestra parte para sacar la clave de sesión con el servicio
    service_session_key = bytes.fromhex(data['skey'])
    return ticket, service_session_key


def verify_ap_rep(service_session_key: bytes, ap_rep: bytes, t_sent: float) -> bool:
    """Mutual authentication: True only if the service proved it holds the key."""
    
    # si no se puede descifrar, el servicio no tiene la clave de sesión: es falso
    try:
        data = unpack(dec(service_session_key, ap_rep))
    except InvalidTag:
        return False
    
    # el servicio real nos devuelve la misma hora que le mandamos
    if data['t'] == t_sent:
        return True
    else:
        return False


if __name__ == "__main__":
    kdc = build_realm()

    # Login de Alice con su contraseña correcta
    tgt, session_key = as_exchange(kdc, 'alice', 'Primavera-2026!')
    print("Alice logged in, TGT of", len(tgt), "bytes")

    # Ticket para el servicio de la intranet
    ticket, svc_key = tgs_exchange(kdc, tgt, session_key, 'alice', SERVICE)
    print("Service ticket for", SERVICE, "of", len(ticket), "bytes")

    # Login con contraseña incorrecta: tiene que fallar
    try:
        as_exchange(kdc, 'alice', 'wrong-password')
        print("Wrong password accepted (this should not happen)")
    except InvalidTag:
        print("Wrong password rejected by the KDC (InvalidTag when decrypting preauth)")