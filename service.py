import secrets
import time

from cryptography.exceptions import InvalidTag

from p4_kdc import (build_realm, enc, dec, pack, unpack, string2key, salt_for, SERVICE, SERVICE_PASSWORD, SKEW)
from client import as_exchange, tgs_exchange, make_authenticator, verify_ap_rep


class Service:
    def __init__(self, name: str, password: str, use_cache: bool = True):
        self.name = name
        # keytab: la clave de largo plazo del servicio, derivada de su contraseña.
        self.key = string2key(password, salt_for(name))
        # C3: caché de replay -> {autenticador: hora a partir de la que se puede borrar}
        self.use_cache = use_cache      # False = servicio como en C2, sin protección
        self.cache = {}

    def clean_cache(self, now: float):
        # C3: borra los autenticadores que ya no se aceptarían de todas formas
        for authenticator in list(self.cache):
            if self.cache[authenticator] < now:
                del self.cache[authenticator]

    def accept(self, ticket: bytes, authenticator: bytes, now: float | None = None) -> tuple[str, bytes]:
        """Returns (client name, ap_rep), or raises PermissionError."""
        if now is None:
            now = time.time()

        # desciframos el ticket con nuestra propia clave y sacamos la clave de sesión
        try:
            ticket_data = unpack(dec(self.key, ticket))
        except InvalidTag:
            raise PermissionError("ticket not for this service")
        session_key = bytes.fromhex(ticket_data['skey'])

        # desciframos el autenticador con esa clave de sesión
        try:
            auth_data = unpack(dec(session_key, authenticator))
        except InvalidTag:
            raise PermissionError("authenticator not made with the session key")

        # el nombre del autenticador tiene que ser el mismo que el del ticket
        if auth_data['cname'] != ticket_data['cname']:
            raise PermissionError("name in authenticator does not match the ticket")

        # la hora del autenticador no puede estar a más de SKEW segundos de ahora
        if abs(auth_data['t'] - now) > SKEW:
            raise PermissionError("authenticator timestamp out of range")

        # C3: caché de replay
        if self.use_cache:
            # quitamos primero las entradas caducadas
            self.clean_cache(now)
            # si este autenticador ya se aceptó antes, es un replay
            if authenticator in self.cache:
                raise PermissionError("replayed authenticator")
            # lo guardamos hasta t + SKEW: a partir de ahí el control de hora ya lo rechaza solo
            self.cache[authenticator] = auth_data['t'] + SKEW

        # devolvemos la misma hora cifrada con la clave de sesión, así el cliente comprueba que habla con el servicio real
        ap_rep = enc(session_key, pack({'t': auth_data['t']}))
        return ticket_data['cname'], ap_rep



# demo
def try_accept(service, ticket, authenticator, text):
    # Prueba un caso y muestra si se acepta o se rechaza
    try:
        name, ap_rep = service.accept(ticket, authenticator)
        print(text, "-> accepted as", name)
        return ap_rep
    except PermissionError as error:
        print(text, "-> rejected:", error)
        return None


if __name__ == "__main__":
    kdc = build_realm()
    service = Service(SERVICE, SERVICE_PASSWORD)

    # Alice inicia sesión y consigue un ticket para el servicio
    tgt, session_key = as_exchange(kdc, 'alice', 'Primavera-2026!')
    ticket, svc_key = tgs_exchange(kdc, tgt, session_key, 'alice', SERVICE)

    print("C2 table")

    # Caso 1: ticket de Alice y autenticador nuevo -> aceptado, y AP-REP válido
    auth, t = make_authenticator(svc_key, 'alice')
    ap_rep = try_accept(service, ticket, auth, "Fresh authenticator           ")
    print("   verify_ap_rep:", verify_ap_rep(svc_key, ap_rep, t))

    # Caso 2: autenticador que dice ser bob -> rechazado
    auth, t = make_authenticator(svc_key, 'bob')
    try_accept(service, ticket, auth, "Authenticator naming bob      ")

    # Caso 3: autenticador con hora 301 s en el futuro -> rechazado
    auth, t = make_authenticator(svc_key, 'alice', time.time() + 301)
    try_accept(service, ticket, auth, "Authenticator 301 s in future ")

    # Caso 4: autenticador con hora 120 s en el futuro -> aceptado
    auth, t = make_authenticator(svc_key, 'alice', time.time() + 120)
    try_accept(service, ticket, auth, "Authenticator 120 s in future ")

    # Caso 5: autenticador hecho con una clave aleatoria -> rechazado
    random_key = secrets.token_bytes(16)
    auth, t = make_authenticator(random_key, 'alice')
    try_accept(service, ticket, auth, "Authenticator with random key ")

    # C3: replay SIN caché -> el atacante reenvía el mismo par y se acepta
    print("\nC3 replay WITHOUT cache (service as in C2)")
    no_cache = Service(SERVICE, SERVICE_PASSWORD, use_cache=False)
    auth, t = make_authenticator(svc_key, 'alice')
    try_accept(no_cache, ticket, auth, "Original                        ")
    try_accept(no_cache, ticket, auth, "Replay by attacker              ")

    # C3: replay CON caché -> el mismo par se rechaza, uno nuevo se acepta
    print("\nC3 replay WITH cache")
    with_cache = Service(SERVICE, SERVICE_PASSWORD)
    auth, t = make_authenticator(svc_key, 'alice')
    try_accept(with_cache, ticket, auth, "Original                        ")
    try_accept(with_cache, ticket, auth, "Same pair again (replay)        ")
    auth2, t2 = make_authenticator(svc_key, 'alice')
    try_accept(with_cache, ticket, auth2, "Fresh authenticator, same ticket")

    # C3: simulación de 20 minutos, una autenticación por segundo (hora simulada, sin sleep)
    print("\nC3 simulation: 1 authentication per second for 20 minutes")
    sim = Service(SERVICE, SERVICE_PASSWORD)
    start = time.time()
    for second in range(20 * 60):
        now = start + second
        auth, t = make_authenticator(svc_key, 'alice', now)
        sim.accept(ticket, auth, now)
    print("Authentications:", 20 * 60)
    print("Entries in cache at the end:", len(sim.cache))