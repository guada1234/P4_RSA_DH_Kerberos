import secrets
import time
import unittest

from cryptography.exceptions import InvalidTag

from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD, SKEW
from client import as_exchange, tgs_exchange, make_authenticator, verify_ap_rep
from service import Service


class TestC1Client(unittest.TestCase):
    def setUp(self):
        self.kdc = build_realm()

    def test_alice_login_works(self):
        tgt, session_key = as_exchange(self.kdc, 'alice', 'Primavera-2026!')
        self.assertEqual(len(session_key), 16)

    def test_wrong_password_fails(self):
        # el KDC no puede descifrar la pre-autenticación
        with self.assertRaises(InvalidTag):
            as_exchange(self.kdc, 'alice', 'wrong-password')

    def test_tgs_exchange(self):
        tgt, session_key = as_exchange(self.kdc, 'alice', 'Primavera-2026!')
        ticket, svc_key = tgs_exchange(self.kdc, tgt, session_key, 'alice', SERVICE)
        self.assertEqual(len(svc_key), 16)

    def test_ap_rep_with_wrong_key_fails(self):
        # si el AP-REP no está cifrado con la clave de sesión, verify_ap_rep da False
        tgt, session_key = as_exchange(self.kdc, 'alice', 'Primavera-2026!')
        ticket, svc_key = tgs_exchange(self.kdc, tgt, session_key, 'alice', SERVICE)
        service = Service(SERVICE, SERVICE_PASSWORD)
        auth, t = make_authenticator(svc_key, 'alice')
        name, ap_rep = service.accept(ticket, auth)
        self.assertFalse(verify_ap_rep(secrets.token_bytes(16), ap_rep, t))


class TestC2Service(unittest.TestCase):
    """Cada fila de la tabla de C2."""

    def setUp(self):
        kdc = build_realm()
        tgt, session_key = as_exchange(kdc, 'alice', 'Primavera-2026!')
        self.ticket, self.svc_key = tgs_exchange(kdc, tgt, session_key, 'alice', SERVICE)
        self.service = Service(SERVICE, SERVICE_PASSWORD)

    def test_fresh_authenticator_accepted(self):
        auth, t = make_authenticator(self.svc_key, 'alice')
        name, ap_rep = self.service.accept(self.ticket, auth)
        self.assertEqual(name, 'alice')
        self.assertTrue(verify_ap_rep(self.svc_key, ap_rep, t))

    def test_authenticator_naming_bob_rejected(self):
        auth, t = make_authenticator(self.svc_key, 'bob')
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, auth)

    def test_301_seconds_in_future_rejected(self):
        now = time.time()
        auth, t = make_authenticator(self.svc_key, 'alice', now + 301)
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, auth, now)

    def test_120_seconds_in_future_accepted(self):
        now = time.time()
        auth, t = make_authenticator(self.svc_key, 'alice', now + 120)
        name, ap_rep = self.service.accept(self.ticket, auth, now)
        self.assertEqual(name, 'alice')

    def test_random_key_rejected(self):
        auth, t = make_authenticator(secrets.token_bytes(16), 'alice')
        with self.assertRaises(PermissionError):
            self.service.accept(self.ticket, auth)

    def test_service_never_uses_the_kdc(self):
        # el servicio solo tiene su propia clave, ningún KDC
        self.assertFalse(hasattr(self.service, 'kdc'))


class TestC3ReplayCache(unittest.TestCase):
    def setUp(self):
        kdc = build_realm()
        tgt, session_key = as_exchange(kdc, 'alice', 'Primavera-2026!')
        self.ticket, self.svc_key = tgs_exchange(kdc, tgt, session_key, 'alice', SERVICE)

    def test_replay_accepted_without_cache(self):
        # el problema: sin caché, el mismo par se acepta dos veces
        service = Service(SERVICE, SERVICE_PASSWORD, use_cache=False)
        auth, t = make_authenticator(self.svc_key, 'alice')
        service.accept(self.ticket, auth)
        name, ap_rep = service.accept(self.ticket, auth)
        self.assertEqual(name, 'alice')

    def test_replay_rejected(self):
        service = Service(SERVICE, SERVICE_PASSWORD)
        auth, t = make_authenticator(self.svc_key, 'alice')
        service.accept(self.ticket, auth)                 # el primero se acepta
        with self.assertRaises(PermissionError):
            service.accept(self.ticket, auth)             # el segundo se rechaza

    def test_fresh_authenticator_same_ticket_accepted(self):
        service = Service(SERVICE, SERVICE_PASSWORD)
        auth1, t1 = make_authenticator(self.svc_key, 'alice')
        service.accept(self.ticket, auth1)
        auth2, t2 = make_authenticator(self.svc_key, 'alice')
        name, ap_rep = service.accept(self.ticket, auth2)
        self.assertEqual(name, 'alice')

    def test_old_entries_removed(self):
        service = Service(SERVICE, SERVICE_PASSWORD)
        now = time.time()
        auth1, t1 = make_authenticator(self.svc_key, 'alice', now)
        service.accept(self.ticket, auth1, now)
        self.assertEqual(len(service.cache), 1)
        # 2 * SKEW después la primera entrada ya ha caducado y se borra
        later = now + 2 * SKEW
        auth2, t2 = make_authenticator(self.svc_key, 'alice', later)
        service.accept(self.ticket, auth2, later)
        self.assertEqual(len(service.cache), 1)
        self.assertNotIn(auth1, service.cache)

    def test_cache_size_after_20_minutes(self):
        service = Service(SERVICE, SERVICE_PASSWORD)
        start = time.time()
        for second in range(20 * 60):
            now = start + second
            auth, t = make_authenticator(self.svc_key, 'alice', now)
            service.accept(self.ticket, auth, now)
        self.assertEqual(len(service.cache), SKEW + 1)    # 301


if __name__ == "__main__":
    unittest.main()
