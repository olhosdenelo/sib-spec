"""Suite de testes portatil para sib-spec.json, validador_sib_spec.py e sib_client.py.

Corre em Windows, Linux e macOS sem dependencias externas nem acesso a rede.
"""

from __future__ import annotations

import base64
import json
import shutil
import unittest
from pathlib import Path
from typing import Any

from sib_client import HttpResponse, SibClient, SibGateError
from validador_sib_spec import DEFAULT_SPEC_PATH, SibSpecGate


def _make_jwt(payload: dict[str, Any]) -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{h}.{p}.sig"


def _json_resp(status: int, data: Any) -> HttpResponse:
    return HttpResponse(status=status, body=json.dumps(data).encode("utf-8"), headers={"content-type": "application/json"})


class TestPortableSibSpec(unittest.TestCase):
    def setUp(self) -> None:
        self.work_dir = Path(__file__).resolve().parent / "_test_run_data"
        if self.work_dir.exists():
            shutil.rmtree(self.work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            shutil.rmtree(self.work_dir)

    def test_login_detects_profile_from_json_and_blocks_mismatch(self) -> None:
        def fake_transport(method, url, headers, body, timeout):
            return _json_resp(200, {"access_token": "tok", "user": {"role": "PAYMENT_SUPERVISOR"}})

        c_ok = SibClient("supervisor", transport=fake_transport, sleep_fn=lambda _: None)
        res = c_ok.login("sup@example.org", "secret")
        self.assertEqual(res["profile_source"], "api_login")

        c_bad = SibClient("operator", transport=fake_transport, sleep_fn=lambda _: None)
        with self.assertRaises(SibGateError) as ctx:
            c_bad.login("sup@example.org", "secret")
        self.assertEqual(ctx.exception.decision.rule_id, "PROFILE_MISMATCH")

    def test_login_detects_profile_from_jwt_claim(self) -> None:
        jwt = _make_jwt({"sub": "1", "role": "PAYMENT_OPERATOR"})

        def fake_transport(method, url, headers, body, timeout):
            return _json_resp(200, {"access_token": jwt})

        c = SibClient("operator", transport=fake_transport, sleep_fn=lambda _: None)
        res = c.login("op@example.org", "secret")
        self.assertEqual(res["profile_source"], "jwt_claim")

    def test_from_env_file_initializes_and_authenticates(self) -> None:
        jdir = self.work_dir / "diarios"
        env_file = self.work_dir / ".env.test"
        env_file.write_text(
            f"SIB_EMAIL=op@example.org\nSIB_PASSWORD=secret\nSIB_PROFILE=operator\nSIB_JOURNAL_DIR={jdir}\n",
            encoding="utf-8",
        )

        def fake_transport(method, url, headers, body, timeout):
            return _json_resp(200, {"access_token": "tok", "role": "PAYMENT_OPERATOR"})

        c = SibClient.from_env(env_file=env_file, transport=fake_transport, sleep_fn=lambda _: None)
        self.assertEqual(c.profile, "operator")
        self.assertEqual(c.profile_source, "api_login")
        self.assertEqual(c.journal_dir, jdir)

    def test_supervisor_can_approve_and_operator_cannot(self) -> None:
        def fake_transport(method, url, headers, body, timeout):
            if url.endswith("/auth/login/2fa"):
                role = "PAYMENT_SUPERVISOR" if b"sup@" in (body or b"") else "PAYMENT_OPERATOR"
                return _json_resp(200, {"access_token": "tok", "role": role})
            if url.endswith("/payment_cycles/201") and method == "GET":
                return _json_resp(200, {"data": {"id": 201, "status": "CRIADO"}})
            if url.endswith("/payment_cycles/201/approve") and method == "PATCH":
                return _json_resp(200, {"data": {"id": 201, "status": "APROVADO"}})
            return _json_resp(404, {})

        jdir = self.work_dir / "diarios"
        sup = SibClient("supervisor", journal_dir=jdir, transport=fake_transport, sleep_fn=lambda _: None)
        sup.login("sup@example.org", "secret")
        rec = sup.aprovar_ciclo("aprovar-201", 201, confirmed=True)
        self.assertEqual(rec["status"], "confirmado")

        op = SibClient("operator", journal_dir=jdir, transport=fake_transport, sleep_fn=lambda _: None)
        op.login("op@example.org", "secret")
        with self.assertRaises(SibGateError) as ctx:
            op.aprovar_ciclo("aprovar-201-op", 201, confirmed=True)
        self.assertEqual(ctx.exception.decision.rule_id, "PROFILE_FORBIDDEN_OPERATION")

    def test_l004_blocks_temp_journal_dir(self) -> None:
        with self.assertRaises(SibGateError) as ctx:
            SibClient("operator", journal_dir=Path("tmp") / "sib-diarios")
        self.assertEqual(ctx.exception.decision.rule_id, "L-004_JOURNAL_IN_TEMP_DIR")

    def test_l002_idempotent_journal_and_network_drop_stop(self) -> None:
        write_hits = 0

        def fake_transport(method, url, headers, body, timeout):
            nonlocal write_hits
            if url.endswith("/auth/login/2fa"):
                return _json_resp(200, {"access_token": "tok", "role": "PAYMENT_OPERATOR"})
            if method == "POST" and url.endswith("/payment_cycles"):
                write_hits += 1
                if write_hits == 1:
                    return _json_resp(201, {"data": {"id": 300}})
                raise AssertionError("Nao devia reenviar escrita ja confirmada")
            return _json_resp(404, {})

        jdir = self.work_dir / "diarios_ok"
        c = SibClient("operator", journal_dir=jdir, transport=fake_transport, sleep_fn=lambda _: None)
        c.login("op@example.org", "secret")
        r1 = c.criar_ciclo("criar-300", {"team_id": 1}, confirmed=True)
        r2 = c.criar_ciclo("criar-300", {"team_id": 1}, confirmed=True)
        self.assertEqual(write_hits, 1)
        self.assertEqual(r1["response"], r2["response"])

        def dropping_transport(method, url, headers, body, timeout):
            if url.endswith("/auth/login/2fa"):
                return _json_resp(200, {"access_token": "tok", "role": "PAYMENT_OPERATOR"})
            raise ConnectionResetError("connection lost")

        jdir2 = self.work_dir / "diarios_drop"
        c2 = SibClient("operator", journal_dir=jdir2, transport=dropping_transport, sleep_fn=lambda _: None)
        c2.login("op@example.org", "secret")
        with self.assertRaises(SibGateError) as ctx1:
            c2.criar_ciclo("criar-301", {"team_id": 1}, confirmed=True)
        self.assertEqual(ctx1.exception.decision.rule_id, "L-002_NETWORK_DROP_AFTER_WRITE")

        with self.assertRaises(SibGateError) as ctx2:
            c2.criar_ciclo("criar-301", {"team_id": 1}, confirmed=True)
        self.assertEqual(ctx2.exception.decision.rule_id, "L-002_PENDING_JOURNAL")

    def test_l003_blocks_deleting_paid_line(self) -> None:
        def fake_transport(method, url, headers, body, timeout):
            if url.endswith("/auth/login/2fa"):
                return _json_resp(200, {"access_token": "tok", "role": "PAYMENT_OPERATOR"})
            if url.endswith("/payment_cycles/66"):
                return _json_resp(200, {"data": {"id": 66, "status": "APROVADO"}})
            if url.endswith("/payment_maps/show_item/999"):
                return _json_resp(200, {"data": {"id": 999, "payment_state": "paid", "receipt": "REC-1"}})
            raise AssertionError(f"DELETE nao devia ter sido chamado: {method} {url}")

        c = SibClient("operator", journal_dir=self.work_dir / "d", transport=fake_transport, sleep_fn=lambda _: None)
        c.login("op@example.org", "secret")
        with self.assertRaises(SibGateError) as ctx:
            c.remover_linha("del-999", 66, 999, confirmed=True)
        self.assertEqual(ctx.exception.decision.rule_id, "L-003_LINE_HAS_PAYMENT_STATE")

    def test_read_retries_on_429(self) -> None:
        attempts = 0

        def fake_transport(method, url, headers, body, timeout):
            nonlocal attempts
            if url.endswith("/auth/login/2fa"):
                return _json_resp(200, {"access_token": "tok", "role": "PAYMENT_AUDITOR"})
            attempts += 1
            if attempts < 3:
                return _json_resp(429, {"message": "Too Many Requests"})
            return _json_resp(200, {"data": {"id": 172, "status": "APROVADO"}})

        c = SibClient("auditor", transport=fake_transport, sleep_fn=lambda _: None)
        c.login("aud@example.org", "secret")
        res = c.auditar_ciclo(172)
        self.assertEqual(attempts, 3)
        self.assertEqual(res["data"]["id"], 172)

    def test_domain_rules_r0_to_r4_and_c0(self) -> None:
        gate = SibSpecGate(DEFAULT_SPEC_PATH)
        self.assertEqual(gate.check_domain_rules(["R0"], {"conta_valida": False}).rule_id, "R0_INVALID_ACCOUNT")
        self.assertEqual(gate.check_domain_rules(["R1"], {"conta_repetida": True}).rule_id, "R1_DUPLICATE_ACCOUNT")
        self.assertEqual(gate.check_domain_rules(["R2"], {"fins_no_ciclo": ["2024-12"], "fim_novo": "2024-05"}).rule_id, "R2_MIXED_CYCLE_WINDOWS")
        self.assertEqual(gate.check_domain_rules(["R3"], {"ultimo_periodo_equipa": "2024-05", "inicio_ciclo": "2024-07"}).rule_id, "R3_PERIOD_GAP")
        self.assertEqual(gate.check_domain_rules(["R4"], {"ciclos_por_reconciliar": [193]}).rule_id, "R4_OPEN_CYCLE_EXISTS")
        self.assertEqual(gate.check_domain_rules(["C0"], {"cycle_state": "FECHADO"}).rule_id, "C0_CYCLE_NOT_OPEN")


if __name__ == "__main__":
    unittest.main()
