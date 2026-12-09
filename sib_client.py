"""Cliente unico, portatil e spec-driven para a API do SIB (sib-spec.json).

Sem dependencias externas (biblioteca padrao Python 3).
Qualquer computador pode usar SibClient com a sua propria conta via .env ou variaveis de ambiente:
  SIB_EMAIL, SIB_PASSWORD, SIB_PROFILE (auditor | operator | supervisor), SIB_JOURNAL_DIR
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from validador_sib_spec import DEFAULT_SPEC_PATH, GateDecision, SibSpecGate


class SibGateError(RuntimeError):
    """Erro levantado quando o SibSpecGate bloqueia uma operacao."""

    def __init__(self, decision: GateDecision) -> None:
        super().__init__(f"[{decision.rule_id}] {decision.reason}")
        self.decision = decision


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    headers: dict[str, str]

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


TransportFn = Callable[[str, str, dict[str, str], bytes | None, float], HttpResponse]


def load_dotenv_file(env_path: Path | str) -> dict[str, str]:
    """Le um ficheiro .env simples (CHAVE=VALOR) sem dependencias externas."""
    values: dict[str, str] = {}
    p = Path(env_path)
    if not p.exists():
        return values
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def _default_urllib_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> HttpResponse:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return HttpResponse(
                status=resp.status,
                body=resp.read(),
                headers={k.lower(): v for k, v in resp.headers.items()},
            )
    except urllib.error.HTTPError as err:
        return HttpResponse(
            status=err.code,
            body=err.read() if err.fp else b"",
            headers={k.lower(): v for k, v in (err.headers.items() if err.headers else [])},
        )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _safe_action_filename(action_key: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", action_key.strip())
    return f"{clean}.json"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_cycle_state(raw_status: Any) -> str:
    if not raw_status:
        return "INEXISTENTE"
    s = str(raw_status).strip().upper().replace(" ", "_")
    aliases = {
        "CREATED": "CRIADO",
        "PENDING": "CRIADO",
        "APPROVED": "APROVADO",
        "REJECTED": "REPROVADO",
        "OPEN": "ABERTO",
        "OPENED": "ABERTO",
        "RECONCILED": "RECONCILIADO",
        "CLOSED": "FECHADO",
        "PARTIALLY_CLOSED": "PARCIALMENTE_FECHADO",
    }
    return aliases.get(s, s)


class SibClient:
    """Cliente unico de acesso ao SIB, governado por sib-spec.json."""

    def __init__(
        self,
        profile: str,
        *,
        spec_path: Path | str = DEFAULT_SPEC_PATH,
        api_base: str | None = None,
        journal_dir: Path | str | None = None,
        transport: TransportFn = _default_urllib_transport,
        sleep_fn: Callable[[float], None] = time.sleep,
        timeout: float = 60.0,
    ) -> None:
        self.gate = SibSpecGate(spec_path)
        bind = self.gate.bind_profile(profile)
        if not bind.allowed:
            raise SibGateError(bind)
        self.profile = profile
        self.profile_source: str = "unauthenticated"
        self.api_base = (api_base or self.gate.spec.get("api_base") or "https://api.inas.gov.mz/api/v1").rstrip("/")
        self.transport = transport
        self.sleep_fn = sleep_fn
        self.timeout = timeout
        self._token: str | None = None
        self._auth_time: float = 0.0
        self._last_req_ts: float = 0.0
        self.journal_dir: Path | None = None
        if journal_dir is not None:
            jcheck = self.gate.check_journal_path(journal_dir)
            if not jcheck.allowed:
                raise SibGateError(jcheck)
            self.journal_dir = Path(journal_dir)

    @classmethod
    def from_env(
        cls,
        *,
        env_file: Path | str | None = None,
        spec_path: Path | str = DEFAULT_SPEC_PATH,
        transport: TransportFn = _default_urllib_transport,
        sleep_fn: Callable[[float], None] = time.sleep,
        auto_login: bool = True,
    ) -> "SibClient":
        """Cria e autentica o cliente usando variaveis de ambiente ou um ficheiro .env local."""
        file_env = load_dotenv_file(env_file) if env_file else {}

        def _get(key: str, default: str | None = None) -> str | None:
            return os.environ.get(key) or file_env.get(key) or default

        profile = _get("SIB_PROFILE")
        if not profile:
            raise SibGateError(GateDecision(False, "MISSING_SIB_PROFILE", "Definir SIB_PROFILE (auditor, operator ou supervisor).", stop_required=True))

        client = cls(
            profile,
            spec_path=spec_path,
            api_base=_get("SIB_API_BASE"),
            journal_dir=_get("SIB_JOURNAL_DIR"),
            transport=transport,
            sleep_fn=sleep_fn,
        )
        if auto_login:
            email = _get("SIB_EMAIL")
            password = _get("SIB_PASSWORD")
            if not email or not password:
                raise SibGateError(GateDecision(False, "MISSING_SIB_CREDENTIALS", "Definir SIB_EMAIL e SIB_PASSWORD.", stop_required=True))
            client.login(email, password)
        return client

    def _require_ok(self, decision: GateDecision) -> GateDecision:
        if not decision.allowed:
            raise SibGateError(decision)
        return decision

    def _throttle(self) -> None:
        safe_rpm = self.gate.spec.get("rate_limit", {}).get("safe_requests_per_minute", 240)
        if safe_rpm <= 0:
            return
        min_interval = 60.0 / float(safe_rpm)
        now = time.monotonic()
        elapsed = now - self._last_req_ts
        if self._last_req_ts > 0 and elapsed < min_interval:
            self.sleep_fn(min_interval - elapsed)
        self._last_req_ts = time.monotonic()

    def login(self, email: str, password: str) -> dict[str, Any]:
        """Autentica no SIB e valida que o perfil real da conta coincide com o da sessao."""
        login_path = "/auth/login/2fa"
        self._require_ok(self.gate.check_request(self.profile, "POST", login_path))
        payload = json.dumps({"email": email, "password": password}).encode("utf-8")
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        resp = self.transport("POST", self.api_base + login_path, headers, payload, self.timeout)
        self._require_ok(self.gate.check_response("POST", login_path, resp.status, body_bytes=resp.body))
        if resp.status >= 400:
            raise SibGateError(GateDecision(False, f"LOGIN_HTTP_{resp.status}", f"Login recusado com HTTP {resp.status}.", stop_required=True))
        data = resp.json()
        token = data.get("access_token")
        if not token:
            raise SibGateError(GateDecision(False, "MISSING_ACCESS_TOKEN", "Resposta de login sem access_token.", stop_required=True))
        decision, source = self.gate.verify_login_profile(self.profile, data, token)
        self._require_ok(decision)
        self._token = token
        self._auth_time = time.monotonic()
        self.profile_source = source
        return {"profile": self.profile, "profile_source": source}

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        if not self._token:
            raise SibGateError(GateDecision(False, "NOT_AUTHENTICATED", "Chamar login() antes de pedir rotas protegidas.", stop_required=True))
        h = {"Accept": "application/json", "Authorization": f"Bearer {self._token}"}
        if extra:
            h.update(extra)
        return h

    def request_read(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> HttpResponse:
        """Executa uma leitura validada pela spec, com retry controlado em 429/5xx."""
        self._require_ok(self.gate.check_request(self.profile, method, path, json_body=json_body))
        url = self.api_base + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else None
        headers = self._headers({"Content-Type": "application/json"} if json_body is not None else None)
        retry_codes = set(self.gate.spec.get("stop_conditions", {}).get("read_retry_http_codes", [429, 500, 502, 503, 504]))
        max_retries = int(self.gate.spec.get("rate_limit", {}).get("max_read_retries", 3))
        base_wait = float(self.gate.spec.get("rate_limit", {}).get("retry_on_429_base_seconds", 2.0))

        for attempt in range(max_retries + 1):
            self._throttle()
            try:
                resp = self.transport(method.upper(), url, headers, body_bytes, self.timeout)
            except OSError:
                dec = self.gate.check_response(method, path, None, network_dropped=True)
                if attempt >= max_retries or dec.stop_required:
                    raise SibGateError(dec)
                self.sleep_fn(base_wait * (attempt + 1))
                continue

            if resp.status in retry_codes and attempt < max_retries:
                self.sleep_fn(base_wait * (attempt + 1))
                continue

            self._require_ok(self.gate.check_response(method, path, resp.status, body_bytes=resp.body))
            return resp

        raise SibGateError(GateDecision(False, "READ_RETRIES_EXHAUSTED", f"Leitura {method} {path} falhou apos {max_retries} tentativas.", stop_required=True))

    def write_once(
        self,
        action_key: str,
        method: str,
        path: str,
        *,
        cycle_state: str | None = None,
        confirmed: bool = False,
        json_body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = None,
        reconcile_row_count: int | None = None,
        reconcile_ext: str | None = None,
        proof_file_modified: bool = False,
        months_shifted: bool = False,
    ) -> dict[str, Any]:
        """Executa uma escrita idempotente com diario persistente em disco (L-002 e L-004)."""
        if self.journal_dir is None:
            raise SibGateError(
                GateDecision(
                    False,
                    "MISSING_JOURNAL_DIR",
                    "Escritas exigem journal_dir numa pasta persistente do projecto (L-002/L-004).",
                    stop_required=True,
                )
            )
        self._require_ok(self.gate.check_journal_path(self.journal_dir))
        self._require_ok(
            self.gate.check_request(
                self.profile,
                method,
                path,
                cycle_state=cycle_state,
                confirmed=confirmed,
                json_body=json_body,
                reconcile_row_count=reconcile_row_count,
                reconcile_ext=reconcile_ext,
                proof_file_modified=proof_file_modified,
                months_shifted=months_shifted,
            )
        )

        jfile = self.journal_dir / _safe_action_filename(action_key)
        if jfile.exists():
            existing = json.loads(jfile.read_text(encoding="utf-8"))
            st = existing.get("status")
            if st == "confirmado":
                return existing
            if st == "iniciado":
                raise SibGateError(
                    GateDecision(
                        False,
                        "L-002_PENDING_JOURNAL",
                        f"Pedido '{action_key}' ficou em estado 'iniciado'. Conferir o SIB antes de continuar.",
                        stop_required=True,
                    )
                )

        record: dict[str, Any] = {
            "action_key": action_key,
            "status": "iniciado",
            "started_at": _now_iso(),
            "profile": self.profile,
            "profile_source": self.profile_source,
            "method": method.upper(),
            "path": path,
            "cycle_state": cycle_state,
        }
        _atomic_write_json(jfile, record)

        body_bytes = raw_body if raw_body is not None else (json.dumps(json_body).encode("utf-8") if json_body is not None else None)
        extra_headers = {"Content-Type": content_type} if content_type else ({"Content-Type": "application/json"} if json_body is not None else None)
        headers = self._headers(extra_headers)

        self._throttle()
        try:
            resp = self.transport(method.upper(), self.api_base + path, headers, body_bytes, self.timeout)
        except OSError as exc:
            dec = self.gate.check_response(method, path, None, network_dropped=True)
            raise SibGateError(dec) from exc

        dec = self.gate.check_response(method, path, resp.status, body_bytes=resp.body)
        if not dec.allowed:
            record["status"] = "falhou"
            record["finished_at"] = _now_iso()
            record["http_status"] = resp.status
            record["rule_id"] = dec.rule_id
            _atomic_write_json(jfile, record)
            raise SibGateError(dec)

        try:
            parsed: Any = resp.json()
        except Exception:
            parsed = resp.body.decode("utf-8", errors="replace")

        record["status"] = "confirmado"
        record["finished_at"] = _now_iso()
        record["http_status"] = resp.status
        record["response"] = parsed
        _atomic_write_json(jfile, record)
        return record

    # ---- Operacoes canonicas de leitura ----

    def auditar_ciclo(self, cycle_id: int) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, "auditar_ciclos_e_historicos"))
        return self.request_read("GET", f"/payment_cycles/{cycle_id}").json()

    def auditar_mapa(self, map_code: str) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, "auditar_ciclos_e_historicos"))
        return self.request_read("GET", f"/payment_maps/show/{map_code}").json()

    def auditar_historico_af(self, af_code: str) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, "auditar_ciclos_e_historicos"))
        return self.request_read("GET", f"/payment_maps/show_payments/{af_code}").json()

    def exportar_requisicao_fundos(
        self,
        cycle_id: int,
        *,
        region: str,
        payment_provider: str,
        payment_map_codes: list[str],
    ) -> bytes:
        self._require_ok(self.gate.check_operation(self.profile, "exportar_documentos"))
        resp = self.request_read(
            "POST",
            f"/payment_cycles/{cycle_id}/export/fund_request_report",
            json_body={
                "region": region,
                "payment_provider": payment_provider,
                "payment_map_codes": payment_map_codes,
            },
        )
        return resp.body

    def exportar_mapa_fornecedor(self, json_body: dict[str, Any]) -> bytes:
        self._require_ok(self.gate.check_operation(self.profile, "exportar_documentos"))
        return self.request_read("POST", "/payment_maps/export_by_provider", json_body=json_body).body

    # ---- Operacoes canonicas de escrita (Operador) ----

    def criar_ciclo(
        self,
        action_key: str,
        payload: dict[str, Any],
        *,
        domain_ctx: dict[str, Any] | None = None,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, "criar_ciclo", confirmed=confirmed))
        if domain_ctx is not None:
            self._require_ok(self.gate.check_domain_rules(["R3", "R4"], domain_ctx))
        return self.write_once(
            action_key,
            "POST",
            "/payment_cycles",
            cycle_state="INEXISTENTE",
            confirmed=confirmed,
            json_body=payload,
        )

    def importar_mapa(
        self,
        action_key: str,
        cycle_id: int,
        raw_body: bytes,
        content_type: str,
        *,
        month_profiles: Iterable[str],
        month_text_length: int,
        domain_ctx: dict[str, Any] | None = None,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, "importar_mapa", confirmed=confirmed))
        self._require_ok(self.gate.check_import_file(month_profiles, month_text_length))
        cycle_data = self.auditar_ciclo(cycle_id).get("data", {})
        state = _normalize_cycle_state(cycle_data.get("status"))
        if domain_ctx is not None:
            ctx = dict(domain_ctx, cycle_state=state)
            self._require_ok(self.gate.check_domain_rules(["R0", "R2", "C0"], ctx))
        return self.write_once(
            action_key,
            "POST",
            f"/payment_cycles/{cycle_id}/payment_maps/import",
            cycle_state=state,
            confirmed=confirmed,
            raw_body=raw_body,
            content_type=content_type,
        )

    def remover_linha(
        self,
        action_key: str,
        cycle_id: int,
        line_id: int | str,
        *,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, "remover_linhas", confirmed=confirmed))
        cycle_data = self.auditar_ciclo(cycle_id).get("data", {})
        state = _normalize_cycle_state(cycle_data.get("status"))
        line_data = self.request_read("GET", f"/payment_maps/show_item/{line_id}").json().get("data", {})
        self._require_ok(self.gate.check_delete_preconditions([line_data]))
        return self.write_once(
            action_key,
            "DELETE",
            f"/payment_maps/delete_item/{line_id}",
            cycle_state=state,
            confirmed=confirmed,
        )

    def apagar_mapa(
        self,
        action_key: str,
        cycle_id: int,
        map_code: str,
        *,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, "substituir_mapas_ciclo", confirmed=confirmed))
        cycle_data = self.auditar_ciclo(cycle_id).get("data", {})
        state = _normalize_cycle_state(cycle_data.get("status"))
        mapa = self.auditar_mapa(map_code).get("data", {})
        lines = mapa.get("items") or mapa.get("lines") or mapa.get("payment_map_items") or []
        self._require_ok(self.gate.check_delete_preconditions(lines))
        return self.write_once(
            action_key,
            "DELETE",
            f"/payment_maps/{map_code}",
            cycle_state=state,
            confirmed=confirmed,
        )

    # ---- Operacoes canonicas de escrita (Supervisor) ----

    def _supervisor_cycle_action(
        self,
        operation: str,
        action_verb: str,
        action_key: str,
        cycle_id: int,
        *,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        self._require_ok(self.gate.check_operation(self.profile, operation, confirmed=confirmed))
        cycle_data = self.auditar_ciclo(cycle_id).get("data", {})
        state = _normalize_cycle_state(cycle_data.get("status"))
        return self.write_once(
            action_key,
            "PATCH",
            f"/payment_cycles/{cycle_id}/{action_verb}",
            cycle_state=state,
            confirmed=confirmed,
        )

    def aprovar_ciclo(self, action_key: str, cycle_id: int, *, confirmed: bool = False) -> dict[str, Any]:
        return self._supervisor_cycle_action("aprovar_ciclo", "approve", action_key, cycle_id, confirmed=confirmed)

    def reprovar_ciclo(self, action_key: str, cycle_id: int, *, confirmed: bool = False) -> dict[str, Any]:
        return self._supervisor_cycle_action("reprovar_ciclo", "reject", action_key, cycle_id, confirmed=confirmed)

    def fechar_ciclo(self, action_key: str, cycle_id: int, *, confirmed: bool = False) -> dict[str, Any]:
        return self._supervisor_cycle_action("fechar_ciclo", "close", action_key, cycle_id, confirmed=confirmed)

    def reabrir_ciclo(self, action_key: str, cycle_id: int, *, confirmed: bool = False) -> dict[str, Any]:
        return self._supervisor_cycle_action("reabrir_ciclo", "open", action_key, cycle_id, confirmed=confirmed)
