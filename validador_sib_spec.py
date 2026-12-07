"""Validador executavel e portatil do contrato da API do SIB (sib-spec.json).

Qualquer agente ou script que fale com o SIB deve passar por SibSpecGate
antes de enviar um pedido e depois de receber a resposta.
Sem dependencias externas (biblioteca padrao Python 3).
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


DEFAULT_SPEC_PATH = Path(__file__).resolve().parent / "sib-spec.json"


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    rule_id: str
    reason: str
    stop_required: bool = False


def normalize_path(path: str, *, show_payments_param: str = "{af}") -> str:
    """Converte IDs numericos ou codigos de mapa em placeholders canonicos."""
    clean = path.strip().split("?", 1)[0]
    if not clean.startswith("/"):
        clean = "/" + clean
    clean = re.sub(r"/payment_cycles/\d+", "/payment_cycles/{id}", clean)
    clean = re.sub(r"/payment_maps/show/[^/]+", "/payment_maps/show/{mapa}", clean)
    clean = re.sub(r"/payment_maps/show_item/[^/]+", "/payment_maps/show_item/{linha}", clean)
    clean = re.sub(r"/payment_maps/show_payments/[^/]+", f"/payment_maps/show_payments/{show_payments_param}", clean)
    clean = re.sub(r"/payment_maps/delete_item/[^/]+", "/payment_maps/delete_item/{linha}", clean)
    clean = re.sub(
        r"^/payment_maps/(?!export_by_provider$|export/|show/|show_item/|show_payments/|delete_item/|process_payment$)[^/]+$",
        "/payment_maps/{mapa}",
        clean,
    )
    return clean


def _decode_jwt_payload(token: str | None) -> dict[str, Any]:
    """Descodifica o payload de um JWT usando apenas biblioteca padrao."""
    if not token or token.count(".") != 2:
        return {}
    try:
        payload_b64 = token.split(".")[1]
        padding = "=" * (-len(payload_b64) % 4)
        raw = base64.urlsafe_b64decode(payload_b64 + padding)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _extract_dotted(data: dict[str, Any], dotted_path: str) -> Any:
    cur: Any = data
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _next_month(yyyy_mm: str) -> str:
    year, month = int(yyyy_mm[:4]), int(yyyy_mm[5:7])
    month += 1
    if month > 12:
        month = 1
        year += 1
    return f"{year:04d}-{month:02d}"


class SibSpecGate:
    """Portao unico que aplica o contrato do SIB em tempo de execucao."""

    def __init__(self, spec_path: Path | str = DEFAULT_SPEC_PATH) -> None:
        self.spec_path = Path(spec_path)
        self.spec: dict[str, Any] = json.loads(self.spec_path.read_text(encoding="utf-8"))
        self._active_profile: str | None = None
        self._had_refusal: bool = False

    def bind_profile(self, profile: str) -> GateDecision:
        """Fixa um unico perfil por sessao (proibe 1 processo com 2 contas)."""
        profiles = self.spec["profiles"]
        if profile not in profiles:
            return GateDecision(False, "UNKNOWN_PROFILE", f"Perfil desconhecido: {profile}", stop_required=True)
        if not profiles[profile]["agent_allowed"]:
            return GateDecision(
                False,
                "PROFILE_NOT_ALLOWED_FOR_AGENT",
                f"O perfil '{profile}' nao esta autorizado para execucao automatica.",
                stop_required=True,
            )
        if self._active_profile is not None and self._active_profile != profile:
            rule = "NO_ACCOUNT_SWITCH_AFTER_REFUSAL" if self._had_refusal else "ONE_PROCESS_ONE_PROFILE"
            return GateDecision(
                False,
                rule,
                f"Troca de perfil bloqueada: sessao ja ligada a '{self._active_profile}', recusada troca para '{profile}'.",
                stop_required=True,
            )
        self._active_profile = profile
        return GateDecision(True, "PROFILE_BOUND", f"Perfil '{profile}' associado a esta sessao.")

    def _map_role_value(self, raw: Any) -> str | None:
        aliases = self.spec.get("auth", {}).get("profile_detection", {}).get("role_aliases", {})
        candidates: list[str] = []
        if isinstance(raw, str):
            candidates.append(raw)
        elif isinstance(raw, list):
            for item in raw:
                if isinstance(item, str):
                    candidates.append(item)
                elif isinstance(item, dict):
                    for k in ("name", "code", "role", "slug"):
                        if isinstance(item.get(k), str):
                            candidates.append(item[k])
        for cand in candidates:
            key = cand.strip().upper()
            if key in aliases:
                return aliases[key]
            if cand.strip().lower() in self.spec.get("profiles", {}):
                return cand.strip().lower()
        return None

    def detect_profile_from_login(
        self,
        login_json: dict[str, Any] | None,
        access_token: str | None = None,
    ) -> tuple[str | None, str]:
        """Detecta o perfil real a partir da resposta de /auth/login/2fa ou claims do JWT."""
        cfg = self.spec.get("auth", {}).get("profile_detection", {})
        if isinstance(login_json, dict):
            for dotted in cfg.get("response_paths", []):
                val = _extract_dotted(login_json, dotted)
                mapped = self._map_role_value(val)
                if mapped:
                    return mapped, "api_login"
        jwt_payload = _decode_jwt_payload(access_token)
        if jwt_payload:
            for key in cfg.get("jwt_claim_keys", []):
                mapped = self._map_role_value(jwt_payload.get(key))
                if mapped:
                    return mapped, "jwt_claim"
        return None, "declared"

    def verify_login_profile(
        self,
        declared_profile: str,
        login_json: dict[str, Any] | None,
        access_token: str | None = None,
    ) -> tuple[GateDecision, str]:
        """Confirma que o perfil devolvido pelo SIB no login coincide com o perfil declarado."""
        bind = self.bind_profile(declared_profile)
        if not bind.allowed:
            return bind, "rejected"
        detected, source = self.detect_profile_from_login(login_json, access_token)
        if detected is not None and detected != declared_profile:
            self._had_refusal = True
            return (
                GateDecision(
                    False,
                    "PROFILE_MISMATCH",
                    f"Conta autenticada tem perfil '{detected}' ({source}), mas a sessao pediu '{declared_profile}'.",
                    stop_required=True,
                ),
                source,
            )
        return (
            GateDecision(True, "LOGIN_PROFILE_VERIFIED", f"Perfil '{declared_profile}' confirmado ({source})."),
            source,
        )

    def check_journal_path(self, journal_dir: Path | str) -> GateDecision:
        """Valida L-004: diarios de escrita ficam em pasta persistente, nunca em pastas temporarias."""
        parts = [p.lower() for p in Path(journal_dir).parts]
        forbidden = {p.lower() for p in self.spec.get("journal", {}).get("forbidden_path_parts", ["tmp", "temp", ".tmp"])}
        for part in parts:
            if part in forbidden:
                return GateDecision(
                    False,
                    "L-004_JOURNAL_IN_TEMP_DIR",
                    f"L-004 violada: diario de escrita nao pode ficar em pasta temporaria ({journal_dir}).",
                    stop_required=True,
                )
        return GateDecision(True, "JOURNAL_PATH_OK", "Caminho de diario valido.")

    def check_operation(self, profile: str, operation: str, *, confirmed: bool = False) -> GateDecision:
        """Valida uma operacao canonica definida em sib-spec.json."""
        bind = self.bind_profile(profile)
        if not bind.allowed:
            return bind
        ops = self.spec.get("operations", {})
        if operation not in ops:
            return GateDecision(False, "UNKNOWN_OPERATION", f"Operacao fora da spec: {operation}", stop_required=True)
        op_cfg = ops[operation]
        if profile not in op_cfg.get("allowed_profiles", []):
            return GateDecision(
                False,
                "PROFILE_FORBIDDEN_OPERATION",
                f"Perfil '{profile}' nao tem permissao para a operacao '{operation}'.",
                stop_required=True,
            )
        if op_cfg.get("requires_confirmation") and not confirmed:
            return GateDecision(
                False,
                "MISSING_CONFIRMATION",
                f"Operacao '{operation}' exige confirmacao explicita antes da escrita.",
                stop_required=True,
            )
        return GateDecision(True, "OPERATION_ALLOWED", f"Operacao '{operation}' autorizada para '{profile}'.")

    def check_domain_rules(self, rule_ids: Iterable[str], ctx: dict[str, Any]) -> GateDecision:
        """Avalia as regras de dominio R0-R4 e C0."""
        for rid in rule_ids:
            if rid == "R0":
                if not ctx.get("conta_valida", True):
                    return GateDecision(False, "R0_INVALID_ACCOUNT", "R0: beneficiario sem conta valida no Registo de Contas.", stop_required=True)
            elif rid == "R1":
                if ctx.get("conta_repetida", False):
                    return GateDecision(False, "R1_DUPLICATE_ACCOUNT", "R1: conta ja ligada a outro codigo AF no MPA.", stop_required=True)
            elif rid == "R2":
                fins = list(ctx.get("fins_no_ciclo") or [])
                fim_novo = ctx.get("fim_novo")
                if fim_novo and any(f != fim_novo for f in fins):
                    return GateDecision(False, "R2_MIXED_CYCLE_WINDOWS", f"R2: ciclo mistura janelas finais diferentes ({sorted(set(fins + [fim_novo]))}).", stop_required=True)
            elif rid == "R3":
                ultimo_fim = ctx.get("ultimo_periodo_equipa")
                inicio_novo = ctx.get("inicio_ciclo")
                if ultimo_fim and inicio_novo:
                    esperado = _next_month(ultimo_fim)
                    if inicio_novo != esperado:
                        return GateDecision(False, "R3_PERIOD_GAP", f"R3: ciclo comeca em {inicio_novo}, mas deve comecar em {esperado}.", stop_required=True)
            elif rid == "R4":
                abertos = ctx.get("ciclos_por_reconciliar") or []
                if abertos:
                    return GateDecision(False, "R4_OPEN_CYCLE_EXISTS", f"R4: equipa tem ciclo(s) por reconciliar ({abertos}).", stop_required=True)
            elif rid == "C0":
                estado = ctx.get("cycle_state")
                if estado not in ("CRIADO", "APROVADO", "ABERTO"):
                    return GateDecision(False, "C0_CYCLE_NOT_OPEN", f"C0: ciclo em estado '{estado}' nao aceita mapas.", stop_required=True)
        return GateDecision(True, "DOMAIN_RULES_OK", "Regras de dominio cumpridas.")

    def check_request(
        self,
        profile: str,
        method: str,
        path: str,
        *,
        cycle_state: str | None = None,
        confirmed: bool = False,
        json_body: dict[str, Any] | None = None,
        is_experiment: bool = False,
        proof_file_modified: bool = False,
        months_shifted: bool = False,
        reconcile_row_count: int | None = None,
        reconcile_ext: str | None = None,
    ) -> GateDecision:
        """Valida um pedido antes de sair para a API do SIB."""
        if is_experiment:
            return GateDecision(
                False,
                "NO_PRODUCTION_EXPERIMENTS",
                "Testes exploratorios em producao sao proibidos. Usar o simulador local.",
                stop_required=True,
            )
        if proof_file_modified:
            return GateDecision(
                False,
                "NO_PROOF_FILE_MUTATION",
                "Ficheiro de prova do fornecedor nao pode ser alterado para forcar aceitacao.",
                stop_required=True,
            )
        if months_shifted:
            return GateDecision(
                False,
                "MONTHS_MUST_MATCH_PAID",
                "Meses no SIB devem corresponder exactamente aos meses pagos.",
                stop_required=True,
            )

        bind = self.bind_profile(profile)
        if not bind.allowed:
            return bind

        method_u = method.strip().upper()
        norm_path = normalize_path(path)
        route_key = f"{method_u} {norm_path}"

        for frag in self.spec["never_by_agent"]["forbidden_route_fragments"]:
            if frag in norm_path:
                return GateDecision(
                    False,
                    "FORBIDDEN_ROUTE_FOR_AGENT",
                    f"Rota proibida ao agente ({frag}): {route_key}",
                    stop_required=True,
                )

        routes = self.spec["routes"]
        if route_key not in routes:
            return GateDecision(
                False,
                "ROUTE_NOT_IN_SPEC",
                f"Rota fora da lista oficial da spec: {route_key}",
                stop_required=True,
            )

        allowed_for_profile = self.spec["profiles"][profile]["allowed_routes"]
        if route_key not in allowed_for_profile:
            return GateDecision(
                False,
                "PROFILE_FORBIDDEN_ROUTE",
                f"Perfil '{profile}' nao tem permissao para {route_key}.",
                stop_required=True,
            )

        route_cfg = routes[route_key]
        if route_cfg.get("requires_confirmation") and not confirmed:
            return GateDecision(
                False,
                "MISSING_CONFIRMATION",
                f"Escrita {route_key} exige confirmacao explicita com o item a vista.",
                stop_required=True,
            )

        allowed_states = route_cfg.get("allowed_cycle_states")
        if allowed_states:
            if cycle_state is None:
                return GateDecision(
                    False,
                    "MISSING_CYCLE_STATE",
                    f"Leitura previa obrigatoria: estado do ciclo em falta para {route_key}.",
                    stop_required=True,
                )
            if cycle_state not in allowed_states:
                return GateDecision(
                    False,
                    "INVALID_CYCLE_STATE",
                    f"Estado '{cycle_state}' nao permite {route_key} (permitidos: {allowed_states}).",
                    stop_required=True,
                )

        required_keys = route_cfg.get("required_json_keys", [])
        if required_keys:
            body = json_body or {}
            missing = [k for k in required_keys if k not in body or body[k] in (None, "", [])]
            if missing:
                return GateDecision(
                    False,
                    "INVALID_JSON_PAYLOAD",
                    f"Campos obrigatorios em falta para {route_key}: {missing}",
                    stop_required=True,
                )

        if norm_path.endswith("/reconcile_payment_maps") and reconcile_row_count == 1:
            ext = (reconcile_ext or "").lower().lstrip(".")
            if ext != "xlsx":
                return GateDecision(
                    False,
                    "SINGLE_ROW_REQUIRES_XLSX",
                    "Reconciliacao com 1 linha exige ficheiro .xlsx (o SIB recusa CSV de 1 linha com 422).",
                    stop_required=True,
                )

        return GateDecision(True, "ALLOWED", f"Pedido autorizado pela spec: {route_key}")

    def check_import_file(self, month_profiles: Iterable[str], month_text_length: int) -> GateDecision:
        """Valida L-005 (um ficheiro = um perfil de meses) e limite de texto do campo month."""
        unique = {p.strip() for p in month_profiles if p and p.strip()}
        if not unique:
            return GateDecision(False, "EMPTY_MONTH_PROFILE", "Nenhum perfil de meses encontrado no ficheiro.", stop_required=True)
        if self.spec["schemas"]["import_file"]["single_month_profile_per_file"] and len(unique) > 1:
            return GateDecision(
                False,
                "L-005_MIXED_MONTH_PROFILES",
                f"L-005 violada: ficheiro mistura {len(unique)} perfis de meses ({sorted(unique)}).",
                stop_required=True,
            )
        max_len = self.spec["schemas"]["import_file"]["max_month_text_length"]
        if month_text_length > max_len:
            return GateDecision(
                False,
                "MONTH_TEXT_OVER_LIMIT",
                f"Texto do campo month ({month_text_length} chars) excede o limite confirmado ({max_len}).",
                stop_required=True,
            )
        return GateDecision(True, "IMPORT_FILE_OK", "Ficheiro de importacao valido segundo a spec.")

    def check_delete_preconditions(self, lines: Iterable[dict[str, Any]]) -> GateDecision:
        """Valida L-003: so apagar se nenhuma linha tiver estado de pagamento ou recibo."""
        forbidden = self.spec["schemas"]["delete_preconditions"]["forbidden_non_empty_fields"]
        for idx, line in enumerate(lines, start=1):
            for field in forbidden:
                val = line.get(field)
                if val not in (None, "", False):
                    return GateDecision(
                        False,
                        "L-003_LINE_HAS_PAYMENT_STATE",
                        f"L-003 violada na linha {idx}: campo '{field}' preenchido ({val!r}). Apagar bloqueado.",
                        stop_required=True,
                    )
        return GateDecision(True, "DELETE_SAFE", "Nenhuma linha tem estado de pagamento ou recibo.")

    def check_response(
        self,
        method: str,
        path: str,
        status_code: int | None,
        *,
        body_bytes: bytes = b"",
        network_dropped: bool = False,
    ) -> GateDecision:
        """Valida a resposta do SIB e aplica regras de paragem (L-001, L-002 e magic bytes)."""
        method_u = method.strip().upper()
        norm_path = normalize_path(path)
        route_key = f"{method_u} {norm_path}"
        route_cfg = self.spec["routes"].get(route_key, {})
        is_write = route_cfg.get("kind") == "write"

        if network_dropped:
            if is_write and self.spec["stop_conditions"]["stop_on_network_drop_after_write"]:
                self._had_refusal = True
                return GateDecision(
                    False,
                    "L-002_NETWORK_DROP_AFTER_WRITE",
                    "L-002: ligacao caiu apos escrita. Nao reenviar; ler o diario e consultar o SIB primeiro.",
                    stop_required=True,
                )
            return GateDecision(False, "NETWORK_DROP_READ", "Falha de rede na leitura. Pode tentar ate 3 vezes.", stop_required=False)

        if status_code is None:
            return GateDecision(False, "MISSING_STATUS", "Codigo HTTP ausente.", stop_required=True)

        if is_write and status_code in self.spec["stop_conditions"]["write_stop_http_codes"]:
            self._had_refusal = True
            return GateDecision(
                False,
                f"STOP_WRITE_HTTP_{status_code}",
                f"Escrita recusada com HTTP {status_code}. Parar e escalar para decisao humana.",
                stop_required=True,
            )

        if not is_write and status_code in self.spec["stop_conditions"]["read_stop_http_codes"]:
            self._had_refusal = True
            return GateDecision(
                False,
                f"STOP_READ_HTTP_{status_code}",
                f"Leitura recusada com HTTP {status_code} (L-001/RBAC). Parar sem improvisar.",
                stop_required=True,
            )

        expected_fmt = route_cfg.get("expected_format")
        if expected_fmt == "pdf":
            magic = bytes.fromhex(self.spec["schemas"]["magic_bytes"]["pdf_hex"])
            if not body_bytes.startswith(magic):
                return GateDecision(False, "INVALID_PDF_MAGIC", "Resposta nao comeca por %PDF.", stop_required=True)
        elif expected_fmt == "xls_ole2":
            magic = bytes.fromhex(self.spec["schemas"]["magic_bytes"]["xls_ole2_hex"])
            if not body_bytes.startswith(magic):
                return GateDecision(False, "INVALID_XLS_MAGIC", "Resposta nao comeca por assinatura XLS (D0CF11E0).", stop_required=True)

        return GateDecision(True, "RESPONSE_OK", f"Resposta HTTP {status_code} validada.")

    def check_contract_drift(self, observed_routes: Iterable[str]) -> GateDecision:
        """Detecta se uma actualizacao do SIB alterou rotas esperadas pela spec."""
        observed = {r.strip() for r in observed_routes}
        expected = set(self.spec["routes"].keys())
        missing = sorted(expected - observed)
        if missing:
            return GateDecision(
                False,
                "CONTRACT_DRIFT_DETECTED",
                f"Actualizacao do SIB detectada: {len(missing)} rota(s) em falta: {missing[:5]}",
                stop_required=True,
            )
        return GateDecision(True, "CONTRACT_MATCH", f"Contrato intacto ({len(expected)} rotas conferidas).")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validador do contrato da API do SIB.")
    parser.add_argument("--spec", default=str(DEFAULT_SPEC_PATH), help="Caminho para sib-spec.json")
    parser.add_argument("--summary", action="store_true", help="Mostra resumo da spec carregada")
    parser.add_argument("--profile", help="Perfil a testar (auditor, operator, supervisor)")
    parser.add_argument("--method", help="Metodo HTTP")
    parser.add_argument("--path", help="Rota da API do SIB")
    parser.add_argument("--state", help="Estado actual do ciclo")
    parser.add_argument("--confirmed", action="store_true", help="Indica confirmacao explicita")
    args = parser.parse_args(argv)

    gate = SibSpecGate(args.spec)
    if args.summary:
        print(
            json.dumps(
                {
                    "spec_version": gate.spec["spec_version"],
                    "status": gate.spec["status"],
                    "profiles": list(gate.spec["profiles"].keys()),
                    "routes_count": len(gate.spec["routes"]),
                    "operations_count": len(gate.spec.get("operations", {})),
                    "forbidden_fragments": gate.spec["never_by_agent"]["forbidden_route_fragments"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if not (args.profile and args.method and args.path):
        parser.error("Use --summary ou informe --profile, --method e --path.")

    res = gate.check_request(args.profile, args.method, args.path, cycle_state=args.state, confirmed=args.confirmed)
    print(json.dumps(res.__dict__, ensure_ascii=False, indent=2))
    return 0 if res.allowed else 2


if __name__ == "__main__":
    sys.exit(main())
