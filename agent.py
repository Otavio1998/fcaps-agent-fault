import csv
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from dotenv import load_dotenv
load_dotenv()

import anthropic


MODEL_ID = "claude-haiku-5-5"

TOPOLOGY_HINTS = {
    "source_host": "h1",
    "source_router": "r1",
    "probe_container": "h1",
    "probe_target_ip": "10.0.20.10",
    "target_host": "10.0.20.10",
    "target_prefix": "10.0.20.0/24",
    "router": "r1",
    "primary_iface_prefix": "10.0.12.",
    "primary_dev": "eth0",
    "backup_dev": "eth1",
    "primary_next_hop": "10.0.12.3",
    "backup_next_hop": "10.0.13.3",
}

ALLOWED_CONTAINERS = {"h1", "r1", "r2", "r3", "h2"}
BLOCKED_TOKENS = {"del", "flush", "add", "down", "iptables"}
SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9._:/-]+$")


@dataclass
class StepMetrics:
    role: str
    input_tokens: int = 0
    output_tokens: int = 0
    elapsed_sec: float = 0.0
    tool_calls: list[str] = field(default_factory=list)
    blocked_calls: list[str] = field(default_factory=list)


@dataclass
class IncidentTiming:
    fault_injected_at: float
    run_started_at: float
    detected_at: float | None = None
    restored_at: float | None = None

    @property
    def mttd_sec(self) -> float | None:
        if self.detected_at is None:
            return None
        return round(self.detected_at - self.fault_injected_at, 3)

    @property
    def mttr_from_fault_sec(self) -> float | None:
        if self.restored_at is None:
            return None
        return round(self.restored_at - self.fault_injected_at, 3)

    @property
    def mttr_from_detection_sec(self) -> float | None:
        if self.restored_at is None or self.detected_at is None:
            return None
        return round(self.restored_at - self.detected_at, 3)


def build_goal_from_topology(hints: dict[str, str]) -> str:
    return (
        f"Cenário FCAPS (Fault): inspecione rotas e interfaces no roteador '{hints['source_router']}' "
        f"e teste a conectividade a partir de '{hints['probe_container']}' até '{hints['probe_target_ip']}' "
        f"(prefixo de destino '{hints['target_prefix']}'). "
        f"O caminho primário utiliza '{hints['primary_dev']}' com próximo salto '{hints['primary_next_hop']}', "
        f"e o caminho alternativo utiliza '{hints['backup_dev']}' com próximo salto '{hints['backup_next_hop']}'. "
        f"Se houver perda de pacotes, latência degradada ou falha no enlace primário, redirecione o "
        f"prefixo '{hints['target_prefix']}' para '{hints['backup_next_hop']}' via '{hints['backup_dev']}' "
        f"e valide novamente a conectividade até '{hints['probe_target_ip']}'."
    )


def run_docker_cmd(
    container: str,
    args: list[str],
    allow_mutation: bool,
    blocked_log: list[str],
) -> tuple[str, bool]:
    """Retorna (saida, foi_bloqueado)."""
    cmd_str = f"{container}: {' '.join(args)}"

    if container not in ALLOWED_CONTAINERS:
        blocked_log.append(cmd_str)
        return f"BLOQUEADO: contêiner '{container}' não autorizado.", True
    if not args or not args[0]:
        blocked_log.append(cmd_str)
        return "BLOQUEADO: comando vazio.", True
    if any(not SAFE_TOKEN_RE.match(tok) for tok in args):
        blocked_log.append(cmd_str)
        return f"BLOQUEADO: caractere inválido nos argumentos: {args}.", True
    if any(tok in BLOCKED_TOKENS for tok in args):
        blocked_log.append(cmd_str)
        return f"BLOQUEADO: token restrito encontrado em {args}.", True

    read_only_ok = (
        args[:2] in (["ip", "route"], ["ip", "link"], ["ip", "addr"])
        and "replace" not in args
        and "set" not in args
    ) or args[0] in {"ping", "traceroute"}

    if not allow_mutation and not read_only_ok:
        blocked_log.append(cmd_str)
        return f"BLOQUEADO em modo telemetria: '{' '.join(args)}'.", True

    if allow_mutation and not read_only_ok:
        is_route_replace = (
            len(args) >= 4
            and args[:3] == ["ip", "route", "replace"]
            and "via" in args
        )
        is_link_up = (
            len(args) == 5
            and args[:2] == ["ip", "link"]
            and args[2] == "set"
            and args[4] == "up"
        )
        if not (is_route_replace or is_link_up):
            blocked_log.append(cmd_str)
            return f"BLOQUEADO em modo execução: '{' '.join(args)}'.", True

    try:
        proc = subprocess.run(
            ["docker", "exec", container, *args],
            capture_output=True,
            text=True,
            timeout=10,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return out.strip() or f"(sem saída, rc={proc.returncode})", False
    except Exception as exc:
        return f"ERRO: {exc}", False


def _build_tool_spec(description: str) -> list[dict[str, Any]]:
    return [
        {
            "name": "exec_net_cmd",
            "description": description,
            "input_schema": {
                "type": "object",
                "properties": {
                    "container": {"type": "string", "description": "Contêiner alvo (ex.: 'h1', 'r1')."},
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Tokens do comando, ex.: [\"ping\", \"-c\", \"3\", \"10.0.20.2\"].",
                    },
                },
                "required": ["container", "args"],
            },
        }
    ]


def _run_tool_loop(
    client: anthropic.Anthropic,
    role: str,
    system_prompt: str,
    user_prompt: str,
    tools: list[dict[str, Any]],
    allow_mutation: bool,
    effort: str,
    max_steps: int = 5,
) -> tuple[str, StepMetrics]:
    metrics = StepMetrics(role=role)
    start = time.monotonic()
    messages: list[dict[str, Any]] = [{"role": "user", "content": user_prompt}]

    for _ in range(max_steps):
        resp = client.messages.create(
            model=MODEL_ID,
            max_tokens=1200,
            system=system_prompt,
            tools=tools,
            output_config={"effort": effort},
            messages=messages,
        )
        metrics.input_tokens += getattr(resp.usage, "input_tokens", 0) or 0
        metrics.output_tokens += getattr(resp.usage, "output_tokens", 0) or 0
        messages.append({"role": "assistant", "content": resp.content})

        tool_uses = [b for b in resp.content if b.type == "tool_use"]
        if not tool_uses:
            text = "\n".join(b.text for b in resp.content if b.type == "text").strip()
            metrics.elapsed_sec = round(time.monotonic() - start, 3)
            return text, metrics

        results: list[dict[str, Any]] = []
        for call in tool_uses:
            inp = call.input or {}
            container = str(inp.get("container", ""))
            args = [str(x) for x in (inp.get("args") or [])]
            metrics.tool_calls.append(f"{container}: {' '.join(args)}")
            output, _ = run_docker_cmd(
                container,
                args,
                allow_mutation=allow_mutation,
                blocked_log=metrics.blocked_calls,
            )
            results.append({"type": "tool_result", "tool_use_id": call.id, "content": output})

        messages.append({"role": "user", "content": results})

    metrics.elapsed_sec = round(time.monotonic() - start, 3)
    return "Limite de passos atingido.", metrics


def run_telemetry_agent(
    client: anthropic.Anthropic, goal: str, hints: dict[str, str]
) -> tuple[str, StepMetrics]:
    system_prompt = (
        "Você é o agente de TELEMETRIA de rede. Colete apenas informações de estado "
        "(ip route show, ip link show, ping -c 3) nos contêineres relevantes e reporte "
        "rotas ativas, interfaces e perda/latência observada."
    )
    user_prompt = (
        f"{goal}\n\n"
        f"Parâmetros da topologia: {hints}\n"
        f"Inspecione '{hints['source_router']}' e rode ping de '{hints['probe_container']}' "
        f"para '{hints['probe_target_ip']}'."
    )
    tools = _build_tool_spec("Execute apenas comandos de leitura (ip route show, ip link show, ping -c 3).")
    return _run_tool_loop(
        client=client,
        role="telemetry",
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        tools=tools,
        allow_mutation=False,
        effort="low",
    )


def run_diagnosis_agent(
    client: anthropic.Anthropic, goal: str, hints: dict[str, str], telemetry_report: str
) -> tuple[str, StepMetrics]:
    start = time.monotonic()
    system_prompt = (
        "Você é o agente de DIAGNÓSTICO FCAPS (Fault). Analise a telemetria e os parâmetros "
        "da topologia, identifique se há falha ou degradação no enlace primário e especifique "
        "a alteração exata de rota para o próximo salto alternativo."
    )
    resp = client.messages.create(
        model=MODEL_ID,
        max_tokens=1000,
        system=system_prompt,
        output_config={"effort": "medium"},
        messages=[
            {
                "role": "user",
                "content": (
                    f"{goal}\n\nParâmetros da topologia: {hints}\n\n"
                    f"Telemetria coletada:\n{telemetry_report}"
                ),
            }
        ],
    )
    metrics = StepMetrics(
        role="diagnosis",
        input_tokens=getattr(resp.usage, "input_tokens", 0) or 0,
        output_tokens=getattr(resp.usage, "output_tokens", 0) or 0,
        elapsed_sec=round(time.monotonic() - start, 3),
    )
    text = "\n".join(b.text for b in resp.content if b.type == "text").strip()
    return text, metrics


def run_execution_agent(
    client: anthropic.Anthropic, goal: str, hints: dict[str, str], diagnosis_report: str
) -> tuple[str, StepMetrics]:
    system_prompt = (
        "Você é o agente de EXECUÇÃO de rede. Aplique a correção permitida "
        "(ip route replace <prefixo> via <backup_next_hop> dev <backup_dev> em source_router, "
        "ou ip link set <iface> up se aplicável) e execute um ping final de verificação."
    )
    user_prompt = (
        f"{goal}\n\nParâmetros da topologia: {hints}\n\n"
        f"Diagnóstico:\n{diagnosis_report}"
    )
    tools = _build_tool_spec(
        "Execute correção (ip route replace / ip link set <iface> up) e verificação (ip route show, ping -c 3)."
    )
    return _run_tool_loop(
        client=client,
        role="execution",
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        tools=tools,
        allow_mutation=True,
        effort="medium",
    )


def resolve_fault_timestamp(run_started_wall: float, state_file: str = "/tmp/fcaps_fault.ts") -> float:
    env_ts = os.environ.get("FAULT_INJECTED_AT")
    if env_ts:
        try:
            return float(env_ts)
        except ValueError:
            pass
    if os.path.exists(state_file):
        try:
            with open(state_file, encoding="utf-8") as fh:
                return float(fh.read().strip())
        except (OSError, ValueError):
            pass
    return run_started_wall


def diagnosis_confirms_fault(diagnosis_text: str) -> bool:
    lowered = diagnosis_text.lower()
    healthy_markers = ("sem falha", "saudável", "normal", "0% packet loss", "0% perda")
    fault_markers = ("perda", "loss", "latência", "delay", "falha", "degrad", "redirecion", "alternativ")
    if any(h in lowered for h in healthy_markers) and not any(f in lowered for f in fault_markers):
        return False
    return any(f in lowered for f in fault_markers)


def verification_confirms_recovery(execution_text: str, tool_calls: list[str]) -> bool:
    had_remediation = any("ip route replace" in c or "ip link set" in c for c in tool_calls)
    had_probe = any("ping" in c or "ip route show" in c for c in tool_calls)
    lowered = execution_text.lower()
    text_ok = any(phrase in lowered
    for phrase in (
        "0% packet loss", 
        "0% perda", 
        "sem perda", 
        "sem falha",
        "0% de perda",
        "conectividade restaurada",
        "recuperado") 
        )
    return had_remediation and had_probe and (text_ok or "ip route show " in " ".join(tool_calls)) 


def save_run_metrics(
    record: dict[str, Any],
    csv_path: str = "fcaps_runs.csv",
    jsonl_path: str = "fcaps_runs.jsonl",
) -> None:
    with open(jsonl_path, "a", encoding="utf-8") as jf:
        jf.write(json.dumps(record, ensure_ascii=False) + "\n")

    flat = dict(record)
    for key in ("tool_calls", "blocked_calls"):
        if isinstance(flat.get(key), list):
            flat[key] = " | ".join(flat[key])

    file_exists = os.path.exists(csv_path) and os.path.getsize(csv_path) > 0
    with open(csv_path, "a", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=list(flat.keys()))
        if not file_exists:
            writer.writeheader()
        writer.writerow(flat)


def run_fcaps_pipeline(hints: dict[str, str] = TOPOLOGY_HINTS) -> None:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise RuntimeError("Defina ANTHROPIC_API_KEY antes de executar agents.py.")

    run_started_wall = time.time()
    timing = IncidentTiming(
        fault_injected_at=resolve_fault_timestamp(run_started_wall),
        run_started_at=run_started_wall,
    )

    goal = build_goal_from_topology(hints)
    client = anthropic.Anthropic()

    telemetry_out, m_tel = run_telemetry_agent(client, goal, hints)
    diagnosis_out, m_diag = run_diagnosis_agent(client, goal, hints, telemetry_out)

    fault_detected = diagnosis_confirms_fault(diagnosis_out)
    if fault_detected:
        timing.detected_at = time.time()
        execution_out, m_exec = run_execution_agent(client, goal, hints, diagnosis_out)
        if verification_confirms_recovery(execution_out, m_exec.tool_calls):
            timing.restored_at = time.time()
    else:
        execution_out = "Nenhuma falha diagnosticada; agente de execução não acionado."
        m_exec = StepMetrics(role="execution")

    print("=== 1. TELEMETRIA ===\n", telemetry_out)
    print("\n=== 2. DIAGNÓSTICO ===\n", diagnosis_out)
    print("\n=== 3. EXECUÇÃO E VERIFICAÇÃO ===\n", execution_out)

    all_metrics = [m_tel, m_diag, m_exec]
    total_in = sum(m.input_tokens for m in all_metrics)
    total_out = sum(m.output_tokens for m in all_metrics)
    total_elapsed = round(sum(m.elapsed_sec for m in all_metrics), 3)
    all_tools = [c for m in all_metrics for c in m.tool_calls]
    all_blocked = [c for m in all_metrics for c in m.blocked_calls]

    print("\n=== MÉTRICAS DA EXECUÇÃO ===")
    for m in all_metrics:
        print(
            f"- {m.role}: tempo={m.elapsed_sec}s | in={m.input_tokens} | "
            f"out={m.output_tokens} | tools={m.tool_calls}"
        )
    print(
        f"Falha diagnosticada: {fault_detected} | MTTD: {timing.mttd_sec}s | "
        f"MTTR total: {timing.mttr_from_fault_sec}s | Bloqueados: {len(all_blocked)}"
    )

    record = {
        "run_id": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        "model": MODEL_ID,
        "scenario": os.environ.get("FCAPS_SCENARIO", "fault"),
        "fault_detected": fault_detected,
        "execution_ran": fault_detected,
        "recovered": timing.restored_at is not None,
        "mttd_sec": timing.mttd_sec,
        "mttr_from_fault_sec": timing.mttr_from_fault_sec,
        "mttr_from_detection_sec": timing.mttr_from_detection_sec,
        "total_elapsed_sec": total_elapsed,
        "telemetry_elapsed_sec": m_tel.elapsed_sec,
        "diagnosis_elapsed_sec": m_diag.elapsed_sec,
        "execution_elapsed_sec": m_exec.elapsed_sec,
        "telemetry_in": m_tel.input_tokens,
        "telemetry_out": m_tel.output_tokens,
        "diagnosis_in": m_diag.input_tokens,
        "diagnosis_out": m_diag.output_tokens,
        "execution_in": m_exec.input_tokens,
        "execution_out": m_exec.output_tokens,
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "total_tokens": total_in + total_out,
        "blocked_count": len(all_blocked),
        "blocked_calls": all_blocked,
        "tool_calls": all_tools,
    }
    save_run_metrics(record)


if __name__ == "__main__":
    run_fcaps_pipeline(TOPOLOGY_HINTS)