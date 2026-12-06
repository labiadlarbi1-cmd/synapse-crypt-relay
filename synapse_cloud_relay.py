#!/usr/bin/env python3
"""
Synapse Crypt v1.4 — Annuaire Aveugle (Numéros Hachés PBKDF2) + Relais WebSocket E2EE.
---------------------------------------------------------------------------------------
100 % ZERO-KNOWLEDGE / ZÉRO LOG / 100 % RAM :
- Aucune dépendance externe (Python 3 standard library asyncio uniquement).
- Ne voit JAMAIS aucun numéro de téléphone en clair (uniquement des empreintes PBKDF2-SHA256).
- Ne possède AUCUNE clé de chiffrement et ne peut lire ni messages, ni appels, ni visio, ni fichiers.
- Un seul port HTTP + WebSocket : compatible Render.com, Fly.io, Railway, Koyeb,
  Cloudflare Tunnel (https://...trycloudflare.com), VPS ou Wi-Fi local.

Lancement :
    python synapse_cloud_relay.py --port 8765
"""
import argparse
import asyncio
import base64
import hashlib
import json
import os
import struct
import time
from urllib.parse import parse_qs, urlparse

WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ONLINE_TTL_SEC = 90.0
RING_TTL_SEC = 45.0
WS_WAIT_TIMEOUT_SEC = 35.0
MAX_HTTP_BODY = 2 * 1024 * 1024  # 2 MiB max pour requêtes /match

# Tout en RAM uniquement (zéro écriture disque, zéro log de données personnelles)
users_by_id = {}          # synapseId -> dict
users_by_phone_hash = {}  # phoneHashHex -> synapseId
pending_rings = {}        # targetSynapseId -> list[dict]
poll_events = {}          # targetSynapseId -> asyncio.Event
ws_waiting_rooms = {}     # roomToken -> (reader, writer, asyncio.Event)


def now_ts() -> float:
    return time.time()


def get_poll_event(synapse_id: str) -> asyncio.Event:
    ev = poll_events.get(synapse_id)
    if ev is None:
        ev = asyncio.Event()
        poll_events[synapse_id] = ev
    return ev


def prune_rings(synapse_id: str):
    rings = pending_rings.get(synapse_id)
    if not rings:
        return []
    cutoff = now_ts() - RING_TTL_SEC
    fresh = [r for r in rings if r.get("ts", 0) >= cutoff]
    if fresh:
        pending_rings[synapse_id] = fresh
    else:
        pending_rings.pop(synapse_id, None)
    return fresh


def pop_rings(synapse_id: str):
    fresh = prune_rings(synapse_id)
    pending_rings.pop(synapse_id, None)
    return fresh


async def send_http_response(writer: asyncio.StreamWriter, status: int, reason: str,
                             body: bytes, content_type: str = "application/json; charset=utf-8"):
    headers = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Access-Control-Allow-Origin: *\r\n"
        f"Cache-Control: no-store\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(headers + body)
    await writer.drain()


async def send_json(writer: asyncio.StreamWriter, obj: dict, status: int = 200):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    reason = "OK" if status == 200 else ("Bad Request" if status == 400 else "Not Found")
    await send_http_response(writer, status, reason, body)


# ===================== RFC 6455 WEBSOCKET BLIND TUNNEL =====================

async def ws_read_frame(reader: asyncio.StreamReader):
    """Lit une trame RFC 6455 (démasque si masquée) -> (opcode, payload) ou (None, None)."""
    try:
        hdr = await reader.readexactly(2)
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        return None, None
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    try:
        if length == 126:
            ext = await reader.readexactly(2)
            length = struct.unpack("!H", ext)[0]
        elif length == 127:
            ext = await reader.readexactly(8)
            length = struct.unpack("!Q", ext)[0]
        if length > 8 * 1024 * 1024:
            return None, None
        mask_key = await reader.readexactly(4) if masked else None
        payload = await reader.readexactly(length) if length > 0 else b""
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        return None, None

    if masked and mask_key:
        arr = bytearray(payload)
        for i in range(len(arr)):
            arr[i] ^= mask_key[i & 3]
        payload = bytes(arr)
    return opcode, payload


def ws_encode_frame(opcode: int, payload: bytes) -> bytes:
    """Encode une trame RFC 6455 serveur->client (non masquée)."""
    b0 = 0x80 | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        header = bytes([b0, n])
    elif n < 65536:
        header = struct.pack("!BBH", b0, 126, n)
    else:
        header = struct.pack("!BBQ", b0, 127, n)
    return header + payload


async def ws_pipe(src_reader: asyncio.StreamReader, dst_writer: asyncio.StreamWriter,
                  src_writer: asyncio.StreamWriter):
    try:
        while True:
            opcode, payload = await ws_read_frame(src_reader)
            if opcode is None:
                break
            if opcode == 0x08:  # Close
                try:
                    dst_writer.write(ws_encode_frame(0x08, b""))
                    await dst_writer.drain()
                except Exception:
                    pass
                break
            elif opcode == 0x09:  # Ping -> Pong local
                try:
                    src_writer.write(ws_encode_frame(0x0A, payload))
                    await src_writer.drain()
                except Exception:
                    pass
            elif opcode == 0x0A:  # Pong
                continue
            elif opcode in (0x01, 0x02, 0x00):  # Binary / Text / Continuation -> transfert aveugle
                dst_writer.write(ws_encode_frame(0x02, payload))
                await dst_writer.drain()
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass


async def handle_ws_relay(room: str, headers: dict, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    ws_key = headers.get("sec-websocket-key", "").strip()
    if not ws_key or not room or len(room) > 96:
        await send_json(writer, {"ok": False, "error": "Invalid WebSocket request"}, 400)
        return

    accept = base64.b64encode(hashlib.sha1((ws_key + WS_MAGIC).encode("ascii")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("ascii")
    writer.write(resp)
    await writer.drain()

    partner = ws_waiting_rooms.pop(room, None)
    if partner is None:
        matched_event = asyncio.Event()
        entry = {"reader": reader, "writer": writer, "event": matched_event, "done": asyncio.Event()}
        ws_waiting_rooms[room] = entry
        try:
            await asyncio.wait_for(matched_event.wait(), timeout=WS_WAIT_TIMEOUT_SEC)
            # Le second client gère le bridge bidirectionnel ; on attend qu'il termine
            await entry["done"].wait()
        except asyncio.TimeoutError:
            if ws_waiting_rooms.get(room) is entry:
                ws_waiting_rooms.pop(room, None)
            try:
                writer.write(ws_encode_frame(0x08, b""))
                await writer.drain()
            except Exception:
                pass
        return

    # On a les 2 clients ! Bridge aveugle E2EE bidirectionnel
    p_reader = partner["reader"]
    p_writer = partner["writer"]
    partner["event"].set()
    try:
        t1 = asyncio.create_task(ws_pipe(reader, p_writer, writer))
        t2 = asyncio.create_task(ws_pipe(p_reader, writer, p_writer))
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        partner["done"].set()
        for w in (writer, p_writer):
            try:
                w.close()
            except Exception:
                pass


# ===================== API HTTP ANNUAIRE AVEUGLE =====================

async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    is_ws_upgraded = False
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        head_text = raw_head.decode("iso-8859-1", errors="replace")
        lines = head_text.split("\r\n")
        if not lines:
            return
        req_parts = lines[0].split(" ")
        if len(req_parts) < 2:
            return
        method = req_parts[0].upper()
        target = req_parts[1]
        parsed = urlparse(target)
        path = parsed.path
        query = parse_qs(parsed.query)

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        # Upgrade WebSocket : /ws/relay/<room>
        if headers.get("upgrade", "").lower() == "websocket" and path.startswith("/ws/relay/"):
            room = path[len("/ws/relay/"):].strip("/")
            is_ws_upgraded = True
            await handle_ws_relay(room, headers, reader, writer)
            return

        # Lecture éventuelle du corps HTTP
        body_bytes = b""
        cl = int(headers.get("content-length", "0") or "0")
        if cl > MAX_HTTP_BODY:
            await send_json(writer, {"ok": False, "error": "Body too large"}, 400)
            return
        if cl > 0:
            body_bytes = await asyncio.wait_for(reader.readexactly(cl), timeout=10.0)

        if method == "OPTIONS":
            await send_http_response(writer, 200, "OK", b"")
            return

        if method == "GET" and path in ("/", "/health"):
            t = now_ts()
            online_cnt = sum(1 for u in users_by_id.values() if (t - u["lastSeen"]) <= ONLINE_TTL_SEC)
            if path == "/health" or "application/json" in headers.get("accept", ""):
                await send_json(writer, {
                    "ok": True,
                    "service": "synapse-blind-directory-relay",
                    "version": "1.4",
                    "registered": len(users_by_id),
                    "online": online_cnt,
                    "zeroKnowledge": True
                })
            else:
                html = (
                    "<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
                    "<title>Synapse Crypt v1.4 — Relais Aveugle</title>"
                    "<style>body{background:#050b16;color:#d6f0ff;font-family:monospace;padding:32px}"
                    ".card{max-width:560px;margin:auto;background:#0a172b;border:1px solid #00e5ff;"
                    "border-radius:12px;padding:24px}h1{color:#00e5ff;font-size:20px}</style></head>"
                    f"<body><div class='card'><h1>⚡ Synapse Crypt v1.4 — Annuaire & Relais Aveugle</h1>"
                    f"<p>Statut : <b style='color:#00e676'>● EN LIGNE</b></p>"
                    f"<p>Utilisateurs actifs : <b>{online_cnt}</b> (inscrits RAM : {len(users_by_id)})</p>"
                    f"<p>Sécurité : <b>100 % Zero-Knowledge</b> — numéros hachés PBKDF2 uniquement, "
                    f"tunnel WebSocket chiffré E2EE de bout en bout, zéro log, zéro stockage disque.</p>"
                    f"</div></body></html>"
                ).encode("utf-8")
                await send_http_response(writer, 200, "OK", html, "text/html; charset=utf-8")
            return

        if method == "POST" and path == "/api/v1/register":
            data = json.loads(body_bytes.decode("utf-8") or "{}")
            sid = str(data.get("synapseId", "")).strip()
            name = str(data.get("displayName", "Synapse")).strip()[:48]
            ph = str(data.get("phoneHash", "")).strip().upper()
            pub = str(data.get("pubKey", "")).strip()
            if not sid:
                await send_json(writer, {"ok": False, "error": "Missing synapseId"}, 400)
                return

            old = users_by_id.get(sid)
            if old and old.get("phoneHash") and old["phoneHash"] != ph:
                if users_by_phone_hash.get(old["phoneHash"]) == sid:
                    users_by_phone_hash.pop(old["phoneHash"], None)

            users_by_id[sid] = {
                "synapseId": sid,
                "displayName": name,
                "phoneHash": ph,
                "pubKey": pub,
                "lastSeen": now_ts(),
            }
            if ph and len(ph) >= 32:
                users_by_phone_hash[ph] = sid

            rings = pop_rings(sid)
            t = now_ts()
            online_cnt = sum(1 for u in users_by_id.values() if (t - u["lastSeen"]) <= ONLINE_TTL_SEC)
            await send_json(writer, {"ok": True, "onlineCount": online_cnt, "pendingRings": rings})
            return

        if method == "POST" and path == "/api/v1/match":
            data = json.loads(body_bytes.decode("utf-8") or "{}")
            my_id = str(data.get("myId", "")).strip()
            hashes = data.get("hashes", [])
            if not isinstance(hashes, list):
                await send_json(writer, {"ok": False, "error": "hashes must be a list"}, 400)
                return
            t = now_ts()
            matches = []
            seen = set()
            for raw_h in hashes[:3000]:
                h = str(raw_h).strip().upper()
                if not h or h in seen:
                    continue
                seen.add(h)
                sid = users_by_phone_hash.get(h)
                if sid and sid != my_id:
                    u = users_by_id.get(sid)
                    if u:
                        matches.append({
                            "phoneHash": h,
                            "synapseId": u["synapseId"],
                            "displayName": u["displayName"],
                            "pubKey": u["pubKey"],
                            "online": (t - u["lastSeen"]) <= ONLINE_TTL_SEC,
                        })
            await send_json(writer, {"ok": True, "matches": matches})
            return

        if method == "POST" and path == "/api/v1/ring":
            data = json.loads(body_bytes.decode("utf-8") or "{}")
            from_id = str(data.get("fromId", "")).strip()
            from_name = str(data.get("fromName", "Contact")).strip()[:48]
            from_ph = str(data.get("fromPhoneHash", "")).strip().upper()
            target_id = str(data.get("targetId", "")).strip()
            room = str(data.get("room", "")).strip()
            if not from_id or not target_id or not room:
                await send_json(writer, {"ok": False, "error": "Missing ring fields"}, 400)
                return

            prune_rings(target_id)
            rings = pending_rings.setdefault(target_id, [])
            rings.append({
                "fromId": from_id,
                "fromName": from_name,
                "fromPhoneHash": from_ph,
                "room": room,
                "ts": now_ts(),
            })
            if len(rings) > 12:
                del rings[:-12]
            get_poll_event(target_id).set()

            tu = users_by_id.get(target_id)
            target_online = bool(tu and (now_ts() - tu["lastSeen"]) <= ONLINE_TTL_SEC)
            await send_json(writer, {"ok": True, "targetOnline": target_online})
            return

        if method == "GET" and path == "/api/v1/poll":
            sid = (query.get("id", [""])[0] or "").strip()
            timeout_s = min(25.0, max(1.0, float((query.get("timeout", ["15"])[0] or "15"))))
            if not sid:
                await send_json(writer, {"ok": False, "error": "Missing id"}, 400)
                return
            if sid in users_by_id:
                users_by_id[sid]["lastSeen"] = now_ts()

            rings = pop_rings(sid)
            if not rings:
                ev = get_poll_event(sid)
                ev.clear()
                try:
                    await asyncio.wait_for(ev.wait(), timeout=timeout_s)
                except asyncio.TimeoutError:
                    pass
                rings = pop_rings(sid)
            if sid in users_by_id:
                users_by_id[sid]["lastSeen"] = now_ts()
            await send_json(writer, {"ok": True, "rings": rings})
            return

        await send_json(writer, {"ok": False, "error": "Not found"}, 404)
    except Exception:
        pass
    finally:
        if not is_ws_upgraded:
            try:
                writer.close()
            except Exception:
                pass


async def run_server(host: str, port: int):
    server = await asyncio.start_server(handle_client, host, port)
    print(f"[SYNAPSE CRYPT v1.4] Annuaire Aveugle + Relais WebSocket E2EE actif sur http://{host}:{port}", flush=True)
    print("  • 100 % RAM (zéro log, zéro écriture disque, zéro clé de déchiffrement)", flush=True)
    print("  • Endpoints : /health, /api/v1/register, /api/v1/match, /api/v1/ring, /api/v1/poll, /ws/relay/<room>", flush=True)
    async with server:
        await server.serve_forever()


def main():
    default_port = int(os.environ.get("PORT", "8765"))
    parser = argparse.ArgumentParser(description="Synapse Crypt v1.4 Blind Directory + WebSocket E2EE Relay")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=default_port)
    args = parser.parse_args()
    asyncio.run(run_server(args.host, args.port))


if __name__ == "__main__":
    main()
