#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
homepod_ref.py - Mittente AirPlay 2 minimale di riferimento.

Fa SOLO i passaggi che dovra' fare il firmware ESP32-S3, nello stesso ordine,
ricostruiti dal log di pyatv sul tuo HomePod mini:

  1. GET /info (facoltativo, solo per leggere il nome)
  2. Abbinamento "transient": /pair-pin-start + /pair-setup (SRP-6a 3072, PIN 3939)
  3. Cifratura del canale di controllo (HKDF-SHA512 + ChaCha20-Poly1305)
  4. SETUP sessione (timing NTP) -> collegamento al canale "event"
  5. SETUP stream (PCM 44.1 kHz / 16 bit / stereo, tipo 96)
  6. Volume, sync, RECORD, FLUSH
  7. Pacchetti audio RTP cifrati + sync ogni secondo + /feedback ogni 2 secondi
  8. TEARDOWN

Uso:
  python3 homepod_ref.py --ip 192.168.1.50              (tono di prova 440 Hz)
  python3 homepod_ref.py --ip 192.168.1.50 --file ~/test.wav

Le librerie srptools e cryptography arrivano gia' installate con pyatv.
"""

import argparse
import binascii
import hashlib
import math
import os
import plistlib
import random
import socket
import struct
import sys
import threading
import time
from array import array

try:
    from srptools import SRPContext, SRPClientSession, constants
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError:
    sys.exit("Mancano delle librerie: installa pyatv (pip install pyatv), che le porta con se'.")

import wave

SAMPLE_RATE = 44100
CHANNELS = 2
FRAMES_PER_PACKET = 352
BYTES_PER_PACKET = FRAMES_PER_PACKET * CHANNELS * 2
LATENCY = 22050 + SAMPLE_RATE  # 66150 campioni (1,5 s), come pyatv
NTP_EPOCH = 2208988800  # secondi tra 1900 e 1970


def log(step, msg):
    print(f"[{step}] {msg}", flush=True)


# ---------------------------------------------------------------- TLV8 ----

TLV_METHOD, TLV_SALT, TLV_PUBKEY, TLV_PROOF, TLV_STATE, TLV_ERROR, TLV_FLAGS = (
    0x00, 0x02, 0x03, 0x04, 0x06, 0x07, 0x13)


def tlv_encode(items):
    """items: lista di (tipo, bytes). I valori >255 byte vanno spezzati."""
    out = bytearray()
    for t, v in items:
        if not v:
            out += bytes([t, 0])
        for i in range(0, len(v), 255):
            chunk = v[i:i + 255]
            out += bytes([t, len(chunk)]) + chunk
    return bytes(out)


def tlv_decode(data):
    res, i, last = {}, 0, None
    while i + 2 <= len(data):
        t, n = data[i], data[i + 1]
        v = data[i + 2:i + 2 + n]
        res[t] = res[t] + v if (t == last and t in res) else v
        last, i = t, i + 2 + n
    return res


# ------------------------------------------------------- crittografia ----

def hkdf(secret, salt, info):
    return HKDF(algorithm=hashes.SHA512(), length=32,
                salt=salt.encode(), info=info.encode()).derive(secret)


def nonce_for(counter):
    return b"\x00" * 4 + counter.to_bytes(8, "little")


def ntp_now():
    t = time.time() + NTP_EPOCH
    sec = int(t)
    return sec & 0xFFFFFFFF, int((t - sec) * 2**32) & 0xFFFFFFFF


# ------------------------------------------------- canale TCP (HAP) ----

class Channel:
    """Connessione TCP; dopo enable() ogni frame e':
    [lunghezza 2 byte LE][dati cifrati][tag 16 byte], max 1024 byte di dati."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.encrypted = False
        self.send_n = self.recv_n = 0

    def enable(self, send_key, recv_key):
        self.send_c = ChaCha20Poly1305(send_key)
        self.recv_c = ChaCha20Poly1305(recv_key)
        self.encrypted = True

    def send(self, data):
        if not self.encrypted:
            self.sock.sendall(data)
            return
        out = bytearray()
        for i in range(0, len(data), 1024):
            chunk = data[i:i + 1024]
            aad = len(chunk).to_bytes(2, "little")
            out += aad + self.send_c.encrypt(nonce_for(self.send_n), chunk, aad)
            self.send_n += 1
        self.sock.sendall(out)

    def _exact(self, n):
        data = b""
        while len(data) < n:
            c = self.sock.recv(n - len(data))
            if not c:
                raise ConnectionError("l'HomePod ha chiuso la connessione")
            data += c
        return data

    def _fill(self):
        if not self.encrypted:
            c = self.sock.recv(4096)
            if not c:
                raise ConnectionError("l'HomePod ha chiuso la connessione")
            self.buf += c
            return
        aad = self._exact(2)
        ct = self._exact(int.from_bytes(aad, "little") + 16)
        self.buf += self.recv_c.decrypt(nonce_for(self.recv_n), ct, aad)
        self.recv_n += 1

    def read_message(self):
        """Legge un messaggio HTTP/RTSP completo: (prima riga, header, corpo)."""
        while b"\r\n\r\n" not in self.buf:
            self._fill()
        idx = self.buf.index(b"\r\n\r\n") + 4
        lines = self.buf[:idx - 4].decode(errors="replace").split("\r\n")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        end = idx + int(headers.get("content-length", "0"))
        while len(self.buf) < end:
            self._fill()
        body, self.buf = self.buf[idx:end], self.buf[end:]
        return lines[0], headers, body


# ---------------------------------------------- connessione di controllo ----

class Control:
    def __init__(self, ip, local_ip):
        self.ch = Channel(socket.create_connection((ip, 7000), timeout=10))
        self.cseq = 0
        self.dacp = "%016X" % random.getrandbits(64)
        self.active_remote = str(random.randint(1, 2**32 - 1))
        self.session_id = random.randint(1, 2**31 - 1)
        self.url = f"rtsp://{local_ip}/{self.session_id}"
        self.lock = threading.Lock()

    def http(self, path, body=b""):
        req = (f"POST {path} HTTP/1.1\r\n"
               "User-Agent: AirPlay/320.20\r\n"
               "Connection: keep-alive\r\n"
               "X-Apple-HKP: 4\r\n"
               "Content-Type: application/octet-stream\r\n"
               f"Content-Length: {len(body)}\r\n\r\n").encode() + body
        self.ch.send(req)
        status, _, rbody = self.ch.read_message()
        if " 200 " not in status + " ":
            raise RuntimeError(f"{path} rifiutato: {status}")
        return rbody

    def rtsp(self, method, uri=None, body=b"", content_type=None, extra=None):
        with self.lock:
            h = {"User-Agent": "AirPlay/550.10", "CSeq": str(self.cseq),
                 "DACP-ID": self.dacp, "Active-Remote": self.active_remote,
                 "Client-Instance": self.dacp}
            self.cseq += 1
            if content_type:
                h["Content-Type"] = content_type
            if extra:
                h.update(extra)
            h["Content-Length"] = str(len(body))
            req = f"{method} {uri or self.url} RTSP/1.0\r\n"
            req += "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
            self.ch.send(req.encode() + body)
            status, headers, rbody = self.ch.read_message()
        if " 200 " not in status + " ":
            raise RuntimeError(f"{method} {uri or ''} rifiutato: {status}")
        return headers, rbody

    def rtsp_plist(self, method, obj):
        _, body = self.rtsp(method, body=plistlib.dumps(obj, fmt=plistlib.FMT_BINARY),
                            content_type="application/x-apple-binary-plist")
        return plistlib.loads(body) if body else {}


# ----------------------------------------------- abbinamento transient ----

def pair_transient(ctl):
    ctl.http("/pair-pin-start")

    # M1: metodo 0, stato 1, flag 0x10 = transient
    m2 = tlv_decode(ctl.http("/pair-setup", tlv_encode(
        [(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01"), (TLV_FLAGS, b"\x10")])))
    if TLV_ERROR in m2:
        raise RuntimeError(f"pair-setup M2: errore {m2[TLV_ERROR].hex()}")
    salt, server_pub = m2[TLV_SALT], m2[TLV_PUBKEY]
    log("pair", f"M2 ricevuto: salt {len(salt)} byte, chiave pubblica {len(server_pub)} byte")

    t0 = time.monotonic()
    ctx = SRPContext("Pair-Setup", "3939", prime=constants.PRIME_3072,
                     generator=constants.PRIME_3072_GEN, hash_func=hashlib.sha512)
    session = SRPClientSession(ctx, private=binascii.hexlify(os.urandom(32)).decode())
    session.process(binascii.hexlify(server_pub).decode(), binascii.hexlify(salt).decode())
    client_pub = binascii.unhexlify(session.public)
    proof = binascii.unhexlify(session.key_proof)
    log("pair", f"calcolo SRP fatto in {(time.monotonic() - t0) * 1000:.0f} ms")

    # M3: stato 3, chiave pubblica A, prova M1
    m4 = tlv_decode(ctl.http("/pair-setup", tlv_encode(
        [(TLV_STATE, b"\x03"), (TLV_PUBKEY, client_pub), (TLV_PROOF, proof)])))
    if TLV_ERROR in m4:
        raise RuntimeError(f"pair-setup M4: errore {m4[TLV_ERROR].hex()} (PIN o calcolo SRP errato)")
    if binascii.unhexlify(session.key_proof_hash) != m4.get(TLV_PROOF, b""):
        log("pair", "ATTENZIONE: la prova dell'HomePod non coincide, provo comunque")
    return binascii.unhexlify(session.key)


# ------------------------------------------------------- canale event ----

class EventChannel(threading.Thread):
    """L'HomePod ci manda qui degli aggiornamenti: basta rispondere 200 OK."""

    def __init__(self, ip, port, shared):
        super().__init__(daemon=True)
        sock = socket.create_connection((ip, port), timeout=10)
        sock.settimeout(None)
        self.ch = Channel(sock)
        self.ch.enable(hkdf(shared, "Events-Salt", "Events-Read-Encryption-Key"),
                       hkdf(shared, "Events-Salt", "Events-Write-Encryption-Key"))

    def run(self):
        try:
            while True:
                first, headers, _ = self.ch.read_message()
                log("event", first)
                self.ch.send(("RTSP/1.0 200 OK\r\nContent-Length: 0\r\nAudio-Latency: 0\r\n"
                              f"CSeq: {headers.get('cseq', '0')}\r\n\r\n").encode())
        except Exception as e:  # noqa: BLE001
            log("event", f"canale chiuso ({e})")


# ------------------------------------------------- server timing (NTP) ----

def timing_server(sock):
    while True:
        data, addr = sock.recvfrom(128)
        if len(data) < 32:
            continue
        send_sec, send_frac = struct.unpack(">II", data[24:32])
        s, f = ntp_now()
        sock.sendto(struct.pack(">BBHIIIIIII", 0x80, 0xD3, 0x0007, 0,
                                send_sec, send_frac, s, f, s, f), addr)


# --------------------------------------------------------------- audio ----

def load_audio(args):
    if args.file:
        path = os.path.expanduser(args.file)
        with wave.open(path, "rb") as w:
            if w.getsampwidth() != 2 or w.getframerate() != SAMPLE_RATE:
                sys.exit("Il WAV deve essere 16 bit a 44100 Hz.")
            nch = w.getnchannels()
            samples = array("h")
            samples.frombytes(w.readframes(w.getnframes()))
        if sys.byteorder == "big":
            samples.byteswap()  # i WAV sono little-endian
        if nch == 1:
            stereo = array("h", [0]) * (2 * len(samples))
            stereo[0::2] = samples
            stereo[1::2] = samples
            samples = stereo
        elif nch != 2:
            sys.exit("Il WAV deve essere mono o stereo.")
        log("audio", f"{path}: {len(samples) / 2 / SAMPLE_RATE:.1f} s, {nch} canali")
    else:
        n = int(args.seconds * SAMPLE_RATE)
        samples = array("h", [0]) * (2 * n)
        for i in range(n):
            v = int(0.3 * 32767 * math.sin(2 * math.pi * 440 * i / SAMPLE_RATE))
            samples[2 * i] = samples[2 * i + 1] = v
        log("audio", f"tono di prova 440 Hz, {args.seconds:.0f} s")

    # Ordine dei byte da mandare: big-endian (standard L16) salvo --le
    want_little = args.le
    if (sys.byteorder == "little") != want_little:
        samples.byteswap()
    raw = samples.tobytes()
    pad = (-len(raw)) % BYTES_PER_PACKET
    raw += b"\x00" * pad
    return [raw[i:i + BYTES_PER_PACKET] for i in range(0, len(raw), BYTES_PER_PACKET)]


# ---------------------------------------------------------------- main ----

def main():
    ap = argparse.ArgumentParser(description="Mittente AirPlay 2 minimale")
    ap.add_argument("--ip", required=True, help="indirizzo IP dell'HomePod")
    ap.add_argument("--file", help="WAV 16 bit 44,1 kHz (se assente: tono 440 Hz)")
    ap.add_argument("--seconds", type=float, default=5, help="durata del tono")
    ap.add_argument("--volume", type=float, default=-20,
                    help="volume AirPlay in dB, da -30 (basso) a 0 (massimo)")
    ap.add_argument("--le", action="store_true",
                    help="manda i campioni little-endian (prova se senti solo rumore)")
    args = ap.parse_args()

    packets = load_audio(args)

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect((args.ip, 7000))
    local_ip = probe.getsockname()[0]
    probe.close()
    log("rete", f"il mio IP: {local_ip}, HomePod: {args.ip}")

    # 1. info
    ctl = Control(args.ip, local_ip)
    _, info = ctl.rtsp("GET", "/info")
    try:
        log("info", f"nome: {plistlib.loads(info).get('name')}")
    except Exception:  # noqa: BLE001
        log("info", "risposta ricevuta")

    # 2-3. abbinamento e cifratura
    shared = pair_transient(ctl)
    ctl.ch.enable(hkdf(shared, "Control-Salt", "Control-Write-Encryption-Key"),
                  hkdf(shared, "Control-Salt", "Control-Read-Encryption-Key"))
    log("pair", "abbinamento riuscito, canale di controllo cifrato")

    timing_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    timing_sock.bind(("0.0.0.0", 0))
    control_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control_sock.bind(("0.0.0.0", 0))
    data_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    threading.Thread(target=timing_server, args=(timing_sock,), daemon=True).start()

    # 4. SETUP sessione
    r = ctl.rtsp_plist("SETUP", {
        "deviceID": "AA:BB:CC:DD:EE:FF",
        "groupContainsGroupLeader": False,
        "isMultiSelectAirPlay": True,
        "macAddress": "AA:BB:CC:DD:EE:FF",
        "model": "iPhone14,3",
        "name": "homepod_ref",
        "osBuildVersion": "20F66",
        "osName": "iPhone OS",
        "osVersion": "16.5",
        "senderSupportsRelay": False,
        "sessionUUID": str(__import__("uuid").uuid4()).upper(),
        "sourceVersion": "690.7.1",
        "statsCollectionEnabled": False,
        "timingPort": timing_sock.getsockname()[1],
        "timingProtocol": "NTP",
    })
    log("setup", f"sessione aperta: {r}")
    events = EventChannel(args.ip, r["eventPort"], shared)
    events.start()

    # 5. SETUP stream
    shk = os.urandom(32)
    r = ctl.rtsp_plist("SETUP", {"streams": [{
        "audioFormat": 0x800,  # PCM 44100/16/2
        "audioMode": "default",
        "controlPort": control_sock.getsockname()[1],
        "ct": 1,
        "isMedia": True,
        "latencyMax": 88200,
        "latencyMin": 11025,
        "shk": shk,
        "spf": FRAMES_PER_PACKET,
        "sr": SAMPLE_RATE,
        "streamConnectionID": ctl.session_id,
        "supportsDynamicStreamID": False,
        "type": 96,
    }]})
    stream = r["streams"][0]
    data_port, remote_ctrl = stream["dataPort"], stream["controlPort"]
    log("setup", f"stream pronto: dati UDP {data_port}, controllo UDP {remote_ctrl}, "
                 f"latenza dichiarata {stream.get('arrivalToRenderLatencyMs')} ms")

    seq = random.randint(0, 0xFFFF)
    ts = LATENCY

    def send_sync(first):
        s, f = ntp_now()
        pkt = struct.pack(">BBHIIII", 0x90 if first else 0x80, 0xD4, 0x0007,
                          (ts - LATENCY) & 0xFFFFFFFF, s, f, ts)
        control_sock.sendto(pkt, (args.ip, remote_ctrl))

    # 6. volume, sync, RECORD, FLUSH
    ctl.rtsp("SET_PARAMETER", body=f"volume: {args.volume:.2f}".encode(),
             content_type="text/parameters")
    send_sync(True)
    ctl.rtsp("RECORD")
    ctl.rtsp("POST", "/feedback")
    ctl.rtsp("FLUSH", extra={"Range": "npt=0-", "Session": "0",
                             "RTP-Info": f"seq={seq};rtptime={ts}"})
    log("play", f"invio {len(packets)} pacchetti...")

    # 7. audio
    cipher = ChaCha20Poly1305(shk)
    start = time.monotonic()
    last_sync = last_fb = start
    for i, pcm in enumerate(packets):
        delay = start + i * FRAMES_PER_PACKET / SAMPLE_RATE - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        now = time.monotonic()
        if now - last_sync >= 1:
            send_sync(False)
            last_sync = now
        if now - last_fb >= 2:
            ctl.rtsp("POST", "/feedback")
            last_fb = now
        header = struct.pack(">BBHII", 0x80, 0xE0 if i == 0 else 0x60, seq, ts, ctl.session_id)
        nonce = nonce_for(i)
        data_sock.sendto(header + cipher.encrypt(nonce, pcm, header[4:12]) + nonce[4:],
                         (args.ip, data_port))
        seq = (seq + 1) & 0xFFFF
        ts = (ts + FRAMES_PER_PACKET) & 0xFFFFFFFF

    log("play", f"audio inviato in {time.monotonic() - start:.1f} s, attendo la fine...")
    time.sleep(2)

    # 8. chiusura
    ctl.rtsp("TEARDOWN", extra={"Session": "0"})
    log("fine", "TEARDOWN ok")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrotto.")
    except Exception as e:  # noqa: BLE001
        print(f"\nERRORE: {e}")
        sys.exit(1)
