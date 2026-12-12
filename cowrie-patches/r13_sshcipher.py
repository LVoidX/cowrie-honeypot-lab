# lab round 13: SSH cipher + MAC lists byte-identical to OpenSSH 9.2p1 Debian-2+deb12u10 (ssh-audit / HASSH-server)
#   ciphers: chacha20-poly1305@openssh.com aes128-ctr aes192-ctr aes256-ctr aes128-gcm@openssh.com aes256-gcm@openssh.com
#   macs:    umac-64-etm umac-128-etm hmac-sha2-256-etm hmac-sha2-512-etm hmac-sha1-etm umac-64 umac-128
#            hmac-sha2-256 hmac-sha2-512 hmac-sha1
# Twisted conch only has aes-ctr/cbc + plain hmac, so this module adds (all really working, tested against OpenSSH 9.2):
#   - chacha20-poly1305@openssh.com (PROTOCOL.chacha20poly1305), aes{128,256}-gcm@openssh.com (RFC 5647 as OpenSSH does it)
#   - *-etm@openssh.com MACs (length in clear, MAC over seqnr||length||ciphertext)
#   - umac-64 / umac-128 (RFC 4418, as OpenSSH umac.c; nonce = 64-bit big-endian seqnr), plain and -etm
# Installed as src/cowrie/ssh/r13_sshcipher.py and imported from the end of src/cowrie/ssh/factory.py (apply.sh).
# Monkeypatches at import time: twisted's transport.SSHCiphers (superset subclass: legacy names behave exactly as
# before for any other transport), HoneyPotSSHTransport.getPacket/sendPacket/_newKeys (delayed zlib restarts at each rekey, as OpenSSH),
# CowrieSSHFactory.buildProtocol.
# Also sets the compression list to sshd's "none,zlib@openssh.com". Kex / host key lists are NOT touched here.
from __future__ import annotations

import hashlib
import hmac as _hmac
import struct
import zlib
from operator import mul

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.poly1305 import Poly1305
from twisted.conch.ssh import transport as _tr
from twisted.python import randbytes

from cowrie.ssh import factory as _cf
from cowrie.ssh import transport as _ctr

CIPHERS = [
    b"chacha20-poly1305@openssh.com",
    b"aes128-ctr",
    b"aes192-ctr",
    b"aes256-ctr",
    b"aes128-gcm@openssh.com",
    b"aes256-gcm@openssh.com",
]
MACS = [
    b"umac-64-etm@openssh.com",
    b"umac-128-etm@openssh.com",
    b"hmac-sha2-256-etm@openssh.com",
    b"hmac-sha2-512-etm@openssh.com",
    b"hmac-sha1-etm@openssh.com",
    b"umac-64@openssh.com",
    b"umac-128@openssh.com",
    b"hmac-sha2-256",
    b"hmac-sha2-512",
    b"hmac-sha1",
]

# compression is part of HASSH-server too: real sshd 9.2 offers "none,zlib@openssh.com" (cowrie: "zlib@openssh.com,zlib,none")
COMPRESSIONS = [b"none", b"zlib@openssh.com"]

# ------------------------------------------------------------------------------------------------ UMAC (RFC 4418)
_M32 = 0xFFFFFFFF
_M64 = (1 << 64) - 1
_P36 = (1 << 36) - 5
_P64 = (1 << 64) - 59
_P128 = (1 << 128) - 159
_MASK64 = 0x01FFFFFF01FFFFFF
_MASK128 = 0x01FFFFFF01FFFFFF01FFFFFF01FFFFFF


def _nh(a_words, kw):
    """NH over one zero-padded L1 chunk (word count multiple of 8). Message words little-endian, key words big-endian."""
    a = [(m + k) & _M32 for m, k in zip(a_words, kw)]
    return (sum(map(mul, a[0::8], a[4::8])) + sum(map(mul, a[1::8], a[5::8]))
            + sum(map(mul, a[2::8], a[6::8])) + sum(map(mul, a[3::8], a[7::8])))


def _poly64(k, words):
    y = 1
    for m in words:
        if m >= 0xFFFFFFFF00000000:  # maxwordrange 2^64 - 2^32
            y = (k * y + _P64 - 1) % _P64
            y = (k * y + m - 59) % _P64
        else:
            y = (k * y + m) % _P64
    return y


def _poly128(k, words):
    y = 1
    for m in words:
        if m >= (1 << 128) - (1 << 96):
            y = (k * y + _P128 - 1) % _P128
            y = (k * y + m - 159) % _P128
        else:
            y = (k * y + m) % _P128
    return y


class UMAC:
    """UMAC-64 (taglen 8) / UMAC-128 (taglen 16) with a 16-byte AES key, as OpenSSH umac.c."""

    def __init__(self, key: bytes, taglen: int):
        aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()

        def kdf(index, n):
            return b"".join(aes.update(struct.pack(">QQ", index, i)) for i in range(1, (n + 15) // 16 + 1))[:n]

        self.taglen = taglen
        self.iters = it = taglen // 4
        l1 = kdf(1, 1024 + (it - 1) * 16)
        l1w = struct.unpack(">%dI" % (len(l1) // 4), l1)
        self.nhkeys = [l1w[i * 4: i * 4 + 256] for i in range(it)]
        l2 = kdf(2, it * 24)
        self.k64 = [int.from_bytes(l2[i * 24: i * 24 + 8], "big") & _MASK64 for i in range(it)]
        self.k128 = [int.from_bytes(l2[i * 24 + 8: i * 24 + 24], "big") & _MASK128 for i in range(it)]
        l3a, l3b = kdf(3, it * 64), kdf(4, it * 4)
        self.l3k1 = [[int.from_bytes(l3a[i * 64 + j * 8: i * 64 + j * 8 + 8], "big") % _P36 for j in range(8)]
                     for i in range(it)]
        self.l3k2 = [int.from_bytes(l3b[i * 4: i * 4 + 4], "big") for i in range(it)]
        self.pdf = Cipher(algorithms.AES(kdf(0, 16)), modes.ECB()).encryptor()

    def _uhash(self, msg: bytes) -> bytes:
        n = len(msg)
        chunks = []  # (little-endian words of the zero-padded chunk, bit length)
        if n == 0:
            chunks.append(((0,) * 8, 0))
        for off in range(0, n, 1024):
            c = msg[off: off + 1024]
            ln = len(c)
            if ln % 32:
                c += b"\0" * (32 - ln % 32)
            chunks.append((struct.unpack("<%dI" % (len(c) // 4), c), ln * 8))
        out = []
        for i in range(self.iters):
            kw = self.nhkeys[i]
            a = [(_nh(w, kw) + bits) & _M64 for w, bits in chunks]
            if n <= 1024:
                b = a[0]
            elif len(a) <= 2048:  # L1 output <= 2^17 bits
                b = _poly64(self.k64[i], a)
            else:
                y = _poly64(self.k64[i], a[:2048])
                m2 = b"".join(struct.pack(">Q", x) for x in a[2048:]) + b"\x80"
                if len(m2) % 16:
                    m2 += b"\0" * (16 - len(m2) % 16)
                ws = [y] + [int.from_bytes(m2[j: j + 16], "big") for j in range(0, len(m2), 16)]
                b = _poly128(self.k128[i], ws)
            k1 = self.l3k1[i]
            y = sum(((b >> (16 * (7 - j))) & 0xFFFF) * k1[j] for j in range(8)) % _P36
            out.append(((y & _M32) ^ self.l3k2[i]))
        return struct.pack(">%dI" % self.iters, *out)

    def tag(self, nonce: bytes, msg: bytes) -> bytes:
        h = self._uhash(msg)
        if self.taglen == 8:
            idx = nonce[7] & 1
            t = self.pdf.update(nonce[:7] + bytes((nonce[7] & 0xFE,)) + b"\0" * 8)[idx * 8: idx * 8 + 8]
        else:
            t = self.pdf.update(nonce + b"\0" * (16 - len(nonce)))
        return bytes(x ^ y for x, y in zip(h, t))


# ------------------------------------------------------------------------------------------------ MACs
_HMACS = {b"hmac-sha2-512": hashlib.sha512, b"hmac-sha2-384": hashlib.sha384, b"hmac-sha2-256": hashlib.sha256,
          b"hmac-sha1": hashlib.sha1, b"hmac-md5": hashlib.md5}
_UMACS = {b"umac-64@openssh.com": 8, b"umac-128@openssh.com": 16}
_AEAD = {b"chacha20-poly1305@openssh.com": ("chacha", 64, 8),
         b"aes128-gcm@openssh.com": ("gcm", 16, 16), b"aes256-gcm@openssh.com": ("gcm", 32, 16)}
_IMPLICIT = b"<implicit>"


class _Mac:
    def __init__(self, name: bytes, key: bytes):
        self.etm = name.endswith(b"-etm@openssh.com")
        base = name[: -len(b"-etm@openssh.com")] + b"@openssh.com" if self.etm else name
        if self.etm and base not in _UMACS:
            base = base[: -len(b"@openssh.com")]
        self.kind = None
        self.size = 0
        if base in _HMACS:
            self.kind = "hmac"
            self.hash = _HMACS[base]
            self.size = self.hash().digest_size
            self.key = key[: self.size]
        elif base in _UMACS:
            self.kind = "umac"
            self.size = _UMACS[base]
            self.umac = UMAC(key[:16], self.size)

    def compute(self, seq: int, data: bytes) -> bytes:
        if self.kind == "hmac":
            return _hmac.new(self.key, struct.pack(">L", seq) + data, self.hash).digest()
        if self.kind == "umac":
            return self.umac.tag(struct.pack(">Q", seq), data)
        return b""


def _nonce16(counter: int, seq: int) -> bytes:  # cryptography's ChaCha20 = djb variant: 8-byte LE counter + 8-byte nonce
    return struct.pack("<Q", counter) + struct.pack(">Q", seq)


class _Dir:
    """One direction of the connection: framing + crypto. kind = std | etm | gcm | chacha."""

    def __init__(self, cip: bytes, mac: bytes, iv: bytes, key: bytes, integ: bytes, out: bool):
        self.out = out
        self.mac = None
        if cip in _AEAD:
            self.kind, klen, self.bs = _AEAD[cip]
            self.taglen = 16
            if self.kind == "gcm":
                self.gcm = AESGCM(key[:klen])
                self.fixed = iv[:4]
                self.ctr = int.from_bytes(iv[4:12], "big")
            else:
                self.kmain, self.khdr = key[:32], key[32:64]
            return
        alg, klen, mode = _tr.SSHCiphers.cipherMap[cip]
        if alg is None:
            self.ciph = None
            self.bs = 8
        else:
            c = Cipher(alg(key[:klen]), mode(iv[: alg.block_size // 8]))
            self.ciph = c.encryptor() if out else c.decryptor()
            self.bs = alg.block_size // 8
        self.mac = _Mac(mac, integ) if mac and mac != b"none" else None
        self.taglen = self.mac.size if self.mac else 0
        self.kind = "etm" if self.mac and self.mac.etm else "std"

    def crypt(self, data: bytes) -> bytes:
        return self.ciph.update(data) if self.ciph is not None else data

    @property
    def aad(self) -> bool:  # length not encrypted / padding computed without the 4-byte length
        return self.kind != "std"

    # -- outgoing: packet = uint32 len || padlen || payload || padding (plain)
    def seal(self, seq: int, packet: bytes) -> bytes:
        k = self.kind
        if k == "std":
            return self.crypt(packet) + (self.mac.compute(seq, packet) if self.mac else b"")
        if k == "etm":
            ct = packet[:4] + self.crypt(packet[4:])
            return ct + self.mac.compute(seq, ct)
        if k == "gcm":
            nonce = self.fixed + struct.pack(">Q", self.ctr)
            self.ctr = (self.ctr + 1) & _M64
            return packet[:4] + self.gcm.encrypt(nonce, packet[4:], packet[:4])
        # chacha20-poly1305
        hdr = Cipher(algorithms.ChaCha20(self.khdr, _nonce16(0, seq)), None).encryptor().update(packet[:4])
        main = Cipher(algorithms.ChaCha20(self.kmain, _nonce16(0, seq)), None).encryptor()
        polykey = main.update(b"\0" * 64)[:32]  # block 0 -> poly1305 key; payload starts at block 1
        ct = hdr + main.update(packet[4:])
        return ct + Poly1305.generate_tag(polykey, ct)

    # -- incoming (aad kinds): length from the first 4 bytes
    def length(self, seq: int, first4: bytes) -> int:
        if self.kind == "chacha":
            first4 = Cipher(algorithms.ChaCha20(self.khdr, _nonce16(0, seq)), None).decryptor().update(first4)
        return struct.unpack(">L", first4)[0]

    def open(self, seq: int, data: bytes):
        """data = 4-byte length + body + tag (aad kinds). Returns the plain packet (incl. length) or None on bad MAC."""
        k = self.kind
        if k == "etm":
            ct, tag = data[: -self.taglen], data[-self.taglen:]
            if not _hmac.compare_digest(self.mac.compute(seq, ct), tag):
                return None
            return ct[:4] + self.crypt(ct[4:])
        if k == "gcm":
            nonce = self.fixed + struct.pack(">Q", self.ctr)
            try:
                pt = self.gcm.decrypt(nonce, data[4:], data[:4])
            except InvalidTag:
                return None
            self.ctr = (self.ctr + 1) & _M64
            return data[:4] + pt
        ct, tag = data[:-16], data[-16:]
        main = Cipher(algorithms.ChaCha20(self.kmain, _nonce16(0, seq)), None).decryptor()
        polykey = main.update(b"\0" * 64)[:32]
        try:
            Poly1305.verify_tag(polykey, ct, tag)
        except InvalidSignature:
            return None
        return struct.pack(">L", self.length(seq, ct[:4])) + main.update(ct[4:])


# ------------------------------------------------------------------------------------------------ SSHCiphers superset
_BaseCiphers = _tr.SSHCiphers


class R13Ciphers(_BaseCiphers):
    cipherMap = dict(_BaseCiphers.cipherMap)
    macMap = dict(_BaseCiphers.macMap)
    for _n in _AEAD:
        cipherMap[_n] = (None, 0, None)  # never used through the base class (r13 framing only)
    for _n in list(_HMACS) + list(_UMACS):
        for _m in ((_n + b"-etm@openssh.com") if _n in _HMACS else _n.replace(b"@openssh.com", b"-etm@openssh.com"),
                   _n):
            macMap.setdefault(_m, None)
    del _n, _m

    def __init__(self, outCip, inCip, outMac, inMac):
        # AEAD ciphers: OpenSSH doesn't negotiate a MAC at all, so a missing common MAC must not fail the kex
        if outCip in _AEAD and outMac is None:
            outMac = _IMPLICIT
        if inCip in _AEAD and inMac is None:
            inMac = _IMPLICIT
        super().__init__(outCip, inCip, outMac, inMac)

    def setKeys(self, outIV, outKey, inIV, inKey, outInteg, inInteg):
        legacy = (self.outCipType in _BaseCiphers.cipherMap and self.inCipType in _BaseCiphers.cipherMap
                  and self.outMACType in _BaseCiphers.macMap and self.inMACType in _BaseCiphers.macMap)
        if legacy:  # keep encrypt/decrypt/makeMAC/verify working for transports that don't use the r13 framing
            super().setKeys(outIV, outKey, inIV, inKey, outInteg, inInteg)
        self.r13out = _Dir(self.outCipType, self.outMACType, outIV, outKey, outInteg, True)
        self.r13in = _Dir(self.inCipType, self.inMACType, inIV, inKey, inInteg, False)
        self.encBlockSize = self.r13out.bs
        self.decBlockSize = self.r13in.bs
        self.verifyDigestSize = self.r13in.taglen


_tr.SSHCiphers = R13Ciphers  # module global used by ssh_KEXINIT and by cowrie's connectionMade (transport.SSHCiphers)

# ------------------------------------------------------------------------------------------------ transport framing
_orig_getPacket = _tr.SSHTransportBase.getPacket
_orig_sendPacket = _ctr.HoneyPotSSHTransport.sendPacket


def _r13_sendPacket(self, messageType: int, payload: bytes) -> None:
    c = self.currentEncryptions
    if not hasattr(c, "r13out"):
        return _orig_sendPacket(self, messageType, payload)
    if self.transport is None:
        return
    if self._keyExchangeState != self._KEY_EXCHANGE_NONE:
        if not self._allowedKeyExchangeMessageType(messageType):
            self._blockedByKeyExchange.append((messageType, payload))
            return
    d = c.r13out
    payload = bytes((messageType,)) + payload
    if self.outgoingCompression:
        payload = self.outgoingCompression.compress(payload) + self.outgoingCompression.flush(2)
    bs = d.bs
    total = (1 if d.aad else 5) + len(payload)  # OpenSSH: EtM/AEAD pad without the length field
    lenPad = bs - (total % bs)
    if lenPad < 4:
        lenPad += bs
    padding = b"\0" * lenPad if messageType == _tr.MSG_KEXINIT else randbytes.secureRandom(lenPad)
    packet = struct.pack("!LB", 1 + len(payload) + lenPad, lenPad) + payload + padding
    self.transport.write(d.seal(self.outgoingPacketSequence, packet))
    self.outgoingPacketSequence = (self.outgoingPacketSequence + 1) & _M32


def _r13_getPacket(self):
    c = self.currentEncryptions
    if not hasattr(c, "r13in"):
        return _orig_getPacket(self)
    d = c.r13in
    seq = self.incomingPacketSequence
    bs = d.bs
    ms = d.taglen
    if d.aad:
        if len(self.buf) < 4:
            return
        packetLen = d.length(seq, self.buf[:4])
    else:
        if len(self.buf) < bs:
            return
        first = getattr(self, "_r13first", None)
        if first is None:
            first = d.crypt(self.buf[:bs])
        packetLen = struct.unpack("!L", first[:4])[0]
    if packetLen > 1048576:
        self.sendDisconnect(_tr.DISCONNECT_PROTOCOL_ERROR, b"bad packet length %d" % packetLen)
        return
    if len(self.buf) < packetLen + 4 + ms:
        if not d.aad:
            self._r13first = first
        return
    if d.aad:
        mod = packetLen % bs
        if mod != 0 or packetLen < bs:
            self.sendDisconnect(_tr.DISCONNECT_PROTOCOL_ERROR,
                                b"bad packet mod (%d%%%d == %d)" % (packetLen, bs, mod))
            return
        data, self.buf = self.buf[: 4 + packetLen + ms], self.buf[4 + packetLen + ms:]
        packet = d.open(seq, data)
        if packet is None:
            self.sendDisconnect(_tr.DISCONNECT_MAC_ERROR, b"bad MAC")
            return
    else:
        self._r13first = None
        if (packetLen + 4) % bs != 0:
            self.sendDisconnect(_tr.DISCONNECT_PROTOCOL_ERROR,
                                b"bad packet mod (%d%%%d == %d)" % (packetLen + 4, bs, (packetLen + 4) % bs))
            return
        encData, self.buf = self.buf[: 4 + packetLen], self.buf[4 + packetLen:]
        packet = first + d.crypt(encData[bs:])
        if ms:
            macData, self.buf = self.buf[:ms], self.buf[ms:]
            if not _hmac.compare_digest(d.mac.compute(seq, packet), macData):
                self.sendDisconnect(_tr.DISCONNECT_MAC_ERROR, b"bad MAC")
                return
    paddingLen = packet[4]
    payload = packet[5:-paddingLen]
    if self.incomingCompression:
        try:
            payload = self.incomingCompression.decompress(payload)
        except Exception:
            self._log.failure("Error decompressing payload")
            self.sendDisconnect(_tr.DISCONNECT_COMPRESSION_ERROR, b"compression error")
            return
    self.incomingPacketSequence = (seq + 1) & _M32
    return payload


def _r13_newKeys(self):
    """twisted _newKeys + OpenSSH's delayed-compression rule: every NEWKEYS after authentication restarts the
    zlib@openssh.com streams (OpenSSH ssh_set_newkeys -> start_compression_in/out). Without this a rekey with
    Compression=yes broke the connection ('Error decompressing payload')."""
    self._log.debug("NEW KEYS")
    self.currentEncryptions = self.nextEncryptions
    authed = getattr(getattr(self, "service", None), "name", None) == b"ssh-connection"
    if self.outgoingCompressionType == b"zlib" or (self.outgoingCompressionType == b"zlib@openssh.com" and authed):
        self.outgoingCompression = zlib.compressobj(6)
    if self.incomingCompressionType == b"zlib" or (self.incomingCompressionType == b"zlib@openssh.com" and authed):
        self.incomingCompression = zlib.decompressobj()
    self._keyExchangeState = self._KEY_EXCHANGE_NONE
    messages = self._blockedByKeyExchange
    self._blockedByKeyExchange = None
    for messageType, payload in messages:
        self.sendPacket(messageType, payload)


_ctr.HoneyPotSSHTransport.sendPacket = _r13_sendPacket
_ctr.HoneyPotSSHTransport.getPacket = _r13_getPacket
_ctr.HoneyPotSSHTransport._newKeys = _r13_newKeys

# ------------------------------------------------------------------------------------------------ advertised lists
_orig_buildProtocol = _cf.CowrieSSHFactory.buildProtocol


def _r13_buildProtocol(self, addr):
    t = _orig_buildProtocol(self, addr)
    if isinstance(t, _ctr.HoneyPotSSHTransport):
        t.supportedCiphers = list(CIPHERS)
        t.supportedMACs = list(MACS)
        t.supportedCompressions = list(COMPRESSIONS)
    return t


_cf.CowrieSSHFactory.buildProtocol = _r13_buildProtocol
