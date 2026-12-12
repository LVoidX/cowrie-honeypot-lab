# lab realism patch r13 (2026-12-11): make the SSH KEXINIT key-exchange, host-key and compression lists
# byte-identical to OpenSSH 9.2p1 Debian-2+deb12u10 (ssh-audit / HASSH-server), and make every advertised method work:
#   kex  = sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com, curve25519-sha256, curve25519-sha256@libssh.org,
#          ecdh-sha2-nistp256/384/521, diffie-hellman-group-exchange-sha256, diffie-hellman-group16-sha512,
#          diffie-hellman-group18-sha512, diffie-hellman-group14-sha256, kex-strict-s-v00@openssh.com
#   host = rsa-sha2-512, rsa-sha2-256, ecdsa-sha2-nistp256, ssh-ed25519
#   comp = none, zlib@openssh.com
# No ext-info-s in our KEXINIT (an OpenSSH server never sends it); EXT_INFO itself is still sent to clients that offer
# ext-info-c, with OpenSSH 9.2's exact server-sig-algs + publickey-hostbound@openssh.com.
# Adds: sntrup761 (pure Python Encap, NTRU Prime round 3 / OpenSSH sntrup761.c), RFC 8268 fixed DH groups,
# strict KEX (Terrapin countermeasure, OpenSSH 9.6 / deb12u2 semantics), OpenSSH-style silent close on a kex
# mismatch (no Twisted "couldn't match all kex parts" DISCONNECT text), and short-exponent pow() DH for all
# finite-field groups (Twisted's path took 45 s for an 8192-bit GEX group) with OpenSSH's public-value check.
# Ciphers and MACs are NOT touched here. Installed as src/cowrie/ssh/r13_sshkex.py and imported from the end of
# src/cowrie/ssh/factory.py, so it monkeypatches at import time before the first connection.
from __future__ import annotations

import hashlib
import importlib
import secrets
import struct
from array import array

from twisted.conch.ssh import _kex
from twisted.conch.ssh import transport as _tt
from twisted.conch.ssh.common import MP, NS, getMP, getNS
from twisted.logger import Logger
from zope.interface import implementer

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

_log = Logger()
_cf = importlib.import_module("cowrie.ssh.factory")
_ct = importlib.import_module("cowrie.ssh.transport")

# ----------------------------------------------------------------------------------------------------------------
# sntrup761 encapsulation (Streamlined NTRU Prime 761, round 3, as in OpenSSH sntrup761.c / supercop ref)
# ----------------------------------------------------------------------------------------------------------------
_P, _Q, _W = 761, 4591, 286
_Q12 = (_Q - 1) // 2
_PK_BYTES = 1158           # Rq_bytes
_ROUNDED_BYTES = 1007
_CT_BYTES = _ROUNDED_BYTES + 32
_SMALL_BYTES = (_P + 3) // 4  # 191
assert array("I").itemsize == 4


def _hash_prefix(b: int, data: bytes) -> bytes:
    return hashlib.sha512(bytes((b,)) + data).digest()[:32]


def _encode(R: list[int], M: list[int]) -> bytes:
    """supercop Encode(): mixed-radix encoding, bytes emitted level by level."""
    out = bytearray()
    while len(R) > 1:
        n = len(R)
        R2, M2 = [], []
        for i in range(0, n - 1, 2):
            m0 = M[i]
            r = R[i] + R[i + 1] * m0
            m = M[i + 1] * m0
            while m >= 16384:
                out.append(r & 255)
                r >>= 8
                m = (m + 255) >> 8
            R2.append(r)
            M2.append(m)
        if n & 1:
            R2.append(R[-1])
            M2.append(M[-1])
        R, M = R2, M2
    r, m = R[0], M[0]
    while m > 1:
        out.append(r & 255)
        r >>= 8
        m = (m + 255) >> 8
    return bytes(out)


def _decode(S: bytes, M: list[int], pos: int = 0) -> list[int]:
    """supercop Decode() (inverse of _encode)."""
    n = len(M)
    if n == 1:
        m = M[0]
        if m == 1:
            return [0]
        if m <= 256:
            return [S[pos] % m]
        return [(S[pos] + (S[pos + 1] << 8)) % m]
    bottom = []
    M2 = []
    for i in range(0, n - 1, 2):
        m = M[i] * M[i + 1]
        if m > 256 * 16383:
            bottom.append((65536, S[pos] + 256 * S[pos + 1]))
            pos += 2
            M2.append((((m + 255) >> 8) + 255) >> 8)
        elif m >= 16384:
            bottom.append((256, S[pos]))
            pos += 1
            M2.append((m + 255) >> 8)
        else:
            bottom.append((1, 0))
            M2.append(m)
    if n & 1:
        M2.append(M[-1])
    R2 = _decode(S, M2, pos)
    out = []
    for k, (t, b) in enumerate(bottom):
        r1, r0 = divmod(b + t * R2[k], M[2 * k])
        out.append(r0)
        out.append(r1 % M[2 * k + 1])
    if n & 1:
        out.append(R2[-1])
    return out


_M_RQ = [_Q] * _P
_M_ROUNDED = [(_Q + 2) // 3] * _P


def _short_random() -> list[int]:
    """Uniform weight-w ternary polynomial (w coefficients +-1, the rest 0)."""
    r = [0] * _P
    rng = secrets.SystemRandom()
    for i in rng.sample(range(_P), _W):
        r[i] = 1 if secrets.randbits(1) else -1
    return r


def _small_encode(f: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, _P - 1, 4):
        out.append((f[i] + 1) | ((f[i + 1] + 1) << 2) | ((f[i + 2] + 1) << 4) | ((f[i + 3] + 1) << 6))
    out.append(f[_P - 1] + 1)
    return bytes(out)


def _kron(a_int: int, positions: list[int]) -> list[int]:
    """Coefficients of a(x) * sum(x^i for i in positions), 32-bit Kronecker slots (no overflow: <= 286*4590)."""
    b = bytearray(4 * _P)
    for i in positions:
        b[4 * i] = 1
    prod = a_int * int.from_bytes(b, "little")
    out = array("I")
    out.frombytes(prod.to_bytes(8 * _P, "little"))
    return out


def sntrup761_enc(pk: bytes) -> tuple[bytes, bytes]:
    """crypto_kem_sntrup761_enc: returns (ciphertext 1039 bytes, session key 32 bytes)."""
    if len(pk) != _PK_BYTES:
        raise ValueError("bad sntrup761 public key length")
    # Rq_decode; h mod q as 0..q-1
    h = [(x - _Q12) % _Q for x in _decode(pk, _M_RQ)]
    r = _short_random()
    # Rq_mult_small(h, r) in Z_q[x]/(x^p - x - 1)
    a_int = int.from_bytes(array("I", h).tobytes(), "little")
    plus = _kron(a_int, [i for i in range(_P) if r[i] == 1])
    minus = _kron(a_int, [i for i in range(_P) if r[i] == -1])
    fg = [plus[k] - minus[k] for k in range(2 * _P - 1)]
    rounded = []
    for j in range(_P):
        v = fg[j] + fg[j + _P - 1] if j >= 1 else fg[j]
        if j + _P <= 2 * _P - 2:
            v += fg[j + _P]
        v %= _Q
        if v > _Q12:
            v -= _Q
        v -= ((v + 1) % 3) - 1  # Round(): subtract F3_freeze
        rounded.append((v + _Q12) // 3)
    c = _encode(rounded, _M_ROUNDED)
    assert len(c) == _ROUNDED_BYTES
    r_enc = _small_encode(r)
    cache = _hash_prefix(4, pk)
    c += _hash_prefix(2, _hash_prefix(3, r_enc) + cache)          # HashConfirm
    k = _hash_prefix(1, _hash_prefix(3, r_enc) + c)               # HashSession(1, r_enc, c)
    return c, k


# ----------------------------------------------------------------------------------------------------------------
# kex table additions
# ----------------------------------------------------------------------------------------------------------------
def _pi_bits(n: int) -> int:
    """floor(2^n * pi) (Machin), for the RFC 3526 MODP primes."""
    one = 1 << (n + 64)

    def arctan_inv(x: int) -> int:
        s = t = one // x
        x2, k, sign = x * x, 1, -1
        while t:
            t //= x2
            s += sign * (t // (2 * k + 1))
            sign, k = -sign, k + 1
        return s

    return (4 * (4 * arctan_inv(5) - arctan_inv(239))) >> 64


def _modp(n: int, k: int) -> int:
    # RFC 3526: p = 2^n - 2^(n-64) - 1 + 2^64 * ( [2^(n-130) pi] + k )
    return 2 ** n - 2 ** (n - 64) - 1 + 2 ** 64 * (_pi_bits(n - 130) + k)


_MODP2048 = _kex._DHGroup14SHA1.prime
assert _modp(2048, 124476) == _MODP2048
_MODP4096 = _modp(4096, 240904)
_MODP8192 = _modp(8192, 4743158)


@implementer(_kex._IFixedGroupKexAlgorithm)
class _DHGroup14SHA256:
    preference = 20
    hashProcessor = hashlib.sha256
    prime = _MODP2048
    generator = 2


@implementer(_kex._IFixedGroupKexAlgorithm)
class _DHGroup16SHA512:
    preference = 21
    hashProcessor = hashlib.sha512
    prime = _MODP4096
    generator = 2


@implementer(_kex._IFixedGroupKexAlgorithm)
class _DHGroup18SHA512:
    preference = 22
    hashProcessor = hashlib.sha512
    prime = _MODP8192
    generator = 2


@implementer(_kex._IPQHybridKexAlgorithm)
class _SNTRUP761X25519SHA512:
    preference = 0
    hashProcessor = hashlib.sha512
    c_pk1_length = 32
    c_pk2_length = _PK_BYTES


SNTRUP_NAMES = (b"sntrup761x25519-sha512", b"sntrup761x25519-sha512@openssh.com")
for _n in SNTRUP_NAMES:
    _kex._kexAlgorithms[_n] = _SNTRUP761X25519SHA512()
_kex._kexAlgorithms[b"diffie-hellman-group14-sha256"] = _DHGroup14SHA256()
_kex._kexAlgorithms[b"diffie-hellman-group16-sha512"] = _DHGroup16SHA512()
_kex._kexAlgorithms[b"diffie-hellman-group18-sha512"] = _DHGroup18SHA512()

STRICT_S = b"kex-strict-s-v00@openssh.com"
STRICT_C = b"kex-strict-c-v00@openssh.com"
KEX_LIST = [
    b"sntrup761x25519-sha512", b"sntrup761x25519-sha512@openssh.com",
    b"curve25519-sha256", b"curve25519-sha256@libssh.org",
    b"ecdh-sha2-nistp256", b"ecdh-sha2-nistp384", b"ecdh-sha2-nistp521",
    b"diffie-hellman-group-exchange-sha256",
    b"diffie-hellman-group16-sha512", b"diffie-hellman-group18-sha512", b"diffie-hellman-group14-sha256",
]
COMPRESSIONS = [b"none", b"zlib@openssh.com"]
# what OpenSSH 9.2p1 sshd sends in SSH_MSG_EXT_INFO (ssh -v: kex_input_ext_info)
EXT_INFO = [
    (b"server-sig-algs", b"ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,"
                         b"ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com,"
                         b"webauthn-sk-ecdsa-sha2-nistp256@openssh.com,ssh-dss,ssh-rsa,rsa-sha2-256,rsa-sha2-512"),
    (b"publickey-hostbound@openssh.com", b"0"),
]

# ----------------------------------------------------------------------------------------------------------------
# factory: final lists per connection (after cowrie's buildProtocol set its own)
# ----------------------------------------------------------------------------------------------------------------
_orig_buildProtocol = _cf.CowrieSSHFactory.buildProtocol


def _buildProtocol(self, addr):
    t = _orig_buildProtocol(self, addr)
    kex = [k for k in KEX_LIST if k in _kex._kexAlgorithms]
    if not self.primes:
        kex.remove(b"diffie-hellman-group-exchange-sha256")
    t.supportedKeyExchanges = kex + [STRICT_S]
    keys = []
    if b"ssh-rsa" in self.privateKeys:
        keys += [b"rsa-sha2-512", b"rsa-sha2-256"]
    keys += [k for k in (b"ecdsa-sha2-nistp256", b"ssh-ed25519") if k in self.privateKeys]
    t.supportedPublicKeys = keys
    t.supportedCompressions = list(COMPRESSIONS)
    return t


_cf.CowrieSSHFactory.buildProtocol = _buildProtocol


# ----------------------------------------------------------------------------------------------------------------
# transport
# ----------------------------------------------------------------------------------------------------------------
def _sendKexInit(self):
    """SSHTransportBase.sendKexInit for the server side, without Twisted's ext-info-s marker."""
    if self._keyExchangeState != self._KEY_EXCHANGE_NONE:
        raise RuntimeError("Cannot send KEXINIT while key exchange state is %r" % (self._keyExchangeState,))
    self.ourKexInitPayload = b"".join([
        bytes((_tt.MSG_KEXINIT,)),
        secrets.token_bytes(16),
        NS(b",".join(self.supportedKeyExchanges)),
        NS(b",".join(self.supportedPublicKeys)),
        NS(b",".join(self.supportedCiphers)),
        NS(b",".join(self.supportedCiphers)),
        NS(b",".join(self.supportedMACs)),
        NS(b",".join(self.supportedMACs)),
        NS(b",".join(self.supportedCompressions)),
        NS(b",".join(self.supportedCompressions)),
        NS(b",".join(self.supportedLanguages)),
        NS(b",".join(self.supportedLanguages)),
        b"\000\000\000\000\000",
    ])
    self.sendPacket(_tt.MSG_KEXINIT, self.ourKexInitPayload[1:])
    self._keyExchangeState = self._KEY_EXCHANGE_REQUESTED
    self._blockedByKeyExchange = []


_tt.SSHServerTransport.sendKexInit = _sendKexInit

HP = _ct.HoneyPotSSHTransport
HP._hh_strict = False      # strict KEX negotiated (client sent kex-strict-c-v00@openssh.com)
HP._hh_initial = True      # still in the initial key exchange (until the client's first NEWKEYS)

_orig_ssh_KEXINIT = HP.ssh_KEXINIT


def _ssh_KEXINIT(self, packet):
    if self._hh_initial and self.sessionID is None:
        try:
            kexAlgs = getNS(packet[16:], 1)[0].split(b",")
        except Exception:
            kexAlgs = []
        if STRICT_C in kexAlgs and STRICT_S in self.supportedKeyExchanges:
            self._hh_strict = True
            if self.incomingPacketSequence != 1:
                self.sendDisconnect(_tt.DISCONNECT_PROTOCOL_ERROR,
                                    b"strict KEX violation: KEXINIT was not the first packet")
                return
    ret = _orig_ssh_KEXINIT(self, packet)
    kexAlg = getattr(self, "_kexAlg", None)
    if kexAlg in (STRICT_S, STRICT_C) and self.transport and not self.transport.disconnecting:
        # a client that lists our marker as a "method": OpenSSH fails choose_kex and just closes
        _log.info("kex marker negotiated as a method, disconnecting")
        self.transport.loseConnection()
    return ret


HP.ssh_KEXINIT = _ssh_KEXINIT

_orig_dispatch = HP.dispatchMessage


def _dispatchMessage(self, messageNum, payload):
    if self._hh_strict and self._hh_initial and messageNum != _tt.MSG_DISCONNECT and not (
            messageNum in (_tt.MSG_KEXINIT, _tt.MSG_NEWKEYS) or 30 <= messageNum <= 49):
        self.sendDisconnect(_tt.DISCONNECT_PROTOCOL_ERROR,
                            b"strict KEX violation: unexpected packet type %d (seqnr %d)"
                            % (messageNum, (self.incomingPacketSequence - 1) & 0xFFFFFFFF))
        return
    return _orig_dispatch(self, messageNum, payload)


HP.dispatchMessage = _dispatchMessage

_orig_sendPacket = HP.sendPacket


def _sendPacket(self, messageType, payload):
    _orig_sendPacket(self, messageType, payload)
    if messageType == _tt.MSG_NEWKEYS and self._hh_strict:
        self.outgoingPacketSequence = 0


HP.sendPacket = _sendPacket

_orig_ssh_NEWKEYS = HP.ssh_NEWKEYS


def _ssh_NEWKEYS(self, packet):
    if self._hh_strict:
        self.incomingPacketSequence = 0
    self._hh_initial = False
    return _orig_ssh_NEWKEYS(self, packet)


HP.ssh_NEWKEYS = _ssh_NEWKEYS

_orig_sendExtInfo = HP.sendExtInfo


def _sendExtInfo(self, extensions):
    return _orig_sendExtInfo(self, list(EXT_INFO))


HP.sendExtInfo = _sendExtInfo

_orig_sendDisconnect = HP.sendDisconnect


def _sendDisconnect(self, reason, desc):
    if reason == _tt.DISCONNECT_KEY_EXCHANGE_FAILED and desc == b"couldn't match all kex parts":
        # OpenSSH: "Unable to negotiate ... no matching ... method found" is logged and the socket closed, no packet
        _log.info("Unable to negotiate: no matching kex method, closing")
        if self.transport:
            self.transport.loseConnection()
        return
    return _orig_sendDisconnect(self, reason, desc)


HP.sendDisconnect = _sendDisconnect

# Finite-field DH with a short private exponent like OpenSSH's dh_gen_key (2*need bits, >= 512), via pow():
# Twisted's cryptography path validates/uses full-size exponents for non-named moduli (GEX 8192 took 45 s here).
def _startEphemeralDH(self):
    bits = max(512, 2 * 8 * _kex.getHashProcessor(self.kexAlg)().digest_size)
    bits = min(bits, self.p.bit_length() - 1)
    x = 0
    while x < 2:
        x = secrets.randbits(bits)
    self._hh_dh_x = x
    self.dhSecretKeyPublicMP = MP(pow(self.g, x, self.p))


def _finishEphemeralDH(self, remoteDHpublicKey):
    secret = pow(remoteDHpublicKey, self._hh_dh_x, self.p)
    del self._hh_dh_x
    return MP(secret)


HP._startEphemeralDH = _startEphemeralDH
HP._finishEphemeralDH = _finishEphemeralDH


def _dh_pub_ok(self, packet, p):
    # OpenSSH dh_pub_is_valid: 1 < e < p-1 and more than one bit set; else fatal (no DISCONNECT text)
    try:
        e, _ = getMP(packet)
    except Exception:
        e = 0
    if e > 1 and e < p - 1 and bin(e).count("1") > 1:
        return True
    _log.info("invalid public DH value, closing")
    self.transport.loseConnection()
    return False


_orig_kexdh_init = HP._ssh_KEXDH_INIT


def _ssh_KEXDH_INIT(self, packet):
    if _dh_pub_ok(self, packet, _kex.getDHGeneratorAndPrime(self.kexAlg)[1]):
        return _orig_kexdh_init(self, packet)


HP._ssh_KEXDH_INIT = _ssh_KEXDH_INIT

_orig_gex_init = HP.ssh_KEX_DH_GEX_INIT


def _ssh_KEX_DH_GEX_INIT(self, packet):
    p = getattr(self, "p", None)
    if p is None or _dh_pub_ok(self, packet, p):
        return _orig_gex_init(self, packet)


HP.ssh_KEX_DH_GEX_INIT = _ssh_KEX_DH_GEX_INIT

_orig_hybrid_init = HP._ssh_KEX_HYBRID_INIT


def _ssh_KEX_HYBRID_INIT(self, packet):
    if self.kexAlg not in SNTRUP_NAMES:
        return _orig_hybrid_init(self, packet)
    # OpenSSH kexsntrup761x25519.c kex_kem_sntrup761x25519_enc
    cInit, _ = getNS(packet)
    if len(cInit) != _PK_BYTES + 32:
        self.transport.loseConnection()  # SSH_ERR_SIGNATURE_INVALID: fatal, no DISCONNECT
        return
    pubHostKey, privHostKey = self._getHostKeys(self.keyAlg)
    ciphertext, kemKey = sntrup761_enc(cInit[:_PK_BYTES])
    ourKey = x25519.X25519PrivateKey.generate()
    try:
        ecdh = ourKey.exchange(x25519.X25519PublicKey.from_public_bytes(cInit[_PK_BYTES:]))
    except ValueError:
        self.transport.loseConnection()
        return
    sharedSecret = NS(hashlib.sha512(kemKey + ecdh).digest())
    sReply = ciphertext + ourKey.public_key().public_bytes(serialization.Encoding.Raw,
                                                           serialization.PublicFormat.Raw)
    h = hashlib.sha512()
    h.update(NS(self.otherVersionString))
    h.update(NS(self.ourVersionString))
    h.update(NS(self.otherKexInitPayload))
    h.update(NS(self.ourKexInitPayload))
    h.update(NS(pubHostKey.blob()))
    h.update(NS(cInit))
    h.update(NS(sReply))
    h.update(sharedSecret)
    exchangeHash = h.digest()
    self.sendPacket(_tt.MSG_KEXDH_REPLY,
                    NS(pubHostKey.blob()) + NS(sReply)
                    + NS(privHostKey.sign(exchangeHash, signatureType=self.keyAlg)))
    self._keySetup(sharedSecret, exchangeHash)


HP._ssh_KEX_HYBRID_INIT = _ssh_KEX_HYBRID_INIT


# ------------------------------------------------------------------------------------------------ no pre-auth banner
# Debian 12's sshd_config has no "Banner" line, so OpenSSH sends no SSH_MSG_USERAUTH_BANNER. Cowrie sent
# /etc/issue.net there, which every client printed ("Debian GNU/Linux 12") before the password prompt.
import cowrie.ssh.userauth as _cua  # noqa: E402

_cua.HoneyPotSSHUserAuthServer.sendBanner = lambda self: None


# ------------------------------------------------------------------------------------------------ ident errors
# OpenSSH's send_error() ends "Invalid SSH identification string." / "Protocol major versions differ." with \r\n;
# Cowrie wrote a bare \n. Only active until the client's version line has been accepted.
_orig_dataReceived = HP.dataReceived


def _dataReceived(self, data):
    if self.gotVersion or self.transport is None:
        return _orig_dataReceived(self, data)
    t = self.transport
    w = t.write

    def _w(b, _w=w):
        if b in (b"Invalid SSH identification string.\n", b"Protocol major versions differ.\n"):
            b = b[:-1] + b"\r\n"
        return _w(b)

    t.write = _w
    try:
        return _orig_dataReceived(self, data)
    finally:
        t.write = w


HP.dataReceived = _dataReceived
