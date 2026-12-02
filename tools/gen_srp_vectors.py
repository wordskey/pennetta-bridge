#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Genera main/srp_prime.h e main/srp_vectors.h per l'autotest dell'SRP in C.

I valori attesi li calcola srptools, cioe' lo stesso codice di homepod_ref.py.
Uso: /usr/bin/python3 tools/gen_srp_vectors.py
"""
import binascii
import hashlib
import os
import sys

from srptools import SRPContext, SRPClientSession, constants

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "main")
USER, PIN = "Pair-Setup", "3939"


def c_array(name, data):
    lines = []
    for i in range(0, len(data), 12):
        lines.append("    " + ", ".join("0x%02x" % b for b in data[i:i + 12]) + ",")
    return "static const uint8_t %s[%d] = {\n%s\n};\n" % (name, len(data), "\n".join(lines))


def new_ctx():
    return SRPContext(USER, PIN, prime=constants.PRIME_3072,
                      generator=constants.PRIME_3072_GEN, hash_func=hashlib.sha512)


def make_vector(label, want_a0=False, want_b0=False, want_s0=False):
    ctx = new_ctx()
    N = int(constants.PRIME_3072, 16)
    while True:  # cerca valori che esercitino il caso richiesto
        a = os.urandom(32)
        salt = os.urandom(16)
        if want_s0:
            salt = b"\x00" + salt[1:]
        client_pub = ctx.get_client_public(int.from_bytes(a, "big"))
        if want_a0 and client_pub.bit_length() > 3072 - 8:
            continue
        # B = k*v + g^b mod N, come lo calcolerebbe un server
        x = ctx.get_common_password_hash(salt)  # bytes, come nella sessione
        v = ctx.get_common_password_verifier(x)
        b = int.from_bytes(os.urandom(32), "big")
        B = ctx.get_server_public(v, b)
        if want_b0 and B.bit_length() > 3072 - 8:
            continue
        break
    Bb = B.to_bytes(384, "big")
    sess = SRPClientSession(new_ctx(), private=binascii.hexlify(a).decode())
    sess.process(binascii.hexlify(Bb).decode(), binascii.hexlify(salt).decode())
    return dict(label=label, a=a, salt=salt, B=Bb,
                A=binascii.unhexlify(sess.public), M1=binascii.unhexlify(sess.key_proof),
                K=binascii.unhexlify(sess.key), M2=binascii.unhexlify(sess.key_proof_hash))


def main():
    N = int(constants.PRIME_3072, 16).to_bytes(384, "big")
    with open(os.path.join(OUT, "srp_prime.h"), "w") as f:
        f.write("// Generato da tools/gen_srp_vectors.py: primo a 3072 bit (RFC 5054), g = 5.\n"
                "#pragma once\n#include <stdint.h>\n\n" + c_array("SRP_N3072", N))

    vecs = [make_vector("normale"), make_vector("salt con primo byte 0", want_s0=True),
            make_vector("A con primo byte 0", want_a0=True),
            make_vector("B con primo byte 0", want_b0=True)]
    with open(os.path.join(OUT, "srp_vectors.h"), "w") as f:
        f.write("// Generato da tools/gen_srp_vectors.py con srptools (username Pair-Setup, PIN 3939).\n"
                "// Valori di prova pubblici, nessun segreto.\n#pragma once\n#include <stdint.h>\n\n")
        for i, v in enumerate(vecs):
            f.write("// Caso %d: %s\n" % (i, v["label"]))
            for k in ("a", "salt", "B", "A", "M1", "K", "M2"):
                f.write(c_array("V%d_%s" % (i, k), v[k]))
            f.write("\n")
        f.write("typedef struct {\n    const char *label;\n    const uint8_t *a, *salt, *B, *A, *M1, *K, *M2;\n"
                "    unsigned salt_len, B_len, A_len;\n} srp_vector_t;\n\n"
                "static const srp_vector_t SRP_VECTORS[] = {\n")
        for i, v in enumerate(vecs):
            f.write('    {"%s", V%d_a, V%d_salt, V%d_B, V%d_A, V%d_M1, V%d_K, V%d_M2, %d, %d, %d},\n'
                    % (v["label"], i, i, i, i, i, i, i, len(v["salt"]), len(v["B"]), len(v["A"])))
        f.write("};\n")
    print("A (byte):", [len(v["A"]) for v in vecs])


main()
