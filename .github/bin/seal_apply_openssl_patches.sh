#!/bin/bash
# seal: apply the OpenSSL CVE backports vendored in seal-openssl/ to the
# pristine OpenSSL source tree in the current directory, in file-name order,
# then fail unless every fix is present in the tree about to be compiled.
# Every leg that builds the OpenSSL the wheels statically bundle (manylinux,
# macOS, Windows) runs this between extracting the release tarball and
# Configure, so the shipped libssl/libcrypto always carry the fixes.
#
# Usage: seal_apply_openssl_patches.sh <path to seal-openssl/>
set -euxo pipefail
export LC_ALL=C

# Windows passes backslash paths, which bash would read as glob escapes.
PATCH_DIR="${1//\\//}"

# The seal-openssl/ patches arrive with the CVE patches. The unpatched base
# build (version patch only) has no seal-openssl/ directory and compiles the
# pristine OpenSSL release, exactly as the public wheels bundle it.
if ! compgen -G "$PATCH_DIR/*.patch" >/dev/null; then
    echo "seal: no seal-openssl patches in $PATCH_DIR (unpatched base build): building the pristine OpenSSL release"
    exit 0
fi

# Inside a git work tree `git apply` only patches paths below the current
# directory and silently skips the rest, so the tree must stand alone.
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "$(pwd) is inside a git work tree; extract OpenSSL outside it" >&2
    exit 1
fi
test -f VERSION.dat
test -f ssl/statem/statem_clnt.c
test -f crypto/pkcs7/pk7_smime.c

count=0
for p in "$PATCH_DIR"/*.patch; do
    echo "applying $(basename "$p")"
    # A Windows checkout with core.autocrlf=true turns the patch into CRLF,
    # which no longer matches the LF OpenSSL sources; strip the CRs, and keep
    # git from rewriting the patched files with CRLF on the way out.
    tr -d '\r' < "$p" | git -c core.autocrlf=false apply --verbose -
    count=$((count + 1))
done
# Every vendored patch must have been applied: 01-04 and 06-57 (there is no 05).
test "$count" -eq 56

# Fix-line gates, one per vendored patch: fail the build if a fix is absent.
# CVE-2024-12797: RPK verification failure is fatal under SSL_VERIFY_PEER.
if [ -f "$PATCH_DIR/01-CVE-2024-12797.patch" ]; then
    grep -F 'v_ok = ssl_verify_rpk(sc, sc->session->peer_rpk);' ssl/statem/statem_clnt.c
    grep -F 'if (v_ok <= 0 && sc->verify_mode != SSL_VERIFY_NONE) {' ssl/statem/statem_clnt.c
fi
# CVE-2026-45447: PKCS7_verify() frees only the BIOs it pushed, never the
# caller-owned indata BIO.
if [ -f "$PATCH_DIR/02-CVE-2026-45447.patch" ]; then
    grep -F 'while (p7bio != NULL && p7bio != indata) {' crypto/pkcs7/pk7_smime.c
    grep -F 'next = BIO_pop(p7bio);' crypto/pkcs7/pk7_smime.c
fi
# CVE-2026-42769: a rootCaKeyUpdate newWithOld cert is verified against the
# oldWithOld trust anchor, not against itself.
if [ -f "$PATCH_DIR/18-CVE-2026-42769.patch" ]; then
    grep -F 'if (X509_add_cert(chain, issuer, X509_ADD_FLAG_UP_REF))' crypto/cmp/cmp_genm.c
    grep -F 'X509_STORE_CTX_set_flags(csc, X509_V_FLAG_CHECK_SS_SIGNATURE);' crypto/cmp/cmp_genm.c
fi
# CVE-2026-34183: one PATH_RESPONSE per received packet, at most
# QUIC_PATH_RESPONSE_QLEN queued, released once transmitted.
if [ -f "$PATCH_DIR/19-CVE-2026-34183.patch" ]; then
    grep -F '#define QUIC_PATH_RESPONSE_QLEN 32' ssl/quic/quic_channel_local.h
    grep -F '&& ch->path_response_limit < QUIC_PATH_RESPONSE_QLEN) {' ssl/quic/quic_rx_depack.c
    grep -F 'ossl_quic_fifd_pkt_discard_unreliable(&txp->fifd, tpkt);' ssl/quic/quic_txp.c
fi
# CVE-2026-7383: ASN1_mbstring_ncopy() also rejects a strlen() length or a
# UTF-8 output length that reaches INT_MAX (openssl 481a871b).
if [ -f "$PATCH_DIR/08-CVE-2026-7383.patch" ]; then
    grep -F 'if (len_s >= INT_MAX) {' crypto/asn1/a_mbstr.c
    grep -F 'if (*outlen >= INT_MAX - len) {' crypto/asn1/a_mbstr.c
fi
# CVE-2026-42770: the peer's DH parameters are matched against the local key's
# q, with the local key first (openssl 13f3af86).
if [ -f "$PATCH_DIR/15-CVE-2026-42770.patch" ]; then
    grep -F '|| !dh_match_params(pdhctx->dh, vdh)' providers/implementations/exchange/dh_exch.c
fi
# CVE-2026-45446: an empty-ciphertext AES-GCM-SIV decrypt computes its tag
# before comparing it; AES-SIV resets final_ret on reuse.
if [ -f "$PATCH_DIR/17-CVE-2026-45446.patch" ]; then
    # (no trailing ';': 33-CVE-2026-75803 also checks the call's result)
    grep -F 'aes_gcm_siv_decrypt(ctx, NULL, NULL, 0)' providers/implementations/ciphers/cipher_aes_gcm_siv_hw.c
    grep -F 'sctx->final_ret = -1;' providers/implementations/ciphers/cipher_aes_siv.c
fi
# CVE-2025-69418: the OCB stream path advances in/out past the blocks it
# processed, so the trailing partial block is encrypted and authenticated.
if [ -f "$PATCH_DIR/20-CVE-2025-69418.patch" ]; then
    test "$(grep -cF 'processed_bytes = num_blocks * 16;' crypto/modes/ocb128.c)" -eq 2
fi
# CVE-2025-15467: the AEAD IV is copied only up to EVP_MAX_IV_LENGTH.
if [ -f "$PATCH_DIR/21-CVE-2025-15467.patch" ]; then
    grep -F 'i = ossl_asn1_type_get_octetstring_int(type, &tl, iv, EVP_MAX_IV_LENGTH);' crypto/evp/evp_lib.c
fi
# CVE-2026-22795: PKCS12_parse() checks the type of friendlyName/localKeyID.
if [ -f "$PATCH_DIR/25-CVE-2026-22795+CVE-2026-22796.patch" ]; then
    grep -F 'if (attrib->type != V_ASN1_BMPSTRING)' crypto/pkcs12/p12_kiss.c
fi
# CVE-2026-42772: QUIC stream data is reassembled by quic_strm_reas, not the
# quadratic sframe list.
if [ -f "$PATCH_DIR/35-CVE-2026-42772+CVE-2026-54873+CVE-2026-95691.patch" ]; then
    test -f ssl/quic/quic_strm_reas.c
    test ! -e ssl/quic/quic_sf_list.c
fi
# CVE-2026-84782: a DTLS retransmission starts at the beginning of the message
# and never runs while a write is parked.
if [ -f "$PATCH_DIR/42-CVE-2026-84782.patch" ]; then
    grep -F 's->init_off = 0;' ssl/statem/statem_dtls.c
    grep -F '&& s->statem.write_state != WRITE_STATE_TRANSITION)' ssl/d1_lib.c
fi
# CVE-2026-107495: CCM takes the message length, the AAD and the payload in one
# call each and rejects a second one.
if [ -f "$PATCH_DIR/54-CVE-2026-107495.patch" ]; then
    grep -F 'unsigned int aad_set : 1;' providers/implementations/include/prov/ciphercommon_ccm.h
    grep -F 'if (ctx->aad_set || (ctx->enc && ctx->tag_set)) {' providers/implementations/ciphers/ciphercommon_ccm.c
fi
# CVE-2026-75803: ChaCha20-Poly1305 ends the AAD only when payload arrives
# (master's final form, 3ed882aba6).
if [ -f "$PATCH_DIR/33-CVE-2026-75803.patch" ]; then
    grep -F 'if (ctx->aad && inl > 0) {' providers/implementations/ciphers/cipher_chacha20_poly1305_hw.c
fi
# CVE-2026-28389, CVE-2026-28390, CVE-2026-63072: CMS (linked into the Windows
# wheels) checks KARI/OAEP-label parameters and sizes the AES-WRAP-PAD unwrap
# buffer for inlen.
if [ -f "$PATCH_DIR/55-CVE-2026-28389.patch" ]; then
    grep -F 'if (OBJ_obj2nid(aoid) != NID_id_smime_alg_ESDH) {' crypto/cms/cms_dh.c
    grep -F 'if (!ecdh_cms_set_kdf_param(pctx, OBJ_obj2nid(aoid))) {' crypto/cms/cms_ec.c
fi
if [ -f "$PATCH_DIR/56-CVE-2026-28390.patch" ]; then
    grep -F 'if (ptype != V_ASN1_OCTET_STRING) {' crypto/cms/cms_rsa.c
fi
if [ -f "$PATCH_DIR/57-CVE-2026-63072.patch" ]; then
    grep -F 'outsize = (size_t)outlen < inlen ? inlen : (size_t)outlen;' crypto/cms/cms_kari.c
fi
