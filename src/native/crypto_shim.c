/* Thin wrappers over OpenSSL. No cryptographic primitive is implemented here. Return 0 or -1. */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <string.h>

int bm_random(uint8_t *o, size_t n) { return RAND_priv_bytes(o, (int)n) == 1 ? 0 : -1; }

void bm_wipe(uint8_t *b, size_t n) { OPENSSL_cleanse(b, n); }

int bm_x25519_public(const uint8_t *k, size_t kn, uint8_t *o, size_t on) {
  if (kn != 32 || on != 32) return -1;
  EVP_PKEY *p = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, k, 32);
  size_t n = 32;
  int ok = p && EVP_PKEY_get_raw_public_key(p, o, &n) == 1 && n == 32;
  EVP_PKEY_free(p);
  return ok ? 0 : -1;
}

/* OpenSSL rejects an all-zero shared secret. */
int bm_x25519(const uint8_t *k, size_t kn, const uint8_t *u, size_t un, uint8_t *o, size_t on) {
  if (kn != 32 || un != 32 || on != 32) return -1;
  EVP_PKEY *p = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, k, 32);
  EVP_PKEY *q = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, u, 32);
  EVP_PKEY_CTX *c = p ? EVP_PKEY_CTX_new(p, NULL) : NULL;
  size_t n = 32;
  int ok = c && q && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, q) == 1 &&
           EVP_PKEY_derive(c, o, &n) == 1 && n == 32;
  EVP_PKEY_CTX_free(c); EVP_PKEY_free(p); EVP_PKEY_free(q);
  return ok ? 0 : -1;
}

int bm_blake2s(const uint8_t *d, size_t dn, uint8_t *o, size_t on) {
  unsigned n = 0;
  return on == 32 && EVP_Digest(d, dn, o, &n, EVP_blake2s256(), NULL) == 1 && n == 32 ? 0 : -1;
}

int bm_hmac(const uint8_t *k, size_t kn, const uint8_t *d, size_t dn, uint8_t *o, size_t on) {
  size_t n = 0;
  return on == 32 && EVP_Q_mac(NULL, "HMAC", NULL, "BLAKE2S-256", NULL, k, kn, d, dn, o, on, &n) && n == 32 ? 0 : -1;
}

/* Keyed BLAKE2s with a 16-byte tag (WireGuard mac1 and mac2). */
int bm_mac16(const uint8_t *k, size_t kn, const uint8_t *d, size_t dn, uint8_t *o, size_t on) {
  if (on != 16) return -1;
  EVP_MAC *m = EVP_MAC_fetch(NULL, "BLAKE2SMAC", NULL);
  EVP_MAC_CTX *c = m ? EVP_MAC_CTX_new(m) : NULL;
  size_t sz = 16, n = 0;
  OSSL_PARAM ps[] = {OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &sz), OSSL_PARAM_construct_end()};
  int ok = c && EVP_MAC_init(c, k, kn, ps) == 1 && EVP_MAC_update(c, d, dn) == 1 &&
           EVP_MAC_final(c, o, &n, 16) == 1 && n == 16;
  EVP_MAC_CTX_free(c); EVP_MAC_free(m);
  return ok ? 0 : -1;
}

static void nonce(uint8_t iv[12], uint64_t c) {
  memset(iv, 0, 4);
  for (int i = 0; i < 8; i++) iv[4 + i] = (uint8_t)(c >> (8 * i));
}

/* One cipher context per thread and direction, so a packet costs no allocation or algorithm lookup. */
static EVP_CIPHER_CTX *aead_ctx(int enc) {
  static _Thread_local EVP_CIPHER_CTX *ctx[2];
  if (!ctx[enc]) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c || EVP_CipherInit_ex(c, EVP_chacha20_poly1305(), NULL, NULL, NULL, enc) != 1) {
      EVP_CIPHER_CTX_free(c);
      return NULL;
    }
    ctx[enc] = c;
  }
  return ctx[enc];
}

/* `o` may equal `p`: OpenSSL encrypts in place. */
int bm_seal(const uint8_t *k, size_t kn, uint64_t ctr, const uint8_t *a, size_t an,
            const uint8_t *p, size_t pn, uint8_t *o, size_t on) {
  if (kn != 32 || pn > 65535 || on != pn + 16) return -1;
  uint8_t iv[12]; nonce(iv, ctr);
  int n = 0;
  EVP_CIPHER_CTX *c = aead_ctx(1);
  int ok = c && EVP_EncryptInit_ex(c, NULL, NULL, k, iv) == 1 &&
           (!an || EVP_EncryptUpdate(c, NULL, &n, a, (int)an) == 1) &&
           (!pn || EVP_EncryptUpdate(c, o, &n, p, (int)pn) == 1) &&
           EVP_EncryptFinal_ex(c, o + pn, &n) == 1 &&
           EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, o + pn) == 1;
  return ok ? 0 : -1;
}

/* On an authentication failure the output is zeroed. */
int bm_open(const uint8_t *k, size_t kn, uint64_t ctr, const uint8_t *a, size_t an,
            const uint8_t *p, size_t pn, uint8_t *o, size_t on) {
  if (kn != 32 || pn < 16 || pn > 65535 || on != pn - 16) return -1;
  uint8_t iv[12], end[16]; nonce(iv, ctr);
  int n = 0;
  EVP_CIPHER_CTX *c = aead_ctx(0);
  int ok = c && EVP_DecryptInit_ex(c, NULL, NULL, k, iv) == 1 &&
           EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(p + on)) == 1 &&
           (!an || EVP_DecryptUpdate(c, NULL, &n, a, (int)an) == 1) &&
           (!on || EVP_DecryptUpdate(c, o, &n, p, (int)on) == 1) &&
           EVP_DecryptFinal_ex(c, end, &n) == 1;
  if (!ok && on) OPENSSL_cleanse(o, on);
  return ok ? 0 : -1;
}

/* `b` holds the plaintext followed by 16 spare bytes that receive the tag. */
int bm_seal_in_place(const uint8_t *k, size_t kn, uint64_t ctr, uint8_t *b, size_t bn) {
  return bn < 16 ? -1 : bm_seal(k, kn, ctr, NULL, 0, b, bn - 16, b, bn);
}

int bm_open_in_place(const uint8_t *k, size_t kn, uint64_t ctr, uint8_t *b, size_t bn) {
  return bn < 16 ? -1 : bm_open(k, kn, ctr, NULL, 0, b, bn, b, bn - 16);
}

/* ML-KEM-1024 (FIPS 203): 1568-byte public key, 64-byte seed, 1568-byte ciphertext, 32-byte secret. */
int bm_mlkem_keygen(uint8_t *seed, size_t sn, uint8_t *pub, size_t pn) {
  size_t a = sn, b = pn;
  EVP_PKEY *p = sn == 64 && pn == 1568 ? EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-1024") : NULL;
  int ok = p && EVP_PKEY_get_octet_string_param(p, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sn, &a) == 1 && a == 64 &&
           EVP_PKEY_get_raw_public_key(p, pub, &b) == 1 && b == 1568;
  EVP_PKEY_free(p);
  return ok ? 0 : -1;
}

int bm_mlkem_encap(const uint8_t *pub, size_t pn, uint8_t *ct, size_t cn, uint8_t *ss, size_t sn) {
  if (pn != 1568 || cn != 1568 || sn != 32) return -1;
  EVP_PKEY *p = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-1024", NULL, pub, pn);
  EVP_PKEY_CTX *c = p ? EVP_PKEY_CTX_new_from_pkey(NULL, p, NULL) : NULL;
  int ok = c && EVP_PKEY_encapsulate_init(c, NULL) == 1 && EVP_PKEY_encapsulate(c, ct, &cn, ss, &sn) == 1;
  EVP_PKEY_CTX_free(c); EVP_PKEY_free(p);
  return ok ? 0 : -1;
}

/* Builds a private key from its FIPS 203 or FIPS 204 seed. */
static EVP_PKEY *from_seed(const char *alg, const char *param, const uint8_t *seed, size_t n) {
  EVP_PKEY *p = NULL;
  EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
  OSSL_PARAM ps[] = {OSSL_PARAM_construct_octet_string(param, (void *)seed, n), OSSL_PARAM_construct_end()};
  if (g && EVP_PKEY_fromdata_init(g) == 1) EVP_PKEY_fromdata(g, &p, EVP_PKEY_KEYPAIR, ps);
  EVP_PKEY_CTX_free(g);
  return p;
}

int bm_mlkem_decap(const uint8_t *seed, size_t dn, const uint8_t *ct, size_t cn, uint8_t *ss, size_t sn) {
  if (dn != 64 || cn != 1568 || sn != 32) return -1;
  EVP_PKEY *p = from_seed("ML-KEM-1024", OSSL_PKEY_PARAM_ML_KEM_SEED, seed, dn);
  EVP_PKEY_CTX *c = p ? EVP_PKEY_CTX_new_from_pkey(NULL, p, NULL) : NULL;
  int ok = c && EVP_PKEY_decapsulate_init(c, NULL) == 1 && EVP_PKEY_decapsulate(c, ss, &sn, ct, cn) == 1;
  EVP_PKEY_CTX_free(c); EVP_PKEY_free(p);
  return ok ? 0 : -1;
}

/* Signatures. `alg` 0 is Ed25519 (32-byte key, 64-byte signature); 1 is ML-DSA-87 (FIPS 204,
 * 2592-byte key, 4627-byte signature). Private keys are 32-byte seeds. */
static const char *const SIG_NAME[] = {"ED25519", "ML-DSA-87"};
static const size_t SIG_PUB[] = {32, 2592}, SIG_LEN[] = {64, 4627};

static EVP_PKEY *sig_key(uint32_t alg, const uint8_t *seed, size_t n) {
  if (alg > 1 || n != 32) return NULL;
  return alg ? from_seed(SIG_NAME[1], OSSL_PKEY_PARAM_ML_DSA_SEED, seed, n)
             : EVP_PKEY_new_raw_private_key_ex(NULL, SIG_NAME[0], NULL, seed, n);
}

int bm_sig_public(uint32_t alg, const uint8_t *seed, size_t kn, uint8_t *o, size_t on) {
  EVP_PKEY *p = sig_key(alg, seed, kn);
  size_t n = on;
  int ok = p && on == SIG_PUB[alg] && EVP_PKEY_get_raw_public_key(p, o, &n) == 1 && n == on;
  EVP_PKEY_free(p);
  return ok ? 0 : -1;
}

int bm_sig_sign(uint32_t alg, const uint8_t *seed, size_t kn, const uint8_t *m, size_t mn, uint8_t *o, size_t on) {
  EVP_PKEY *p = sig_key(alg, seed, kn);
  EVP_MD_CTX *c = EVP_MD_CTX_new();
  size_t n = on;
  int ok = p && c && on == SIG_LEN[alg] && EVP_DigestSignInit_ex(c, NULL, NULL, NULL, NULL, p, NULL) == 1 &&
           EVP_DigestSign(c, o, &n, m, mn) == 1 && n == on;
  EVP_MD_CTX_free(c); EVP_PKEY_free(p);
  return ok ? 0 : -1;
}

int bm_sig_verify(uint32_t alg, const uint8_t *k, size_t kn, const uint8_t *m, size_t mn, const uint8_t *g, size_t gn) {
  if (alg > 1 || kn != SIG_PUB[alg] || gn != SIG_LEN[alg]) return -1;
  EVP_PKEY *p = EVP_PKEY_new_raw_public_key_ex(NULL, SIG_NAME[alg], NULL, k, kn);
  EVP_MD_CTX *c = EVP_MD_CTX_new();
  int ok = p && c && EVP_DigestVerifyInit_ex(c, NULL, NULL, NULL, NULL, p, NULL) == 1 &&
           EVP_DigestVerify(c, g, gn, m, mn) == 1;
  EVP_MD_CTX_free(c); EVP_PKEY_free(p);
  return ok ? 0 : -1;
}
