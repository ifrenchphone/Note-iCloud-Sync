// SRP-6a client for Apple's web sign-in — leo vza (see srp.h)
#include "srp.h"
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

static const char *kN2048 =
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4"
    "A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF60"
    "95179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF"
    "747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B907"
    "8717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB37861"
    "60279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DB"
    "FBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";

struct ns_srp {
    BIGNUM *N, *g, *a, *A;
    BN_CTX *ctx;
};

#define NLEN 256

static void bn_pad(const BIGNUM *x, uint8_t out[NLEN]) { BN_bn2binpad(x, out, NLEN); }

// minimal big-endian bytes (pysrp long_to_bytes); returns length
static int bn_min(const BIGNUM *x, uint8_t out[NLEN]) {
    int n = BN_bn2bin(x, out);
    if (n == 0) { out[0] = 0; n = 1; }  // long_to_bytes(0) == b'\x00'
    return n;
}

ns_srp *ns_srp_new(const uint8_t *a, size_t a_len, uint8_t A_out[256], size_t *A_len) {
    ns_srp *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->ctx = BN_CTX_new();
    BN_hex2bn(&s->N, kN2048);
    s->g = BN_new(); BN_set_word(s->g, 2);
    uint8_t rnd[32];
    if (!a) {
        if (RAND_bytes(rnd, sizeof rnd) != 1) { ns_srp_free(s); return NULL; }
        a = rnd; a_len = sizeof rnd;
    }
    s->a = BN_bin2bn(a, (int)a_len, NULL);
    s->A = BN_new();
    BN_mod_exp(s->A, s->g, s->a, s->N, s->ctx);
    *A_len = (size_t)bn_min(s->A, A_out);
    memset(rnd, 0, sizeof rnd);
    return s;
}

void ns_srp_free(ns_srp *s) {
    if (!s) return;
    BN_free(s->N); BN_free(s->g); BN_clear_free(s->a); BN_free(s->A);
    BN_CTX_free(s->ctx);
    free(s);
}

int ns_srp_password_key(const char *password, int s2k_fo, const uint8_t *salt, size_t salt_len,
                        int iterations, uint8_t out[32]) {
    uint8_t h[32];
    SHA256((const uint8_t *)password, strlen(password), h);
    char hex[65];
    const uint8_t *pw = h; size_t pwlen = 32;
    if (s2k_fo) {
        static const char *d = "0123456789abcdef";
        for (int i = 0; i < 32; i++) { hex[2 * i] = d[h[i] >> 4]; hex[2 * i + 1] = d[h[i] & 15]; }
        hex[64] = 0;
        pw = (const uint8_t *)hex; pwlen = 64;
    }
    int ok = PKCS5_PBKDF2_HMAC((const char *)pw, (int)pwlen, salt, (int)salt_len, iterations, EVP_sha256(), 32, out);
    memset(h, 0, sizeof h); memset(hex, 0, sizeof hex);
    return ok == 1 ? 0 : -1;
}

int ns_srp_process(ns_srp *s, const char *username, const uint8_t key[32], const uint8_t *salt, size_t salt_len,
                   const uint8_t *Bb, size_t B_len, uint8_t M1[32], uint8_t M2[32]) {
    int rc = -1;
    BN_CTX *c = s->ctx;
    BN_CTX_start(c);
    BIGNUM *B = BN_CTX_get(c), *k = BN_CTX_get(c), *u = BN_CTX_get(c), *x = BN_CTX_get(c), *v = BN_CTX_get(c);
    BIGNUM *t = BN_CTX_get(c), *e = BN_CTX_get(c), *S = BN_CTX_get(c);
    if (!S) goto out;
    BN_bin2bn(Bb, (int)B_len, B);
    BN_mod(t, B, s->N, c);
    if (BN_is_zero(t)) goto out;  // SRP-6a safety check

    uint8_t padN[NLEN], padg[NLEN], padA[NLEN], padB[NLEN], h[32], buf[NLEN];
    SHA256_CTX sh;
    bn_pad(s->N, padN); bn_pad(s->g, padg); bn_pad(s->A, padA); bn_pad(B, padB);

    // k = H(N | PAD(g))
    SHA256_Init(&sh); SHA256_Update(&sh, padN, NLEN); SHA256_Update(&sh, padg, NLEN); SHA256_Final(h, &sh);
    BN_bin2bn(h, 32, k);
    // u = H(PAD(A) | PAD(B))
    SHA256_Init(&sh); SHA256_Update(&sh, padA, NLEN); SHA256_Update(&sh, padB, NLEN); SHA256_Final(h, &sh);
    BN_bin2bn(h, 32, u);
    if (BN_is_zero(u)) goto out;
    // x = H(s | H(":" | key))
    uint8_t inner[32];
    SHA256_Init(&sh); SHA256_Update(&sh, ":", 1); SHA256_Update(&sh, key, 32); SHA256_Final(inner, &sh);
    SHA256_Init(&sh); SHA256_Update(&sh, salt, salt_len); SHA256_Update(&sh, inner, 32); SHA256_Final(h, &sh);
    BN_bin2bn(h, 32, x);
    // v = g^x ; S = (B - k*v) ^ (a + u*x) mod N
    BN_mod_exp(v, s->g, x, s->N, c);
    BN_mod_mul(t, k, v, s->N, c);
    BN_mod_sub(t, B, t, s->N, c);
    BN_mul(e, u, x, c);
    BN_add(e, e, s->a);
    BN_mod_exp(S, t, e, s->N, c);
    // K = H(S)
    uint8_t K[32];
    int n = bn_min(S, buf);
    SHA256(buf, (size_t)n, K);
    // M1 = H(H(N) xor H(PAD(g)) | H(I) | s | A | B | K)
    uint8_t hN[32], hg[32], hI[32];
    n = bn_min(s->N, buf); SHA256(buf, (size_t)n, hN);
    SHA256(padg, NLEN, hg);
    for (int i = 0; i < 32; i++) hN[i] ^= hg[i];
    SHA256((const uint8_t *)username, strlen(username), hI);
    SHA256_Init(&sh);
    SHA256_Update(&sh, hN, 32); SHA256_Update(&sh, hI, 32); SHA256_Update(&sh, salt, salt_len);
    n = bn_min(s->A, buf); SHA256_Update(&sh, buf, (size_t)n);
    n = bn_min(B, buf); SHA256_Update(&sh, buf, (size_t)n);
    SHA256_Update(&sh, K, 32);
    SHA256_Final(M1, &sh);
    // M2 = H(A | M1 | K)
    SHA256_Init(&sh);
    n = bn_min(s->A, buf); SHA256_Update(&sh, buf, (size_t)n);
    SHA256_Update(&sh, M1, 32); SHA256_Update(&sh, K, 32);
    SHA256_Final(M2, &sh);
    memset(K, 0, sizeof K);
    rc = 0;
out:
    BN_CTX_end(c);
    return rc;
}
