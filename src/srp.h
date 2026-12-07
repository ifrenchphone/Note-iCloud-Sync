// SRP-6a client for Apple's web sign-in (idmsa.apple.com) — leo vza
// RFC 5054 2048-bit group, SHA-256, username left out of x (same as pysrp with
// rfc5054_enable() + no_username_in_x(), which pyicloud uses).
#ifndef NS_SRP_H
#define NS_SRP_H
#include <stddef.h>
#include <stdint.h>

typedef struct ns_srp ns_srp;

// a32: 32 secret bytes, or NULL for random ones. A is written to A_out (<= 256 bytes), its size to A_len.
ns_srp *ns_srp_new(const uint8_t *a, size_t a_len, uint8_t A_out[256], size_t *A_len);
void ns_srp_free(ns_srp *s);

// Password key: PBKDF2-HMAC-SHA256(SHA256(password) [hex string when fo], salt, iterations, 32 bytes).
int ns_srp_password_key(const char *password, int s2k_fo, const uint8_t *salt, size_t salt_len,
                        int iterations, uint8_t out[32]);

// M1 = proof sent as "m1", M2 = H(A, M1, K) sent as "m2". Returns 0 on success.
int ns_srp_process(ns_srp *s, const char *username, const uint8_t key[32], const uint8_t *salt, size_t salt_len,
                   const uint8_t *B, size_t B_len, uint8_t M1[32], uint8_t M2[32]);
#endif
