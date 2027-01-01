/* SPDX-License-Identifier: MIT
 *
 * Copyright © 2007 Carl Worth
 * Copyright © 2009 Jeremy Huddleston, Julien Cristau, and Matthieu Herrb
 * Copyright © 2009-2010 Mikhail Gusarov
 * Copyright © 2012 Yaakov Selkowitz and Keith Packard
 * Copyright (c) 2025, Oracle and/or its affiliates.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

#ifdef HAVE_DIX_CONFIG_H
#include <dix-config.h>
#endif

#include "os.h"
#include "os/xsha1.h"

#if defined(HAVE_SHA1_IN_LIBMD)  /* Use libmd for SHA1 */ \
	|| defined(HAVE_SHA1_IN_LIBC)   /* Use libc for SHA1 */

#if defined(__DragonFly__) || defined(__FreeBSD__)
#include <sha.h>
#define	SHA1End		SHA1_End
#define	SHA1File	SHA1_File
#define	SHA1Final	SHA1_Final
#define	SHA1Init	SHA1_Init
#define	SHA1Update	SHA1_Update
#else
#include <sha1.h>
#endif

void *
x_sha1_init(void)
{
    SHA1_CTX *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;
    SHA1Init(ctx);
    return ctx;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    SHA1_CTX *sha1_ctx = ctx;

    SHA1Update(sha1_ctx, data, size);
    return 1;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
    SHA1_CTX *sha1_ctx = ctx;

    SHA1Final(result, sha1_ctx);
    free(sha1_ctx);
    return 1;
}

#elif defined(HAVE_SHA1_IN_COMMONCRYPTO)        /* Use CommonCrypto for SHA1 */

#include <CommonCrypto/CommonDigest.h>

void *
x_sha1_init(void)
{
    CC_SHA1_CTX *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;
    CC_SHA1_Init(ctx);
    return ctx;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    CC_SHA1_CTX *sha1_ctx = ctx;

    CC_SHA1_Update(sha1_ctx, data, size);
    return 1;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
    CC_SHA1_CTX *sha1_ctx = ctx;

    CC_SHA1_Final(result, sha1_ctx);
    free(sha1_ctx);
    return 1;
}

#elif defined(HAVE_SHA1_IN_CRYPTOAPI)        /* Use CryptoAPI for SHA1 */

#define WIN32_LEAN_AND_MEAN
#include <X11/Xwindows.h>
#include <wincrypt.h>

static HCRYPTPROV hProv;

void *
x_sha1_init(void)
{
    HCRYPTHASH *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;
    CryptAcquireContext(&hProv, NULL, MS_DEF_PROV, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    CryptCreateHash(hProv, CALG_SHA1, 0, 0, ctx);
    return ctx;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    HCRYPTHASH *hHash = ctx;

    CryptHashData(*hHash, data, size, 0);
    return 1;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
    HCRYPTHASH *hHash = ctx;
    DWORD len = 20;

    CryptGetHashParam(*hHash, HP_HASHVAL, result, &len, 0);
    CryptDestroyHash(*hHash);
    CryptReleaseContext(hProv, 0);
    free(ctx);
    return 1;
}

#elif defined(HAVE_SHA1_IN_LIBNETTLE)   /* Use libnettle for SHA1 */

#include <nettle/sha1.h>
#include <nettle/version.h>

void *
x_sha1_init(void)
{
    struct sha1_ctx *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;
    sha1_init(ctx);
    return ctx;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    sha1_update(ctx, size, data);
    return 1;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
#if NETTLE_VERSION_MAJOR < 4
    sha1_digest(ctx, 20, result);
#else
    sha1_digest(ctx, result);
#endif
    free(ctx);
    return 1;
}

#elif defined(HAVE_SHA1_IN_LIBGCRYPT)   /* Use libgcrypt for SHA1 */

#include <gcrypt.h>

void *
x_sha1_init(void)
{
    static int init;
    gcry_md_hd_t h;
    gcry_error_t err;

    if (!init) {
        if (!gcry_check_version(NULL))
            return NULL;
        gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
        gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
        init = 1;
    }

    err = gcry_md_open(&h, GCRY_MD_SHA1, 0);
    if (err)
        return NULL;
    return h;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    gcry_md_hd_t h = ctx;

    gcry_md_write(h, data, size);
    return 1;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
    gcry_md_hd_t h = ctx;

    memcpy(result, gcry_md_read(h, GCRY_MD_SHA1), 20);
    gcry_md_close(h);
    return 1;
}

#elif defined(HAVE_SHA1_IN_LIBSHA1)     /* Use libsha1 */

#include <libsha1.h>

void *
x_sha1_init(void)
{
    sha1_ctx *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;
    sha1_begin(ctx);
    return ctx;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    sha1_hash(data, size, ctx);
    return 1;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
    sha1_end(result, ctx);
    free(ctx);
    return 1;
}

#elif defined(HAVE_SHA1_IN_BUILTIN)     /* Our own: FIPS 180-4, 6.1 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * The server asks only whether it has a glyph already (render/glyph.c): no
 * security rests on this, and a library of ciphers is much for it.
 */
struct sha1 {
    uint32_t h[5];
    uint64_t length;            /* in bytes */
    unsigned char block[64];    /* its first length % 64 bytes are waiting */
};

static uint32_t
rol(uint32_t x, int n)
{
    return x << n | x >> (32 - n);
}

static void
sha1_block(uint32_t h[5], const unsigned char *p)
{
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];

    for (int i = 0; i < 80; i++) {
        uint32_t f;

        if (i < 16)
            w[i] = (uint32_t) p[4 * i] << 24 | p[4 * i + 1] << 16 |
                p[4 * i + 2] << 8 | p[4 * i + 3];
        else
            w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        if (i < 20)
            f = ((b & c) | (~b & d)) + 0x5a827999;
        else if (i < 40)
            f = (b ^ c ^ d) + 0x6ed9eba1;
        else if (i < 60)
            f = ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc;
        else
            f = (b ^ c ^ d) + 0xca62c1d6;

        f += rol(a, 5) + e + w[i];
        e = d;
        d = c;
        c = rol(b, 30);
        b = a;
        a = f;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

void *
x_sha1_init(void)
{
    struct sha1 *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;
    *ctx = (struct sha1) {
        .h = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 }
    };
    return ctx;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    struct sha1 *sha1 = ctx;
    const unsigned char *p = data;

    while (size > 0) {
        int have = sha1->length % 64;
        int n = size < 64 - have ? size : 64 - have;

        memcpy(sha1->block + have, p, n);
        sha1->length += n;
        p += n;
        size -= n;
        if (have + n == 64)
            sha1_block(sha1->h, sha1->block);
    }
    return 1;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
    struct sha1 *sha1 = ctx;
    uint64_t bits = sha1->length * 8;
    int have = sha1->length % 64;
    unsigned char end[72] = { 0x80 };
    int pad = (have < 56 ? 56 : 120) - have;

    /* A one, zeros, and the length in the last block's last 8 bytes. */
    for (int i = 0; i < 8; i++)
        end[pad + i] = bits >> (56 - 8 * i);
    x_sha1_update(sha1, end, pad + 8);

    for (int i = 0; i < 20; i++)
        result[i] = sha1->h[i / 4] >> (24 - 8 * (i % 4));
    free(sha1);
    return 1;
}

#else                           /* Use OpenSSL's libcrypto */

#include <openssl/opensslv.h>
#if OPENSSL_VERSION_MAJOR >= 3
#define USE_EVP
#endif

#ifdef USE_EVP
#include <openssl/evp.h>
#else
#include <stddef.h>             /* buggy openssl/sha.h wants size_t */
#include <openssl/sha.h>
#endif

#ifdef USE_EVP
static EVP_MD *sha1 = NULL;
#endif

void *
x_sha1_init(void)
{
    int ret;
#ifdef USE_EVP
    EVP_MD_CTX *ctx;

    if (sha1 == NULL) {
        sha1 = EVP_MD_fetch(NULL, "SHA1", NULL);
        if (sha1 == NULL)
            return NULL;
    }
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        return NULL;
    ret = EVP_DigestInit_ex2(ctx, sha1, NULL);
    if (!ret) {
        EVP_MD_CTX_free(ctx);
        return NULL;
    }
#else
    SHA_CTX *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;
    ret = SHA1_Init(ctx);
    if (!ret) {
        free(ctx);
        return NULL;
    }
#endif
    return ctx;
}

int
x_sha1_update(void *ctx, void *data, int size)
{
    int ret;
#ifdef USE_EVP
    EVP_MD_CTX *sha_ctx = ctx;

    ret = EVP_DigestUpdate(sha_ctx, data, size);
    if (!ret)
        EVP_MD_CTX_free(sha_ctx);
#else
    SHA_CTX *sha_ctx = ctx;

    ret = SHA1_Update(sha_ctx, data, size);
    if (!ret)
        free(sha_ctx);
#endif
    return ret;
}

int
x_sha1_final(void *ctx, unsigned char result[20])
{
    int ret;
#ifdef USE_EVP
    EVP_MD_CTX *sha_ctx = ctx;
    unsigned int result_len = 20; /* size of result buffer */

    ret = EVP_DigestFinal_ex(sha_ctx, result, &result_len);
    EVP_MD_CTX_free(sha_ctx);
#else
    SHA_CTX *sha_ctx = ctx;

    ret = SHA1_Final(result, sha_ctx);
    free(sha_ctx);
#endif
    return ret;
}

#endif
