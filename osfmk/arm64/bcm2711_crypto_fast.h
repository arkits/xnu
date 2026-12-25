/*
 * Whole loops of tvOS's crypto code, done at once.
 *
 * The interpreter (bcm2711_crypto_emu.h) spends most of its time in five loops: corecrypto's AES-GCM (all of
 * HTTPS), SHA1 and SHA256, and libz's CRC32. At the top of each only a few registers still matter; what they
 * will hold after so many turns is worked out here by ordinary code. The last turn is always left to the
 * interpreter, which sets every other register as the CPU would have.
 *
 * A loop is known by its code: its length and a hash of all its instructions. With other code (another tvOS)
 * nothing here is used, and everything still works, slower. tools/cryptoemu-test compares the results with the
 * CPU's own, and the registers with the interpreter's.
 */
#ifndef BCM2711_CRYPTO_FAST_H
#define BCM2711_CRYPTO_FAST_H

enum { CE_GCM_ENCRYPT, CE_GCM_DECRYPT, CE_SHA1, CE_SHA256, CE_CRC32 };

/* the first instruction, how many, which, and the FNV-1a hash of them (by words); tvOS 26.4 (23L243) */
static const struct ce_loop {
	uint32_t first;
	uint16_t words, kind;
	uint64_t hash;
} ce_loops[] = {
	{ 0x6e201ec0, 410, CE_GCM_ENCRYPT, 0x4069fea1d11f7008ull },      /* Encrypt_Main_Loop */
	{ 0x3dc01c07, 403, CE_GCM_DECRYPT, 0x820fc088ce2310c1ull },      /* Decrypt_Main_Loop */
	{ 0x4cdf2840, 123, CE_SHA1,        0x87a74ef0b9f87a06ull },      /* AccelerateCrypto_SHA1_compress */
	{ 0x3dc00040, 119, CE_SHA256,      0x6cf22856521ecc20ull },      /* AccelerateCrypto_SHA256_compress */
	{ 0x4cdfa824,  24, CE_CRC32,       0x2906024ef078c289ull },      /* in libz's crc32 */
};

/* ---- AES ---- */

/* AESE (or AESD) with key K and then AESMC (AESIMC) */
static inline void
ce_aes_round_mix(ce_vec_t *s, const ce_vec_t *k, bool decrypt)
{
	const uint32_t a = s->w[0] ^ k->w[0], b = s->w[1] ^ k->w[1], c = s->w[2] ^ k->w[2], d = s->w[3] ^ k->w[3];

#define CE_COLUMN(t, c0, c1, c2, c3) \
	((t)[(uint8_t)(c0)] ^ ce_rol((t)[(uint8_t)((c1) >> 8)], 8) ^ ce_rol((t)[(uint8_t)((c2) >> 16)], 16) ^ ce_rol((t)[(c3) >> 24], 24))
	if (decrypt) {
		s->w[0] = CE_COLUMN(ce_td, a, d, c, b);
		s->w[1] = CE_COLUMN(ce_td, b, a, d, c);
		s->w[2] = CE_COLUMN(ce_td, c, b, a, d);
		s->w[3] = CE_COLUMN(ce_td, d, c, b, a);
	} else {
		s->w[0] = CE_COLUMN(ce_te, a, b, c, d);
		s->w[1] = CE_COLUMN(ce_te, b, c, d, a);
		s->w[2] = CE_COLUMN(ce_te, c, d, a, b);
		s->w[3] = CE_COLUMN(ce_te, d, a, b, c);
	}
#undef CE_COLUMN
}

/* ---- GHASH ----
 *
 * The code's numbers are polynomials with x^n in bit n, and its product is A * H / x^128 modulo
 * x^128 + x^127 + x^126 + x^121 + 1. Here A is taken a byte at a time, the lowest first: Z = (Z + byte * H) / x^8.
 */
typedef struct {
	ce_vec_t low[16], high[16];     /* N * H, and 16 N * H */
} ce_ghash_t;

static void
ce_ghash_start(ce_ghash_t *g, ce_vec_t h)
{
	for (unsigned half = 0; half < 2; half++) {
		ce_vec_t *t = half ? g->high : g->low;
		t[0] = (ce_vec_t){ .d = { 0, 0 } };
		for (unsigned bit = 1; bit < 16; bit <<= 1) {
			t[bit] = h;
			for (unsigned k = 1; k < bit; k++) {
				t[bit + k].d[0] = h.d[0] ^ t[k].d[0];
				t[bit + k].d[1] = h.d[1] ^ t[k].d[1];
			}
			const uint64_t over = 0 - (h.d[1] >> 63);
			h.d[1] = (h.d[1] << 1 | h.d[0] >> 63) ^ (over & 0xc200000000000000ull);
			h.d[0] = h.d[0] << 1 ^ (over & 1);
		}
	}
}

/* GHASH goes from Z on with a block (its bytes as in memory; the code turns them round) */
static inline void
ce_ghash_block(const ce_ghash_t *g, ce_vec_t *z, const uint8_t *block)
{
	uint64_t a[2], lo = 0, hi = 0;

	__builtin_memcpy(a, block, 16);
	const uint64_t in[2] = { __builtin_bswap64(a[1]) ^ z->d[0], __builtin_bswap64(a[0]) ^ z->d[1] };
	for (unsigned k = 0; k < 2; k++) {
		uint64_t x = in[k];
		for (unsigned i = 0; i < 8; i++, x >>= 8) {
			const ce_vec_t *l = &g->low[x & 15], *h = &g->high[(x >> 4) & 15];
			lo ^= l->d[0] ^ h->d[0];
			hi ^= l->d[1] ^ h->d[1];
			const uint8_t out = (uint8_t)lo;
			lo = lo >> 8 | hi << 56;
			hi = hi >> 8 ^ (uint64_t)ce_ghash_r[out] << 48;
		}
	}
	z->d[0] = lo;
	z->d[1] = hi;
}

/*
 * Turns of AES-GCM's loops, 8 blocks each. x0 in, x1 out, x3 bytes left after this turn, x4 the powers of H, x5 the
 * round keys, w6 16 * rounds; v0 the hash, v30 the counter, both turned round. Encrypting, v22-v29 are the 8 blocks
 * written last, turned round, not in the hash yet.
 */
static unsigned
ce_fast_gcm(ce_cpu_t *c, bool encrypt, unsigned most, ce_load_t ld, ce_store_t st)
{
	ce_vec_t key[15], z = c->v[0];
	ce_ghash_t g;
	uint8_t in[128], out[128];
	unsigned turns = 0;
	const unsigned rounds = (uint32_t)c->x[6] / 16;

	if ((uint32_t)c->x[6] % 16 != 0 || (rounds != 10 && rounds != 12 && rounds != 14) ||
	    c->v[16].d[0] != 1 || c->v[16].d[1] != 0 || c->v[17].d[0] != 2 || c->v[17].d[1] != 0 ||
	    c->v[18].d[0] != 0x08090a0b0c0d0e0full || c->v[18].d[1] != 0x0001020304050607ull ||
	    c->v[19].d[0] != 0xc200000000000000ull || c->v[19].d[1] != 1 ||
	    ld(c->x[5], key, 16 * (rounds + 1)) != 0 || ld(c->x[4], in, 16) != 0) {
		return 0;
	}
	ce_vec_t h;
	__builtin_memcpy(&h, in, 16);
	ce_ghash_start(&g, h);
	if (encrypt) {
		for (unsigned b = 0; b < 8; b++) {              /* (back as they are in memory) */
			const uint64_t w[2] = { __builtin_bswap64(c->v[22 + b].d[1]), __builtin_bswap64(c->v[22 + b].d[0]) };
			__builtin_memcpy(out + 16 * b, w, 16);
		}
	}
	while (turns < most && (int64_t)c->x[3] >= 128 && ld(c->x[0], in, 128) == 0) {
		ce_vec_t counter = c->v[30], next = z;
		for (unsigned b = 0; b < 8; b++) {
			ce_ghash_block(&g, &next, (encrypt ? out : in) + 16 * b);
		}
		for (unsigned b = 0; b < 8; b++, counter.w[0]++) {
			ce_vec_t s = { .d = { __builtin_bswap64(counter.d[1]), __builtin_bswap64(counter.d[0]) } };
			uint64_t text[2];
			for (unsigned r = 0; r < rounds - 1; r++) {
				ce_aes_round_mix(&s, &key[r], false);
			}
			ce_aes_round(&s, &key[rounds - 1], false);
			__builtin_memcpy(text, in + 16 * b, 16);
			text[0] ^= s.d[0] ^ key[rounds].d[0];
			text[1] ^= s.d[1] ^ key[rounds].d[1];
			__builtin_memcpy(out + 16 * b, text, 16);
		}
		if (st(c->x[1], out, 128) != 0) {
			break;                  /* (this turn does not count; the thread does it, and has the fault) */
		}
		z = next;
		c->v[0] = z;
		c->v[30] = counter;
		if (encrypt) {
			for (unsigned b = 0; b < 8; b++) {
				uint64_t w[2];
				__builtin_memcpy(w, out + 16 * b, 16);
				c->v[22 + b] = (ce_vec_t){ .d = { __builtin_bswap64(w[1]), __builtin_bswap64(w[0]) } };
			}
		}
		c->x[0] += 128;
		c->x[1] += 128;
		c->x[3] -= 128;
		turns++;
	}
	return turns;
}

/* ---- SHA1 and SHA256 ----
 *
 * Both loops overlap two blocks: at the top, the last 16 rounds of the block before are still to do, with v4-v7
 * (words and constants added); v18 and v19 are the state so far, v16 and v17 what it is added to. x1 blocks are left
 * with that one, and x2 is the next to read.
 */
static inline uint32_t
ce_word(const uint8_t *at)
{
	uint32_t w;
	__builtin_memcpy(&w, at, 4);
	return __builtin_bswap32(w);
}

static void
ce_sha256_rounds(uint32_t s[8], const uint32_t *wk, unsigned n)
{
	uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];

	for (unsigned i = 0; i < n; i++) {
		const uint32_t t = h + (ce_ror(e, 6) ^ ce_ror(e, 11) ^ ce_ror(e, 25)) + ((e & f) ^ (~e & g)) + wk[i];
		const uint32_t u = (ce_ror(a, 2) ^ ce_ror(a, 13) ^ ce_ror(a, 22)) + ((a & b) | (c & (a | b)));
		h = g; g = f; f = e; e = d + t; d = c; c = b; b = a; a = t + u;
	}
	s[0] = a; s[1] = b; s[2] = c; s[3] = d; s[4] = e; s[5] = f; s[6] = g; s[7] = h;
}

static unsigned
ce_fast_sha256(ce_cpu_t *c, unsigned most, ce_load_t ld)
{
	uint32_t s[8], w[64], wk[64];
	uint8_t in[64];
	unsigned turns = 0;

	while (turns < most && (int64_t)c->x[1] > 1 && ld(c->x[2], in, 64) == 0) {
		__builtin_memcpy(s, &c->v[18], 32);
		__builtin_memcpy(wk, &c->v[4], 64);
		ce_sha256_rounds(s, wk, 16);
		for (unsigned i = 0; i < 4; i++) {
			s[i] += c->v[16].w[i];
			s[4 + i] += c->v[17].w[i];
		}
		__builtin_memcpy(&c->v[16], s, 32);
		for (unsigned i = 0; i < 64; i++) {
			if (i < 16) {
				w[i] = ce_word(in + 4 * i);
			} else {
				const uint32_t p = w[i - 15], q = w[i - 2];
				w[i] = w[i - 16] + (ce_ror(p, 7) ^ ce_ror(p, 18) ^ p >> 3) + w[i - 7] + (ce_ror(q, 17) ^ ce_ror(q, 19) ^ q >> 10);
			}
			wk[i] = w[i] + ce_k256[i];
		}
		ce_sha256_rounds(s, wk, 48);
		__builtin_memcpy(&c->v[18], s, 32);
		__builtin_memcpy(&c->v[4], wk + 48, 64);
		c->x[1]--;
		c->x[2] += 64;
		turns++;
	}
	return turns;
}

static void
ce_sha1_rounds(uint32_t s[5], const uint32_t *wk, unsigned from, unsigned to)
{
	uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];

	for (unsigned i = from; i < to; i++) {
		const uint32_t f = i < 20 ? ((c ^ d) & b) ^ d : i >= 40 && i < 60 ? (b & c) | (d & (b | c)) : b ^ c ^ d;
		const uint32_t t = ce_rol(a, 5) + f + e + wk[i];
		e = d; d = c; c = ce_rol(b, 30); b = a; a = t;
	}
	s[0] = a; s[1] = b; s[2] = c; s[3] = d; s[4] = e;
}

static unsigned
ce_fast_sha1(ce_cpu_t *c, unsigned most, ce_load_t ld)
{
	static const uint32_t k[4] = { 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6 };
	uint32_t s[5], w[80], wk[80];
	uint8_t in[64];
	unsigned turns = 0;

	while (turns < most && (int64_t)c->x[1] > 1 && ld(c->x[2], in, 64) == 0) {
		__builtin_memcpy(s, &c->v[18], 16);
		s[4] = c->v[19].w[0];
		__builtin_memcpy(wk + 64, &c->v[4], 64);
		ce_sha1_rounds(s, wk, 64, 80);
		for (unsigned i = 0; i < 4; i++) {
			c->v[16].w[i] = s[i] += c->v[16].w[i];
		}
		c->v[17].w[0] = s[4] += c->v[17].w[0];
		for (unsigned i = 0; i < 80; i++) {
			w[i] = i < 16 ? ce_word(in + 4 * i) : ce_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
			wk[i] = w[i] + k[i / 20];
		}
		ce_sha1_rounds(s, wk, 0, 64);
		__builtin_memcpy(&c->v[18], s, 16);
		c->v[19] = (ce_vec_t){ .d = { s[4], 0 } };
		__builtin_memcpy(&c->v[4], wk + 64, 64);
		c->x[1]--;
		c->x[2] += 64;
		turns++;
	}
	return turns;
}

/* ---- CRC32 ----
 *
 * v0-v3 are 64 bytes with the same CRC as all of the data so far; the loop folds 64 more into them. The Cortex-A72
 * has instructions for this CRC, so: the CRC of everything but the last 64 bytes, put into those. (The registers are
 * then not what the loop would have made of them, but the CRC in the end is.)
 */
static inline uint32_t
ce_crc64(uint32_t crc, uint64_t x)
{
	__asm__ (".arch_extension crc\n\tcrc32x %w0, %w0, %1" : "+r" (crc) : "r" (x));
	return crc;
}

static unsigned
ce_fast_crc32(ce_cpu_t *c, unsigned most, ce_load_t ld)
{
	uint64_t now[8], next[8];
	unsigned turns = 0;

	__builtin_memcpy(now, &c->v[0], 64);
	while (turns < most && (int32_t)c->x[2] > 64 && ld(c->x[1], next, 64) == 0) {
		uint32_t crc = 0;
		for (unsigned i = 0; i < 8; i++) {
			crc = ce_crc64(crc, now[i]);
		}
		__builtin_memcpy(now, next, 64);
		now[0] ^= crc;
		c->x[1] += 64;
		c->x[2] = (uint32_t)c->x[2] - 64;
		turns++;
	}
	__builtin_memcpy(&c->v[0], now, 64);
	return turns;
}

/*
 * At c->pc is FIRST: turns of the loop that begins there, if it is one of those above, for at most BYTES of data.
 * Returns about how many instructions the CPU would have run, 0 for none.
 */
static unsigned
ce_fast(ce_cpu_t *c, uint32_t first, unsigned *bytes, ce_load_t ld, ce_store_t st)
{
	const struct ce_loop *l = NULL;
	uint32_t code[64];
	uint64_t hash = 0xcbf29ce484222325ull;
	unsigned turns, each;

	for (unsigned i = 0; i < sizeof(ce_loops) / sizeof(ce_loops[0]) && l == NULL; i++) {
		l = ce_loops[i].first == first ? &ce_loops[i] : NULL;
	}
	if (l == NULL) {
		return 0;
	}
	/* is there more than a turn or two to do? */
	each = l->kind == CE_GCM_ENCRYPT || l->kind == CE_GCM_DECRYPT ? 128 : 64;
	if (l->kind == CE_CRC32 ? (int32_t)c->x[2] < 4 * 64 : each == 128 ? (int64_t)c->x[3] < 128 : (int64_t)c->x[1] < 2) {
		return 0;
	}
	if (*bytes < each) {
		return 0;
	}
	for (unsigned at = 0; at < l->words; at += 64) {
		const unsigned n = l->words - at < 64 ? l->words - at : 64;
		if (ld(c->pc + 4 * at, code, 4 * n) != 0) {
			return 0;
		}
		for (unsigned i = 0; i < n; i++) {
			hash = (hash ^ code[i]) * 0x100000001b3ull;
		}
	}
	if (hash != l->hash) {
		return 0;
	}
	switch (l->kind) {
	case CE_GCM_ENCRYPT: turns = ce_fast_gcm(c, true, *bytes / each, ld, st); break;
	case CE_GCM_DECRYPT: turns = ce_fast_gcm(c, false, *bytes / each, ld, st); break;
	case CE_SHA1: turns = ce_fast_sha1(c, *bytes / each, ld); break;
	case CE_SHA256: turns = ce_fast_sha256(c, *bytes / each, ld); break;
	default: turns = ce_fast_crc32(c, *bytes / each, ld); break;
	}
	*bytes -= turns * each;
	return turns * l->words;
}

#endif /* BCM2711_CRYPTO_FAST_H */
