/*
 * Emulation of the Armv8 Cryptography Extension (AES, SHA1, SHA256, 64-bit PMULL) for EL0.
 *
 * BCM2711's Cortex-A72 was built without it (ID_AA64ISAR0_EL1 = 0x10000), but tvOS userland is built for
 * Apple CPUs, which all have it, and runs AESE/SHA256H without asking: launchd died of SIGILL on a real Pi 4.
 * The undefined-instruction handler hands each such instruction here; it is computed on the saved vector
 * registers as the Arm ARM pseudocode does it, and the thread resumes after it.
 *
 * Self-contained (no kernel headers) so tools/cryptoemu-test can check it against a CPU that has the
 * instructions.
 */
#ifndef BCM2711_CRYPTO_EMU_H
#define BCM2711_CRYPTO_EMU_H

#include <stdint.h>
#include <stdbool.h>

typedef union {
	uint8_t  b[16];
	uint32_t w[4];
	uint64_t d[2];
} ce_vec_t;

static const uint8_t ce_sbox[256] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static uint8_t
ce_inv_sbox(uint8_t x)
{
	static uint8_t inv[256];
	static bool ready;
	if (!ready) {
		for (unsigned i = 0; i < 256; i++) {
			inv[ce_sbox[i]] = (uint8_t)i;
		}
		ready = true;     /* idempotent: a racing CPU writes the same table */
	}
	return inv[x];
}

static uint8_t
ce_xtime(uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static uint8_t
ce_gmul(uint8_t a, uint8_t b)
{
	uint8_t p = 0;
	while (b) {
		if (b & 1) {
			p ^= a;
		}
		a = ce_xtime(a);
		b >>= 1;
	}
	return p;
}

/* AES state byte r + 4c is row r, column c (FIPS-197 order, as the Arm ARM uses it). */
static void
ce_aes_round(ce_vec_t *d, const ce_vec_t *n, bool decrypt)
{
	ce_vec_t s, o;
	for (unsigned i = 0; i < 16; i++) {
		s.b[i] = d->b[i] ^ n->b[i];
	}
	for (unsigned r = 0; r < 4; r++) {
		for (unsigned c = 0; c < 4; c++) {
			if (decrypt) {
				o.b[r + 4 * ((c + r) & 3)] = ce_inv_sbox(s.b[r + 4 * c]);
			} else {
				o.b[r + 4 * c] = ce_sbox[s.b[r + 4 * ((c + r) & 3)]];
			}
		}
	}
	*d = o;
}

static void
ce_aes_mix(ce_vec_t *d, const ce_vec_t *n, bool inverse)
{
	static const uint8_t fwd[4] = {2, 3, 1, 1}, inv[4] = {14, 11, 13, 9};
	const uint8_t *m = inverse ? inv : fwd;
	ce_vec_t o;
	for (unsigned c = 0; c < 4; c++) {
		for (unsigned r = 0; r < 4; r++) {
			uint8_t v = 0;
			for (unsigned k = 0; k < 4; k++) {
				v ^= ce_gmul(n->b[k + 4 * c], m[(k - r) & 3]);
			}
			o.b[r + 4 * c] = v;
		}
	}
	*d = o;
}

static uint32_t
ce_ror(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32 - n));
}

static uint32_t
ce_rol(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32 - n));
}

/* SHA256H (part1) and SHA256H2: SHA256hash(X, Y, W) of the Arm ARM. */
static void
ce_sha256_hash(ce_vec_t *res, ce_vec_t x, ce_vec_t y, const ce_vec_t *w, bool part1)
{
	for (unsigned e = 0; e < 4; e++) {
		uint32_t chs = (y.w[0] & y.w[1]) ^ (~y.w[0] & y.w[2]);
		uint32_t maj = (x.w[0] & x.w[1]) ^ (x.w[0] & x.w[2]) ^ (x.w[1] & x.w[2]);
		uint32_t s1 = ce_ror(y.w[0], 6) ^ ce_ror(y.w[0], 11) ^ ce_ror(y.w[0], 25);
		uint32_t s0 = ce_ror(x.w[0], 2) ^ ce_ror(x.w[0], 13) ^ ce_ror(x.w[0], 22);
		uint32_t t1 = y.w[3] + s1 + chs + w->w[e];
		x.w[3] = t1 + x.w[3];
		y.w[3] = t1 + s0 + maj;
		/* <Y, X> = ROL(Y : X, 32) */
		uint32_t top = y.w[3];
		y.w[3] = y.w[2]; y.w[2] = y.w[1]; y.w[1] = y.w[0]; y.w[0] = x.w[3];
		x.w[3] = x.w[2]; x.w[2] = x.w[1]; x.w[1] = x.w[0]; x.w[0] = top;
	}
	*res = part1 ? x : y;
}

/* SHA1C/SHA1P/SHA1M: op 0 choose, 1 parity, 2 majority. */
static void
ce_sha1_hash(ce_vec_t *xd, uint32_t y, const ce_vec_t *w, unsigned op)
{
	ce_vec_t x = *xd;
	for (unsigned e = 0; e < 4; e++) {
		uint32_t t;
		if (op == 0) {
			t = ((x.w[2] ^ x.w[3]) & x.w[1]) ^ x.w[3];
		} else if (op == 1) {
			t = x.w[1] ^ x.w[2] ^ x.w[3];
		} else {
			t = (x.w[1] & x.w[2]) | ((x.w[1] | x.w[2]) & x.w[3]);
		}
		y = y + ce_rol(x.w[0], 5) + t + w->w[e];
		x.w[1] = ce_rol(x.w[1], 30);
		/* <Y, X> = ROL(Y : X, 32), Y 32 bits */
		uint32_t top = x.w[3];
		x.w[3] = x.w[2]; x.w[2] = x.w[1]; x.w[1] = x.w[0]; x.w[0] = y;
		y = top;
	}
	*xd = x;
}

static uint64_t
ce_clmul_lo(uint64_t a, uint64_t b, uint64_t *hi)
{
	uint64_t lo = 0, h = 0;
	for (unsigned i = 0; i < 64; i++) {
		if ((b >> i) & 1) {
			lo ^= a << i;
			h ^= i ? a >> (64 - i) : 0;
		}
	}
	*hi = h;
	return lo;
}

/*
 * Execute one Cryptography Extension instruction on the vector registers v[32].
 * Returns false (registers untouched) if instr is not one of them.
 */
static bool
bcm2711_crypto_emulate(uint32_t instr, ce_vec_t v[32])
{
	unsigned rd = instr & 31, rn = (instr >> 5) & 31, rm = (instr >> 16) & 31;
	ce_vec_t r;

	if ((instr & 0xffffcc00) == 0x4e284800) {               /* AESE, AESD, AESMC, AESIMC */
		switch ((instr >> 12) & 3) {
		case 0: ce_aes_round(&v[rd], &v[rn], false); return true;
		case 1: ce_aes_round(&v[rd], &v[rn], true); return true;
		case 2: ce_aes_mix(&r, &v[rn], false); v[rd] = r; return true;
		case 3: ce_aes_mix(&r, &v[rn], true); v[rd] = r; return true;
		}
	}
	if ((instr & 0xffe08c00) == 0x5e000000) {               /* SHA three registers */
		unsigned op = (instr >> 12) & 7;
		switch (op) {
		case 0: case 1: case 2:                                  /* SHA1C, SHA1P, SHA1M Qd, Sn, Vm.4S */
			ce_sha1_hash(&v[rd], v[rn].w[0], &v[rm], op);
			return true;
		case 3:                                                  /* SHA1SU0 */
			r.w[0] = v[rd].w[2]; r.w[1] = v[rd].w[3]; r.w[2] = v[rn].w[0]; r.w[3] = v[rn].w[1];
			for (unsigned i = 0; i < 4; i++) {
				r.w[i] ^= v[rd].w[i] ^ v[rm].w[i];
			}
			v[rd] = r;
			return true;
		case 4:                                                  /* SHA256H Qd, Qn, Vm.4S */
			ce_sha256_hash(&r, v[rd], v[rn], &v[rm], true);
			v[rd] = r;
			return true;
		case 5:                                                  /* SHA256H2 Qd, Qn, Vm.4S */
			ce_sha256_hash(&r, v[rn], v[rd], &v[rm], false);
			v[rd] = r;
			return true;
		case 6: {                                                /* SHA256SU1 */
			const ce_vec_t *o1 = &v[rd], *o2 = &v[rn], *o3 = &v[rm];
			uint32_t t0[4] = {o2->w[1], o2->w[2], o2->w[3], o3->w[0]};
			uint32_t t1[2] = {o3->w[2], o3->w[3]};
			for (unsigned e = 0; e < 2; e++) {
				uint32_t x = t1[e];
				x = ce_ror(x, 17) ^ ce_ror(x, 19) ^ (x >> 10);
				r.w[e] = x + o1->w[e] + t0[e];
			}
			for (unsigned e = 0; e < 2; e++) {
				uint32_t x = r.w[e];
				x = ce_ror(x, 17) ^ ce_ror(x, 19) ^ (x >> 10);
				r.w[e + 2] = x + o1->w[e + 2] + t0[e + 2];
			}
			v[rd] = r;
			return true;
		}
		default:
			return false;
		}
	}
	if ((instr & 0xffffcc00) == 0x5e280800) {               /* SHA two registers */
		switch ((instr >> 12) & 3) {
		case 0:                                                  /* SHA1H Sd, Sn */
			r.d[0] = ce_rol(v[rn].w[0], 30);
			r.d[1] = 0;
			v[rd] = r;
			return true;
		case 1: {                                                /* SHA1SU1 */
			uint32_t t[4];
			for (unsigned i = 0; i < 4; i++) {
				t[i] = v[rd].w[i] ^ (i < 3 ? v[rn].w[i + 1] : 0);
			}
			r.w[0] = ce_rol(t[0], 1); r.w[1] = ce_rol(t[1], 1); r.w[2] = ce_rol(t[2], 1);
			r.w[3] = ce_rol(t[3], 1) ^ ce_rol(t[0], 2);
			v[rd] = r;
			return true;
		}
		case 2: {                                                /* SHA256SU0 */
			uint32_t t[4] = {v[rd].w[1], v[rd].w[2], v[rd].w[3], v[rn].w[0]};
			for (unsigned e = 0; e < 4; e++) {
				uint32_t x = t[e];
				x = ce_ror(x, 7) ^ ce_ror(x, 18) ^ (x >> 3);
				r.w[e] = x + v[rd].w[e];
			}
			v[rd] = r;
			return true;
		}
		default:
			return false;
		}
	}
	if ((instr & 0xbfe0fc00) == 0x0ee0e000) {               /* PMULL/PMULL2 Vd.1Q, Vn.1D/2D, Vm.1D/2D */
		unsigned half = (instr >> 30) & 1;
		uint64_t hi, lo = ce_clmul_lo(v[rn].d[half], v[rm].d[half], &hi);
		v[rd].d[0] = lo;
		v[rd].d[1] = hi;
		return true;
	}
	return false;
}

#endif /* BCM2711_CRYPTO_EMU_H */

/*
 * Plain SIMD instructions that sit between crypto instructions in AES and SHA loops: EOR and ORR (MOV) on
 * .16B, ADD on .4S and .2D. The trap handler steps through them so that one trap covers a whole run of
 * crypto code instead of one instruction; they never trap by themselves.
 */
static bool
bcm2711_simd_emulate(uint32_t instr, ce_vec_t v[32])
{
	unsigned rd = instr & 31, rn = (instr >> 5) & 31, rm = (instr >> 16) & 31;
	ce_vec_t r;

	switch (instr & 0xffe0fc00) {
	case 0x6e201c00:                                         /* EOR Vd.16B, Vn.16B, Vm.16B */
		r.d[0] = v[rn].d[0] ^ v[rm].d[0];
		r.d[1] = v[rn].d[1] ^ v[rm].d[1];
		break;
	case 0x4ea01c00:                                         /* ORR Vd.16B (MOV when Vn = Vm) */
		r.d[0] = v[rn].d[0] | v[rm].d[0];
		r.d[1] = v[rn].d[1] | v[rm].d[1];
		break;
	case 0x4ea08400:                                         /* ADD Vd.4S */
		for (unsigned i = 0; i < 4; i++) {
			r.w[i] = v[rn].w[i] + v[rm].w[i];
		}
		break;
	case 0x4ee08400:                                         /* ADD Vd.2D */
		r.d[0] = v[rn].d[0] + v[rm].d[0];
		r.d[1] = v[rn].d[1] + v[rm].d[1];
		break;
	default:
		return false;
	}
	v[rd] = r;
	return true;
}
