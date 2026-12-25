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
#ifdef KERNEL
#include <arm64/bcm2711_crypto_tables.h>
#else
#include "bcm2711_crypto_tables.h"
#endif

typedef union {
	uint8_t  b[16];
	uint16_t h[8];
	uint32_t w[4];
	uint64_t d[2];
} ce_vec_t;

/* crypto traps by process (sleh.c; read by bcm_usb_kbd.h's report) */
#define BCM2711_CE_PIDS 1024
struct bcm2711_ce_by_pid {
	int pid;
	uint64_t traps;
	uint64_t pc;            /* of a recent trap, less the shared cache's slide */
};
extern struct bcm2711_ce_by_pid bcm2711_crypto_by_pid[BCM2711_CE_PIDS];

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

/*
 * AES state byte r + 4c is row r, column c (FIPS-197 order, as the Arm ARM uses it); a column is a little-endian
 * 32-bit word, row 0 in its low byte. ShiftRows takes output byte i from byte ce_shift_rows[i] (InvShiftRows from
 * ce_inv_shift_rows[i]).
 */
static const uint8_t ce_shift_rows[16] = { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
static const uint8_t ce_inv_shift_rows[16] = { 0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3 };

static void
ce_aes_round(ce_vec_t *d, const ce_vec_t *n, bool decrypt)
{
	ce_vec_t s, o;
	s.d[0] = d->d[0] ^ n->d[0];
	s.d[1] = d->d[1] ^ n->d[1];
	if (decrypt) {
		for (unsigned i = 0; i < 16; i++) {
			o.b[i] = ce_inv_sbox_table[s.b[ce_inv_shift_rows[i]]];
		}
	} else {
		for (unsigned i = 0; i < 16; i++) {
			o.b[i] = ce_sbox[s.b[ce_shift_rows[i]]];
		}
	}
	*d = o;
}

/* xtime on the four bytes of a word at once */
static inline uint32_t
ce_xtime4(uint32_t x)
{
	return ((x & 0x7f7f7f7fu) << 1) ^ (((x >> 7) & 0x01010101u) * 0x1bu);
}

static inline uint32_t
ce_ror32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32 - n));
}

/*
 * MixColumns on a column word: out_r = 2a_r ^ 3a_(r+1) ^ a_(r+2) ^ a_(r+3), and ror by 8 brings a_(r+1) to row r.
 * InvMixColumns: first a_r ^= 4(a_r ^ a_(r+2)) ({04}x^2 + {05}), then MixColumns.
 */
static void
ce_aes_mix(ce_vec_t *d, const ce_vec_t *n, bool inverse)
{
	ce_vec_t o;
	for (unsigned c = 0; c < 4; c++) {
		uint32_t w = n->w[c];
		if (inverse) {
			w ^= ce_xtime4(ce_xtime4(w ^ ce_ror32(w, 16)));
		}
		uint32_t r8 = ce_ror32(w, 8);
		o.w[c] = ce_xtime4(w ^ r8) ^ r8 ^ ce_ror32(w, 16) ^ ce_ror32(w, 24);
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

/* 64 x 64 -> 128-bit carry-less multiply, 4 bits of b at a time */
static uint64_t
ce_clmul_lo(uint64_t a, uint64_t b, uint64_t *hi)
{
	uint64_t tl[16], th[16], lo = 0, h = 0;
	tl[0] = th[0] = 0;
	for (unsigned k = 1; k < 16; k++) {
		unsigned top = 31 - (unsigned)__builtin_clz(k);         /* k = (1 << top) + rest */
		tl[k] = tl[k ^ (1u << top)] ^ (a << top);
		th[k] = th[k ^ (1u << top)] ^ (top ? a >> (64 - top) : 0);
	}
	for (int i = 60; i >= 0; i -= 4) {
		h = (h << 4) | (lo >> 60);
		lo <<= 4;
		unsigned k = (unsigned)(b >> i) & 15;
		lo ^= tl[k];
		h ^= th[k];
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

/*
 * Does instr decode as one of the Cryptography Extension instructions above? (The trap handler takes only a
 * thread stopped at one of them.)
 */
static bool
bcm2711_crypto_decodes(uint32_t instr)
{
	return (instr & 0xffffcc00) == 0x4e284800 ||
	       ((instr & 0xffe08c00) == 0x5e000000 && ((instr >> 12) & 7) <= 6) ||
	       ((instr & 0xffffcc00) == 0x5e280800 && ((instr >> 12) & 3) <= 2) ||
	       (instr & 0xbfe0fc00) == 0x0ee0e000;
}

/*
 * An A64 interpreter for the code around the crypto instructions.
 *
 * corecrypto's AES, GCM, SHA1 and SHA256 loops and libz's CRC32 put loads, stores, counters and branches between
 * the crypto instructions: an AES block is ten AESE/AESMC pairs, each followed by the load of the next round key
 * and a compare and branch. Stepping only through crypto and vector instructions, a trap covered about seven
 * instructions, and a TLS download took 300,000 to 550,000 traps a second. So, from a crypto instruction, the
 * trap handler runs the thread here, through everything below, until an instruction it does not know (usually
 * the function's RET) or a limit; then the thread goes on on the CPU from there.
 *
 * What is here, from the Arm ARM's pseudocode: ADD/SUB (immediate, shifted register, flags), logical
 * (immediate, shifted register), MOVZ/MOVN/MOVK, SBFM/BFM/UBFM, EXTR, ADR/ADRP, B, B.cond, CBZ/CBNZ, TBZ/TBNZ,
 * NOP/BTI; LDR/STR (all sizes, GPR and SIMD, unsigned offset, unscaled, pre/post-index, register offset),
 * LDP/STP/LDNP/STNP/LDPSW, LD1/ST1 (1-4 registers); vector AND/BIC/ORR/ORN/EOR/BSL/BIT/BIF, ADD/SUB, SHL,
 * SSHR/USHR, EXT, TBL/TBX, REV16/32/64, MOVI/MVNI/ORR/BIC (immediate), DUP, INS, UMOV, FMOV (general);
 * and the crypto instructions. Anything else stops it, with nothing of that instruction done: it then runs
 * natively (or faults) as if the interpreter had never been there. A load or store that faults stops it the same
 * way. tools/cryptoemu-test checks every one against a CPU.
 */
typedef struct {
	uint64_t x[32];         /* x[31] is SP; XZR is never stored */
	uint64_t pc;
	uint32_t nzcv;          /* in bits 31:28, as in SPSR */
	bool used_sp;           /* (for the tests) */
	bool plain;             /* (for the tests) without bcm2711_crypto_fast.h */
	ce_vec_t *v;            /* v[32] */
} ce_cpu_t;

typedef int (*ce_load_t)(uint64_t addr, void *to, size_t n);           /* 0 when done */
typedef int (*ce_store_t)(uint64_t addr, const void *from, size_t n);

static inline uint64_t
ce_x(const ce_cpu_t *c, unsigned n)                     /* register n, 31 is XZR */
{
	return n == 31 ? 0 : c->x[n];
}

static inline uint64_t
ce_xsp(ce_cpu_t *c, unsigned n)                         /* register n, 31 is SP */
{
	c->used_sp |= n == 31;
	return c->x[n];
}

static inline void
ce_set_x(ce_cpu_t *c, unsigned n, uint64_t value, bool sf)
{
	if (n != 31) {
		c->x[n] = sf ? value : (uint32_t)value;
	}
}

static inline void
ce_set_xsp(ce_cpu_t *c, unsigned n, uint64_t value, bool sf)
{
	c->used_sp |= n == 31;
	c->x[n] = sf ? value : (uint32_t)value;
}

static inline int64_t
ce_sext(uint64_t value, unsigned bits)
{
	return bits >= 64 ? (int64_t)value : (int64_t)(value << (64 - bits)) >> (64 - bits);
}

static inline uint64_t
ce_ones(unsigned n)
{
	return n >= 64 ? ~0ull : (1ull << n) - 1;
}

static uint64_t
ce_add_carry(uint64_t a, uint64_t b, unsigned carry, bool sf, uint32_t *nzcv)
{
	uint64_t r;
	unsigned n, z, cf, v;
	if (sf) {
		unsigned __int128 u = (unsigned __int128)a + b + carry;
		r = (uint64_t)u;
		n = (unsigned)(r >> 63);
		cf = (unsigned)(u >> 64);
		v = (unsigned)(((~(a ^ b)) & (a ^ r)) >> 63);
	} else {
		uint64_t u = (uint64_t)(uint32_t)a + (uint32_t)b + carry;
		r = (uint32_t)u;
		n = (unsigned)(r >> 31);
		cf = (unsigned)(u >> 32);
		v = (unsigned)((((uint32_t)~(a ^ b)) & ((uint32_t)a ^ (uint32_t)r)) >> 31);
	}
	z = r == 0;
	*nzcv = n << 31 | z << 30 | cf << 29 | v << 28;
	return r;
}

static bool
ce_cond(uint32_t nzcv, unsigned cond)
{
	bool n = (nzcv >> 31) & 1, z = (nzcv >> 30) & 1, c = (nzcv >> 29) & 1, v = (nzcv >> 28) & 1, r;
	switch (cond >> 1) {
	case 0: r = z; break;
	case 1: r = c; break;
	case 2: r = n; break;
	case 3: r = v; break;
	case 4: r = c && !z; break;
	case 5: r = n == v; break;
	case 6: r = n == v && !z; break;
	default: r = true; break;
	}
	return (cond & 1) && cond != 15 ? !r : r;
}

static uint64_t
ce_shift(uint64_t x, unsigned type, unsigned amount, bool sf)
{
	unsigned size = sf ? 64 : 32;
	x &= ce_ones(size);
	if (amount == 0) {
		return x;
	}
	switch (type) {
	case 0: return (x << amount) & ce_ones(size);
	case 1: return x >> amount;
	case 2: return (uint64_t)(ce_sext(x, size) >> amount) & ce_ones(size);
	default: return ((x >> amount) | (x << (size - amount))) & ce_ones(size);
	}
}

/* DecodeBitMasks() */
static bool
ce_bit_masks(unsigned immn, unsigned imms, unsigned immr, bool immediate, unsigned size, uint64_t *wmask,
    uint64_t *tmask)
{
	unsigned bits = (immn << 6) | (~imms & 0x3f);
	if (bits == 0) {
		return false;
	}
	unsigned len = 31 - (unsigned)__builtin_clz(bits);
	if (len < 1) {
		return false;
	}
	unsigned esize = 1u << len, levels = esize - 1;
	if (esize > size || (immediate && (imms & levels) == levels)) {
		return false;
	}
	unsigned s = imms & levels, r = immr & levels, d = (s - r) & levels;
	uint64_t emask = ce_ones(esize), welem = ce_ones(s + 1), telem = ce_ones(d + 1), w = 0, t = 0;
	if (r != 0) {
		welem = ((welem >> r) | (welem << (esize - r))) & emask;
	}
	for (unsigned i = 0; i < 64; i += esize) {
		w |= welem << i;
		t |= telem << i;
	}
	*wmask = w & ce_ones(size);
	*tmask = t & ce_ones(size);
	return true;
}

/* load/store register: size, V and opc to the access's bytes, direction and kind (0 zero-extend, 1 sign-extend
 * to 64, 2 sign-extend to 32, 3 SIMD) */
static bool
ce_ls_kind(unsigned size, unsigned simd, unsigned opc, unsigned *bytes, bool *load, unsigned *kind)
{
	if (simd) {
		if (opc & 2) {
			if (size != 0) {
				return false;
			}
			*bytes = 16;
		} else {
			*bytes = 1u << size;
		}
		*load = opc & 1;
		*kind = 3;
		return true;
	}
	*bytes = 1u << size;
	*load = opc != 0;
	*kind = opc == 0 ? 0 : opc - 1;
	return opc < 2 || (opc == 2 && size < 3) || (opc == 3 && size < 2);
}

static bool
ce_ls_access(ce_cpu_t *c, uint64_t addr, unsigned rt, unsigned bytes, bool load, unsigned kind, ce_load_t ld,
    ce_store_t st)
{
	if (kind == 3) {
		if (load) {
			ce_vec_t t = { .d = { 0, 0 } };
			if (ld(addr, t.b, bytes) != 0) {
				return false;
			}
			c->v[rt] = t;
			return true;
		}
		return st(addr, c->v[rt].b, bytes) == 0;
	}
	if (load) {
		uint64_t t = 0;
		if (ld(addr, &t, bytes) != 0) {
			return false;
		}
		if (kind == 1) {
			t = (uint64_t)ce_sext(t, bytes * 8);
		} else if (kind == 2) {
			t = (uint32_t)ce_sext(t, bytes * 8);
		}
		ce_set_x(c, rt, t, true);
		return true;
	}
	uint64_t t = ce_x(c, rt);
	return st(addr, &t, bytes) == 0;
}

static uint64_t
ce_lane(const ce_vec_t *v, unsigned esize, unsigned i)
{
	switch (esize) {
	case 8: return v->b[i];
	case 16: return v->h[i];
	case 32: return v->w[i];
	default: return v->d[i];
	}
}

static void
ce_set_lane(ce_vec_t *v, unsigned esize, unsigned i, uint64_t x)
{
	switch (esize) {
	case 8: v->b[i] = (uint8_t)x; break;
	case 16: v->h[i] = (uint16_t)x; break;
	case 32: v->w[i] = (uint32_t)x; break;
	default: v->d[i] = x; break;
	}
}

/* AdvSIMDExpandImm(); false for the floating-point forms */
static bool
ce_simd_imm(unsigned op, unsigned cmode, uint64_t imm8, uint64_t *imm)
{
	switch (cmode >> 1) {
	case 0: *imm = imm8 * 0x0000000100000001ull; return true;
	case 1: *imm = (imm8 << 8) * 0x0000000100000001ull; return true;
	case 2: *imm = (imm8 << 16) * 0x0000000100000001ull; return true;
	case 3: *imm = (imm8 << 24) * 0x0000000100000001ull; return true;
	case 4: *imm = imm8 * 0x0001000100010001ull; return true;
	case 5: *imm = (imm8 << 8) * 0x0001000100010001ull; return true;
	case 6: *imm = ((cmode & 1) ? (imm8 << 16) | 0xffff : (imm8 << 8) | 0xff) * 0x0000000100000001ull; return true;
	default:
		if (cmode & 1) {
			return false;
		}
		if (op == 0) {
			*imm = imm8 * 0x0101010101010101ull;
		} else {
			*imm = 0;
			for (unsigned i = 0; i < 8; i++) {
				*imm |= ((imm8 >> i) & 1) ? 0xffull << (8 * i) : 0;
			}
		}
		return true;
	}
}

/* one instruction; false (with nothing done) if it is not one of those above or its access faults */
static bool
ce_step(ce_cpu_t *c, uint32_t i, ce_load_t ld, ce_store_t st)
{
	unsigned rd = i & 31, rn = (i >> 5) & 31, rm = (i >> 16) & 31, ra = (i >> 10) & 31;
	bool sf = i >> 31;
	uint64_t next = c->pc + 4;

	/* the crypto instructions, and the vector ones the earlier stepping knew */
	if (bcm2711_crypto_emulate(i, c->v)) {
		goto done;
	}

	/* ---- data processing, immediate ---- */
	if ((i & 0x1f800000) == 0x11000000) {                   /* ADD/ADDS/SUB/SUBS (immediate) */
		bool sub = (i >> 30) & 1, flags = (i >> 29) & 1;
		uint64_t imm = (uint64_t)((i >> 10) & 0xfff) << (((i >> 22) & 1) ? 12 : 0), nz;
		uint32_t nzcv;
		uint64_t r = ce_add_carry(ce_xsp(c, rn), sub ? ~imm : imm, sub, sf, &nzcv);
		nz = r;
		if (flags) {
			c->nzcv = nzcv;
			ce_set_x(c, rd, nz, sf);
		} else {
			ce_set_xsp(c, rd, nz, sf);
		}
		goto done;
	}
	if ((i & 0x1f800000) == 0x12000000) {                   /* AND/ORR/EOR/ANDS (immediate) */
		uint64_t wmask, tmask, a = ce_x(c, rn), r;
		unsigned opc = (i >> 29) & 3;
		if ((!sf && ((i >> 22) & 1)) ||
		    !ce_bit_masks((i >> 22) & 1, (i >> 10) & 63, (i >> 16) & 63, true, sf ? 64 : 32, &wmask, &tmask)) {
			return false;
		}
		r = opc == 1 ? a | wmask : opc == 2 ? a ^ wmask : a & wmask;
		if (!sf) {
			r = (uint32_t)r;
		}
		if (opc == 3) {
			c->nzcv = (uint32_t)((r >> (sf ? 63 : 31)) & 1) << 31 | (uint32_t)(r == 0) << 30;
			ce_set_x(c, rd, r, sf);
		} else {
			ce_set_xsp(c, rd, r, sf);
		}
		goto done;
	}
	if ((i & 0x1f800000) == 0x12800000) {                   /* MOVN/MOVZ/MOVK */
		unsigned opc = (i >> 29) & 3, hw = (i >> 21) & 3;
		uint64_t imm = (uint64_t)((i >> 5) & 0xffff) << (16 * hw), r;
		if (opc == 1 || (!sf && hw >= 2)) {
			return false;
		}
		if (opc == 3) {
			r = (ce_x(c, rd) & ~(0xffffull << (16 * hw))) | imm;
		} else {
			r = opc == 0 ? ~imm : imm;
		}
		ce_set_x(c, rd, r, sf);
		goto done;
	}
	if ((i & 0x1f800000) == 0x13000000) {                   /* SBFM/BFM/UBFM */
		unsigned opc = (i >> 29) & 3, immr = (i >> 16) & 63, imms = (i >> 10) & 63, size = sf ? 64 : 32;
		uint64_t wmask, tmask;
		if (opc == 3 || ((i >> 22) & 1) != sf || (!sf && (immr >= 32 || imms >= 32)) ||
		    !ce_bit_masks((i >> 22) & 1, imms, immr, false, size, &wmask, &tmask)) {
			return false;
		}
		uint64_t src = ce_x(c, rn) & ce_ones(size), dst = opc == 1 ? ce_x(c, rd) & ce_ones(size) : 0;
		uint64_t rot = immr ? ((src >> immr) | (src << (size - immr))) & ce_ones(size) : src;
		uint64_t bot = (dst & ~wmask) | (rot & wmask);
		uint64_t top = opc == 0 ? (((src >> imms) & 1) ? ce_ones(size) : 0) : dst;
		ce_set_x(c, rd, ((top & ~tmask) | (bot & tmask)) & ce_ones(size), sf);
		goto done;
	}
	if ((i & 0x7fa00000) == 0x13800000) {                   /* EXTR */
		unsigned lsb = (i >> 10) & 63, size = sf ? 64 : 32;
		if (((i >> 22) & 1) != sf || lsb >= size) {
			return false;
		}
		uint64_t lo = ce_x(c, rm) & ce_ones(size), hi = ce_x(c, rn) & ce_ones(size);
		ce_set_x(c, rd, lsb ? ((lo >> lsb) | (hi << (size - lsb))) & ce_ones(size) : lo, sf);
		goto done;
	}
	if ((i & 0x1f000000) == 0x10000000) {                   /* ADR/ADRP */
		int64_t imm = ce_sext(((uint64_t)((i >> 5) & 0x7ffff) << 2) | ((i >> 29) & 3), 21);
		ce_set_x(c, rd, sf ? (c->pc & ~0xfffull) + (uint64_t)(imm << 12) : c->pc + (uint64_t)imm, true);
		goto done;
	}

	/* ---- data processing, register ---- */
	if ((i & 0x1f200000) == 0x0b000000) {                   /* ADD/ADDS/SUB/SUBS (shifted register) */
		unsigned shift = (i >> 22) & 3, amount = (i >> 10) & 63;
		bool sub = (i >> 30) & 1, flags = (i >> 29) & 1;
		uint32_t nzcv;
		if (shift == 3 || (!sf && amount >= 32)) {
			return false;
		}
		uint64_t b = ce_shift(ce_x(c, rm), shift, amount, sf);
		uint64_t r = ce_add_carry(ce_x(c, rn), sub ? ~b : b, sub, sf, &nzcv);
		if (flags) {
			c->nzcv = nzcv;
		}
		ce_set_x(c, rd, r, sf);
		goto done;
	}
	if ((i & 0x1f000000) == 0x0a000000) {                   /* AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS (shifted reg) */
		unsigned opc = (i >> 29) & 3, amount = (i >> 10) & 63;
		if (!sf && amount >= 32) {
			return false;
		}
		uint64_t b = ce_shift(ce_x(c, rm), (i >> 22) & 3, amount, sf), a = ce_x(c, rn), r;
		if ((i >> 21) & 1) {
			b = ~b;
		}
		r = opc == 1 ? a | b : opc == 2 ? a ^ b : a & b;
		r &= ce_ones(sf ? 64 : 32);
		if (opc == 3) {
			c->nzcv = (uint32_t)((r >> (sf ? 63 : 31)) & 1) << 31 | (uint32_t)(r == 0) << 30;
		}
		ce_set_x(c, rd, r, sf);
		goto done;
	}

	/* ---- branches ---- */
	if ((i & 0xfc000000) == 0x14000000) {                   /* B */
		next = c->pc + (uint64_t)(ce_sext(i & 0x3ffffff, 26) * 4);
		goto done;
	}
	if ((i & 0xff000010) == 0x54000000) {                   /* B.cond */
		if (ce_cond(c->nzcv, i & 15)) {
			next = c->pc + (uint64_t)(ce_sext((i >> 5) & 0x7ffff, 19) * 4);
		}
		goto done;
	}
	if ((i & 0x7e000000) == 0x34000000) {                   /* CBZ/CBNZ */
		uint64_t x = ce_x(c, rd) & ce_ones(sf ? 64 : 32);
		if ((x == 0) != ((i >> 24) & 1)) {
			next = c->pc + (uint64_t)(ce_sext((i >> 5) & 0x7ffff, 19) * 4);
		}
		goto done;
	}
	if ((i & 0x7e000000) == 0x36000000) {                   /* TBZ/TBNZ */
		unsigned bit = (sf ? 32 : 0) | ((i >> 19) & 31);
		if (((ce_x(c, rd) >> bit) & 1) == ((i >> 24) & 1)) {
			next = c->pc + (uint64_t)(ce_sext((i >> 5) & 0x3fff, 14) * 4);
		}
		goto done;
	}
	if (i == 0xd503201f || (i & 0xffffff3f) == 0xd503241f) { /* NOP, BTI */
		goto done;
	}

	/* ---- loads and stores ---- */
	if ((i & 0x3b000000) == 0x39000000 || (i & 0x3b200000) == 0x38000000 || (i & 0x3b200c00) == 0x38200800) {
		unsigned size = i >> 30, simd = (i >> 26) & 1, opc = (i >> 22) & 3, bytes, kind;
		bool load, wback = false, post = false;
		uint64_t addr;
		if (!ce_ls_kind(size, simd, opc, &bytes, &load, &kind)) {
			return false;
		}
		unsigned scale = bytes == 16 ? 4 : size;
		if ((i & 0x3b000000) == 0x39000000) {                /* unsigned offset */
			addr = ce_xsp(c, rn) + ((uint64_t)((i >> 10) & 0xfff) << scale);
		} else if ((i & 0x00200000) == 0) {                  /* unscaled, post-index, pre-index */
			unsigned type = (i >> 10) & 3;
			int64_t imm = ce_sext((i >> 12) & 0x1ff, 9);
			if (type == 2) {
				return false;                            /* LDTR/STTR */
			}
			wback = type != 0;
			post = type == 1;
			addr = ce_xsp(c, rn) + (post ? 0 : (uint64_t)imm);
			if (wback && !simd && rn == rd && rn != 31) {
				return false;
			}
			if (wback) {
				uint64_t base = ce_xsp(c, rn) + (uint64_t)imm;
				if (!ce_ls_access(c, addr, rd, bytes, load, kind, ld, st)) {
					return false;
				}
				ce_set_xsp(c, rn, base, true);
				goto done;
			}
		} else {                                             /* register offset */
			unsigned option = (i >> 13) & 7;
			if ((option & 2) == 0) {
				return false;
			}
			uint64_t off = ce_x(c, rm);
			if (option == 2) {
				off = (uint32_t)off;
			} else if (option == 6) {
				off = (uint64_t)ce_sext((uint32_t)off, 32);
			}
			addr = ce_xsp(c, rn) + (off << (((i >> 12) & 1) ? scale : 0));
		}
		if (!ce_ls_access(c, addr, rd, bytes, load, kind, ld, st)) {
			return false;
		}
		goto done;
	}
	if ((i & 0x3a000000) == 0x28000000) {                   /* LDP/STP/LDNP/STNP/LDPSW */
		unsigned opc = i >> 30, simd = (i >> 26) & 1, type = (i >> 23) & 3, rt2 = ra, bytes, kind = 0;
		bool load = (i >> 22) & 1;
		if (simd) {
			if (opc == 3) {
				return false;
			}
			bytes = 4u << opc;
			kind = 3;
		} else {
			if (opc == 3 || (opc == 1 && !load) || (opc == 1 && type == 0)) {
				return false;
			}
			bytes = opc == 2 ? 8 : 4;
			kind = opc == 1 ? 1 : 0;
		}
		bool wback = type == 1 || type == 3;
		if ((load && rd == rt2) || (wback && !simd && (rn == rd || rn == rt2) && rn != 31)) {
			return false;
		}
		int64_t imm = ce_sext((i >> 15) & 0x7f, 7) * (int64_t)bytes;
		uint64_t base = ce_xsp(c, rn), addr = base + (type == 1 ? 0 : (uint64_t)imm);
		uint8_t buf[32];
		if (load) {
			if (ld(addr, buf, 2 * bytes) != 0) {
				return false;
			}
			for (unsigned k = 0; k < 2; k++) {
				unsigned t = k ? rt2 : rd;
				if (simd) {
					ce_vec_t v = { .d = { 0, 0 } };
					__builtin_memcpy(v.b, buf + k * bytes, bytes);
					c->v[t] = v;
				} else {
					uint64_t x = 0;
					__builtin_memcpy(&x, buf + k * bytes, bytes);
					ce_set_x(c, t, kind == 1 ? (uint64_t)ce_sext(x, 32) : x, true);
				}
			}
		} else {
			for (unsigned k = 0; k < 2; k++) {
				unsigned t = k ? rt2 : rd;
				if (simd) {
					__builtin_memcpy(buf + k * bytes, c->v[t].b, bytes);
				} else {
					uint64_t x = ce_x(c, t);
					__builtin_memcpy(buf + k * bytes, &x, bytes);
				}
			}
			if (st(addr, buf, 2 * bytes) != 0) {
				return false;
			}
		}
		if (wback) {
			ce_set_xsp(c, rn, base + (uint64_t)imm, true);
		}
		goto done;
	}
	if ((i & 0xbfbf0000) == 0x0c000000 || (i & 0xbfa00000) == 0x0c800000) { /* LD1/ST1 (multiple structures) */
		unsigned opcode = (i >> 12) & 15, count, q = (i >> 30) & 1, len = q ? 16 : 8;
		bool load = (i >> 22) & 1;
		switch (opcode) {
		case 7: count = 1; break;
		case 10: count = 2; break;
		case 6: count = 3; break;
		case 2: count = 4; break;
		default: return false;
		}
		uint64_t addr = ce_xsp(c, rn);
		uint8_t buf[64];
		if (load) {
			if (ld(addr, buf, count * len) != 0) {
				return false;
			}
			for (unsigned k = 0; k < count; k++) {
				ce_vec_t v = { .d = { 0, 0 } };
				__builtin_memcpy(v.b, buf + k * len, len);
				c->v[(rd + k) & 31] = v;
			}
		} else {
			for (unsigned k = 0; k < count; k++) {
				__builtin_memcpy(buf + k * len, c->v[(rd + k) & 31].b, len);
			}
			if (st(addr, buf, count * len) != 0) {
				return false;
			}
		}
		if ((i >> 23) & 1) {
			ce_set_xsp(c, rn, addr + (rm == 31 ? count * len : ce_x(c, rm)), true);
		}
		goto done;
	}

	/* ---- vector ---- */
	if ((i & 0x9f200400) == 0x0e200400) {                   /* three same */
		unsigned q = (i >> 30) & 1, u = (i >> 29) & 1, size = (i >> 22) & 3, opcode = (i >> 11) & 31;
		ce_vec_t r, *n = &c->v[rn], *m = &c->v[rm], *d = &c->v[rd];
		if (opcode == 3) {                                   /* logical */
			for (unsigned k = 0; k < 2; k++) {
				uint64_t a = n->d[k], b = m->d[k], dd = d->d[k];
				if (!u) {
					r.d[k] = size == 0 ? a & b : size == 1 ? a & ~b : size == 2 ? a | b : a | ~b;
				} else {
					uint64_t o1 = size == 0 || size == 1 ? b : dd, o2 = size == 0 ? 0 : o1;
					uint64_t o3 = size == 0 ? ~0ull : size == 1 ? dd : size == 2 ? b : ~b;
					r.d[k] = o1 ^ ((o2 ^ a) & o3);
				}
			}
		} else if (opcode == 16) {                           /* ADD/SUB */
			unsigned esize = 8u << size;
			if (size == 3 && !q) {
				return false;
			}
			for (unsigned k = 0; k < 128 / esize; k++) {
				uint64_t a = ce_lane(n, esize, k), b = ce_lane(m, esize, k);
				ce_set_lane(&r, esize, k, u ? a - b : a + b);
			}
		} else {
			return false;
		}
		if (!q) {
			r.d[1] = 0;
		}
		*d = r;
		goto done;
	}
	if ((i & 0x9ff80400) == 0x0f000400) {                   /* MOVI/MVNI/ORR/BIC (vector, immediate) */
		unsigned q = (i >> 30) & 1, op = (i >> 29) & 1, cmode = (i >> 12) & 15;
		uint64_t imm;
		if (((i >> 11) & 1) || !ce_simd_imm(op, cmode, ((i >> 16) & 7) << 5 | ((i >> 5) & 31), &imm)) {
			return false;
		}
		ce_vec_t r = c->v[rd];
		bool logical = cmode < 12 && (cmode & 1);
		for (unsigned k = 0; k < 2; k++) {
			if (logical) {
				r.d[k] = op ? r.d[k] & ~imm : r.d[k] | imm;
			} else {
				r.d[k] = (op && cmode != 14) ? ~imm : imm;
			}
		}
		if (!q) {
			r.d[1] = 0;
		}
		c->v[rd] = r;
		goto done;
	}
	if ((i & 0x9f800400) == 0x0f000400 && (i & 0x00780000) != 0) { /* shift by immediate (immh != 0) */
		unsigned q = (i >> 30) & 1, u = (i >> 29) & 1, immh = (i >> 19) & 15, ih = (i >> 16) & 127, opcode = (i >> 11) & 31;
		unsigned esize = 8u << (31 - (unsigned)__builtin_clz(immh));
		if ((immh & 8) && !q) {
			return false;
		}
		bool left = opcode == 10 && !u;
		if (!(opcode == 0 || left)) {
			return false;
		}
		unsigned shift = left ? ih - esize : 2 * esize - ih;
		ce_vec_t r, *n = &c->v[rn];
		for (unsigned k = 0; k < 128 / esize; k++) {
			uint64_t a = ce_lane(n, esize, k), x;
			if (left) {
				x = a << shift;
			} else if (u) {
				x = shift >= esize ? 0 : a >> shift;
			} else {
				x = (uint64_t)(ce_sext(a, esize) >> (shift >= esize ? esize - 1 : shift));
			}
			ce_set_lane(&r, esize, k, x);
		}
		if (!q) {
			r.d[1] = 0;
		}
		c->v[rd] = r;
		goto done;
	}
	if ((i & 0xbfe08400) == 0x2e000000) {                   /* EXT */
		unsigned q = (i >> 30) & 1, pos = (i >> 11) & 15, len = q ? 16 : 8;
		if (!q && pos >= 8) {
			return false;
		}
		uint8_t cat[32];
		ce_vec_t r = { .d = { 0, 0 } };
		__builtin_memcpy(cat, c->v[rn].b, len);
		__builtin_memcpy(cat + len, c->v[rm].b, len);
		__builtin_memcpy(r.b, cat + pos, len);
		c->v[rd] = r;
		goto done;
	}
	if ((i & 0xbfe08c00) == 0x0e000000) {                   /* TBL/TBX */
		unsigned q = (i >> 30) & 1, regs = ((i >> 13) & 3) + 1, len = q ? 16 : 8;
		bool tbx = (i >> 12) & 1;
		uint8_t table[64];
		ce_vec_t r = tbx ? c->v[rd] : (ce_vec_t){ .d = { 0, 0 } }, idx = c->v[rm];
		for (unsigned k = 0; k < regs; k++) {
			__builtin_memcpy(table + 16 * k, c->v[(rn + k) & 31].b, 16);
		}
		for (unsigned k = 0; k < len; k++) {
			if (idx.b[k] < 16 * regs) {
				r.b[k] = table[idx.b[k]];
			}
		}
		if (!q) {
			r.d[1] = 0;
		}
		c->v[rd] = r;
		goto done;
	}
	if ((i & 0x9f3e0c00) == 0x0e200800) {                   /* REV16/REV32/REV64 (two-register misc) */
		unsigned q = (i >> 30) & 1, u = (i >> 29) & 1, size = (i >> 22) & 3, opcode = (i >> 12) & 31;
		unsigned container;
		if (opcode == 0 && !u && size < 3) {
			container = 8;
		} else if (opcode == 0 && u && size < 2) {
			container = 4;
		} else if (opcode == 1 && !u && size == 0) {
			container = 2;
		} else {
			return false;
		}
		unsigned es = 1u << size, len = q ? 16 : 8;
		ce_vec_t r = { .d = { 0, 0 } }, *n = &c->v[rn];
		for (unsigned k = 0; k < len; k++) {
			unsigned base = k & ~(container - 1), off = k & (container - 1);
			r.b[k] = n->b[base + (container / es - 1 - off / es) * es + off % es];
		}
		c->v[rd] = r;
		goto done;
	}
	if ((i & 0x9fe08400) == 0x0e000400) {                   /* DUP, INS, UMOV (copy) */
		unsigned q = (i >> 30) & 1, op = (i >> 29) & 1, imm5 = (i >> 16) & 31, imm4 = (i >> 11) & 15;
		if ((imm5 & 15) == 0) {
			return false;
		}
		unsigned size = (unsigned)__builtin_ctz(imm5), esize = 8u << size, index = imm5 >> (size + 1);
		ce_vec_t r;
		if (op == 1) {                                       /* INS (element) */
			if (!q) {
				return false;
			}
			r = c->v[rd];
			ce_set_lane(&r, esize, index, ce_lane(&c->v[rn], esize, imm4 >> size));
			c->v[rd] = r;
			goto done;
		}
		switch (imm4) {
		case 0:                                              /* DUP (element) */
		case 1: {                                            /* DUP (general) */
			if (size == 3 && !q) {
				return false;
			}
			uint64_t x = imm4 ? ce_x(c, rn) : ce_lane(&c->v[rn], esize, index);
			for (unsigned k = 0; k < 128 / esize; k++) {
				ce_set_lane(&r, esize, k, x);
			}
			if (!q) {
				r.d[1] = 0;
			}
			c->v[rd] = r;
			goto done;
		}
		case 3:                                              /* INS (general) */
			if (!q) {
				return false;
			}
			r = c->v[rd];
			ce_set_lane(&r, esize, index, ce_x(c, rn));
			c->v[rd] = r;
			goto done;
		case 7:                                              /* UMOV */
			if (q != (size == 3)) {
				return false;
			}
			ce_set_x(c, rd, ce_lane(&c->v[rn], esize, index), q);
			goto done;
		default:
			return false;
		}
	}
	switch (i & 0xfffffc00) {                               /* FMOV (general) */
	case 0x9e660000: ce_set_x(c, rd, c->v[rn].d[0], true); goto done;                  /* Xd, Dn */
	case 0x1e260000: ce_set_x(c, rd, c->v[rn].w[0], false); goto done;                 /* Wd, Sn */
	case 0x9eae0000: ce_set_x(c, rd, c->v[rn].d[1], true); goto done;                  /* Xd, Vn.D[1] */
	case 0x9e670000: c->v[rd] = (ce_vec_t){ .d = { ce_x(c, rn), 0 } }; goto done;      /* Dd, Xn */
	case 0x1e270000: c->v[rd] = (ce_vec_t){ .d = { (uint32_t)ce_x(c, rn), 0 } }; goto done; /* Sd, Wn */
	case 0x9eaf0000: c->v[rd].d[1] = ce_x(c, rn); goto done;                           /* Vd.D[1], Xn */
	default:
		break;
	}
	if (bcm2711_simd_emulate(i, c->v)) {
		goto done;
	}
	return false;
done:
	c->pc = next;
	return true;
}

#ifdef KERNEL
#include <arm64/bcm2711_crypto_fast.h>
#else
#include "bcm2711_crypto_fast.h"
#endif

/* AESE then AESMC of the same register (or AESD then AESIMC), as corecrypto always has them: both at once */
static inline bool
ce_aes_pair(ce_cpu_t *c, uint32_t i, uint32_t next)
{
	const uint32_t rd = i & 31;

	if ((i & 0xffffec00) != 0x4e284800 || next != (0x4e286800 | (i & 0x1000) | rd << 5 | rd)) {
		return false;
	}
	ce_aes_round_mix(&c->v[rd], &c->v[(i >> 5) & 31], (i >> 12) & 1);
	c->pc += 8;
	return true;
}

/*
 * Run from c->pc for at most limit instructions, and what bcm2711_crypto_fast.h does at once besides (at most 64 KB
 * of data). Returns how many ran; c is where the thread is to go on.
 * Instructions are read 32 at a time, never across a 4 KiB boundary (the next page may not be mapped).
 */
static unsigned
ce_run(ce_cpu_t *c, unsigned limit, ce_load_t ld, ce_store_t st)
{
	uint32_t code[32];
	uint64_t base = 0, have = 0;
	unsigned n = 0, fast = 0, bytes = c->plain ? 0 : 64 * 1024;

	while (n < limit) {
		if (c->pc < base || c->pc - base >= have) {
			uint64_t want = 4096 - (c->pc & 4095);
			if (want > sizeof(code)) {
				want = sizeof(code);
			}
			if ((c->pc & 3) != 0 || ld(c->pc, code, want) != 0) {
				break;
			}
			base = c->pc;
			have = want;
		}
		const uint32_t *i = &code[(c->pc - base) / 4];
		if (!c->plain) {
			if (c->pc + 4 - base < have && ce_aes_pair(c, i[0], i[1])) {
				n += 2;
				continue;
			}
			switch (i[0]) {
			case 0x6e201ec0: case 0x3dc01c07: case 0x4cdf2840: case 0x3dc00040: case 0x4cdfa824: /* ce_loops[].first */
				fast += ce_fast(c, i[0], &bytes, ld, st);
				if (bytes < 128) {
					return n + fast;        /* (other threads may want the processor) */
				}
				break;
			}
		}
		if (!ce_step(c, i[0], ld, st)) {
			break;
		}
		n++;
	}
	return n + fast;
}

#endif /* BCM2711_CRYPTO_EMU_H */
