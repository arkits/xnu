/*
 * What a TV says of itself (its EDID: 128 bytes, and further blocks of 128), as far as it matters here: its name, the
 * picture it would like best, and whether it takes 4K, how often a second. Nothing of the kernel is in it (tools/hvsfilm
 * checks it on the Mac).
 */
#ifndef _IOKIT_BCM2711SCREEN_H
#define _IOKIT_BCM2711SCREEN_H

#include <stdint.h>
#include <string.h>

struct screen_about {
	char            name[14];
	uint32_t        width, height, hz;      /* what it would like best; 0: it does not say */
	uint32_t        uhd;                    /* 3840x2160: how often a second at most, 0 if not at all */
	uint32_t        mhz;                    /* the fastest signal it takes, as far as it says */
	bool            half;                   /* 4K at 50 or 60 Hz only with colours of half the size (4:2:0), which nothing here makes */
	bool            hdr;                    /* BT.2100's curves (PQ or HLG) */
};

/* A block is whole if its bytes add up to a multiple of 256 */
static inline bool
screen_block_ok(const uint8_t * b)
{
	uint8_t sum = 0;

	for (unsigned i = 0; i < 128; i++) {
		sum = (uint8_t) (sum + b[i]);
	}
	return sum == 0;
}

/* The first block. How many follow it, or -1: it is none */
static inline int
screen_first(struct screen_about * a, const uint8_t * b)
{
	static const uint8_t begin[8] = { 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0 };

	memset(a, 0, sizeof(*a));
	if (memcmp(b, begin, sizeof(begin)) != 0 || !screen_block_ok(b)) {
		return -1;
	}
	for (unsigned i = 54; i < 126; i += 18) {
		const uint8_t * d = b + i;
		const uint32_t clock = (d[0] | (uint32_t) d[1] << 8) * 10000;

		if (clock != 0 && a->width == 0) {
			const uint32_t w = d[2] | (d[4] & 0xf0u) << 4, h = d[5] | (d[7] & 0xf0u) << 4;
			const uint32_t all = (w + (d[3] | (d[4] & 0xfu) << 8)) * (h + (d[6] | (d[7] & 0xfu) << 8));

			a->width = w;
			a->height = h;
			a->hz = all != 0 ? (clock + all / 2) / all : 0;
			if (w == 3840 && h == 2160) {
				a->uhd = a->hz;
			}
		} else if (clock == 0 && d[3] == 0xfc) {
			for (unsigned k = 0; k < 13 && d[5 + k] != '\n'; k++) {
				a->name[k] = d[5 + k] >= ' ' && d[5 + k] < 0x7f ? (char) d[5 + k] : '?';
			}
		}
	}
	return b[126];
}

/* One of the others: those of CTA-861 (its first byte 2) have what a TV can do */
static inline void
screen_more(struct screen_about * a, const uint8_t * b)
{
	unsigned end = b[2];

	if (b[0] != 2 || !screen_block_ok(b)) {
		return;
	}
	end = end > 127 ? 127 : end;
	for (unsigned i = 4; i < end;) {
		const unsigned kind = b[i] >> 5, n = b[i] & 31;
		const uint8_t * d = b + i + 1;

		i += 1 + n;
		if (i > end) {
			break;
		}
		if (kind == 2) {                                /* pictures by number: 93 to 97 are 3840x2160 at 24, 25, 30, 50, 60 Hz */
			for (unsigned k = 0; k < n; k++) {
				static const uint8_t hz[] = { 24, 25, 30, 50, 60 };
				const unsigned vic = d[k] > 192 ? d[k] : d[k] & 127;

				if (vic >= 93 && vic <= 97 && hz[vic - 93] > a->uhd) {
					a->uhd = hz[vic - 93];
				}
			}
		} else if (kind == 3 && n >= 7 && d[0] == 0x03 && d[1] == 0x0c && d[2] == 0x00) {
			a->mhz = d[6] * 5u > a->mhz ? d[6] * 5u : a->mhz;       /* HDMI 1.4's part */
		} else if (kind == 3 && n >= 5 && d[0] == 0xd8 && d[1] == 0x5d && d[2] == 0xc4) {
			a->mhz = d[4] * 5u > a->mhz ? d[4] * 5u : a->mhz;       /* HDMI 2.0's */
		} else if (kind == 7 && n >= 2 && d[0] == 14) {
			for (unsigned k = 1; k < n; k++) {
				a->half |= (d[k] & 127) == 96 || (d[k] & 127) == 97;
			}
		} else if (kind == 7 && n >= 2 && d[0] == 6) {
			a->hdr = (d[1] & 0xc) != 0;
		}
	}
}

/* Whether 3840x2160 60 times a second gets there: a signal of 594 MHz */
static inline bool
screen_takes_4k60(const struct screen_about * a)
{
	return a->uhd >= 60 && a->mhz >= 594;
}

#endif /* _IOKIT_BCM2711SCREEN_H */
