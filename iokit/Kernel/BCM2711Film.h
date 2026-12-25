/*
 * Films on the Raspberry Pi 4's display controller (the HVS of the BCM2711): a film's frame as a plane of its own, whose
 * colours the HVS converts and which it scales, under the window server's frame, which it lays over it by its alpha.
 *
 * What is here has nothing of the kernel in it: the words of a display list, and the frames' pixels put into the layouts
 * the HVS reads (tools/hvsfilm/test.c checks both on the Mac; patches/qemu-pi4-hvs.patch shows them from the words alone).
 * What the words mean is known from Linux's driver for the same hardware (drivers/gpu/drm/vc4: vc4_regs.h, vc4_plane.c).
 */
#ifndef _IOKIT_BCM2711FILM_H
#define _IOKIT_BCM2711FILM_H

#include <stdint.h>
#include <stddef.h>
#include <arm_neon.h>

/* A film's frame in memory the HVS reaches, and where on the screen it goes */
struct hvs_film {
	bool            ten;            /* 10 bits, in columns (below); else 8 bits, rows of luma and rows of Cb Cr pairs */
	bool            columns;        /* ...or 8 bits in columns too, of 128 pixels: as the Pi 4's decoder leaves them */
	uint32_t        luma, chroma;   /* bus addresses */
	uint32_t        pitch;          /* in rows: bytes a row; in columns: rows a column is high, luma's and chroma's */
	uint32_t        width, height;  /* of the picture, in luma's pixels: even */
	uint32_t        x, y, w, h;     /* on the screen */
	unsigned        matrix;         /* 0: BT.601, 1: BT.709, 2: BT.2020 */
	bool            full;           /* full range, not 16 to 235 */
};

#define HVS_LIST_WORDS          64              /* room for the longest list made here (2 planes and the end: 30 + 17 + 1, or so) */
#define HVS_LINE_WORDS          61440           /* of the scaler's line memory */
#define HVS_KERNEL_WORDS        11
#define HVS_CONTEXT             0xc0c0c0c0u     /* a word the HVS writes itself: until it has, it reads as this */
#define HVS_END                 0x80000000u

/* 10 bits: three samples to a word, 32 words to a row of a column: 96 pixels of luma, or 48 pairs of Cb and Cr */
#define HVS_COLUMN_BYTES        128u
#define HVS_COLUMN_PIXELS       96u

/*
 * The scaler's filter: four taps, eight phases, 32 coefficients of 256ths of the Mitchell-Netravali cubic (B = C = 1/3),
 * the filter's right half after its left: 9 bits each, three to a word, the second half's words the first's backwards.
 */
static inline void
hvs_film_kernel(uint32_t words[HVS_KERNEL_WORDS])
{
	static const int16_t left[18] = { 0, -2, -6, -8, -10, -8, -3, 2, 18, 50, 82, 119, 155, 187, 213, 227, 227, 0 };

	for (unsigned i = 0; i < 6; i++) {
		words[i] = (uint32_t) (left[3 * i] & 0x1ff) | (uint32_t) (left[3 * i + 1] & 0x1ff) << 9 |
		    (uint32_t) (left[3 * i + 2] & 0x1ff) << 18;
		words[HVS_KERNEL_WORDS - 1 - i] = words[i];
	}
}

enum hvs_scaling { HVS_SCALE_NONE, HVS_SCALE_FILTER, HVS_SCALE_AREA };

/* How FROM pixels become TO: not at all, by the filter (up, and down to two thirds), or by averaging what falls together */
static inline enum hvs_scaling
hvs_scaling_of(uint32_t from, uint32_t to)
{
	return from == to ? HVS_SCALE_NONE : 3 * to >= 2 * from ? HVS_SCALE_FILTER : HVS_SCALE_AREA;
}

/* A channel's scaling in both directions, as the control word names it */
static inline uint32_t
hvs_scaling_field(enum hvs_scaling x, enum hvs_scaling y)
{
	static const uint8_t field[3][3] = {
		/* y:          none filter area */
		/* x none   */ { 0, 5, 6 },
		/* x filter */ { 4, 0, 2 },
		/* x area   */ { 7, 1, 3 },
	};

	return field[x][y];
}

/*
 * The filter's step and where it begins, FROM (16.16 pixels) onto TO: half a pixel before the first; a quarter for chroma's
 * columns (LEFT), whose samples lie on the left one of the two pixels they are for, but between the two lines.
 */
static inline uint32_t
hvs_filter_word(uint32_t from, uint32_t to, bool chroma, bool left)
{
	uint32_t step = from / to;
	int32_t phase;

	if (!chroma) {
		step &= ~1u;            /* (so that it is twice chroma's, whatever was cut off that) */
	}
	phase = (left ? -16 : -32) + (((int32_t) (from - to * step) >> 10) >> 1);
	phase = phase > 63 ? 63 : phase;
	return 1u << 30 /* the taps always sum to one */ | (step & 0x1ffff) << 8 | ((uint32_t) phase & 0x7f);
}

/* One channel's scaling words */
static inline unsigned
hvs_scaling_words(uint32_t * out, uint32_t fromX, uint32_t toX, enum hvs_scaling x, uint32_t fromY, uint32_t toY, enum hvs_scaling y,
    bool chroma)
{
	unsigned n = 0;

	if (x == HVS_SCALE_FILTER) {
		out[n++] = hvs_filter_word(fromX, toX, chroma, chroma);
	}
	if (y == HVS_SCALE_FILTER) {
		out[n++] = hvs_filter_word(fromY, toY, chroma, false);
		out[n++] = HVS_CONTEXT;
	}
	if (x == HVS_SCALE_AREA) {
		out[n++] = (fromX / toX & 0x1fffff) << 8;
		out[n++] = ~0u / (fromX / toX) & 0xffff;
	}
	if (y == HVS_SCALE_AREA) {
		out[n++] = (fromY / toY & 0x1fffff) << 8;
		out[n++] = ~0u / (fromY / toY) & 0xffff;
		out[n++] = HVS_CONTEXT;
	}
	return n;
}

/* The film's plane. KERNEL: the word of the list memory the filter is at. LINES: where in the scaler's line memory. Its words. */
static inline unsigned
hvs_film_plane(uint32_t * out, const struct hvs_film * f, uint32_t kernel, uint32_t lines)
{
	/* the words of the conversion to RGB: for 16 to 235 and for full range, BT.601, 709 and 2020 */
	static const uint32_t colours[2][3][3] = {
		{ { 0x00f00000, 0xe73304a8, 0x00066604 }, { 0x00f00000, 0xf27784a8, 0x00072e1d }, { 0x00f00000, 0xf43594a8, 0x0006b624 } },
		{ { 0x00000000, 0xea349400, 0x00059dc6 }, { 0x00000000, 0xf4388400, 0x00064ddb }, { 0x00000000, 0xf5b6d400, 0x0005e5e2 } },
	};
	const enum hvs_scaling lx = hvs_scaling_of(f->width, f->w), ly = hvs_scaling_of(f->height, f->h);
	enum hvs_scaling cx = hvs_scaling_of(f->width / 2, f->w), cy = hvs_scaling_of(f->height / 2, f->h);
	unsigned n = 0;

	/* (chroma always goes through the scaler, also where it has the screen's size already) */
	cx = cx == HVS_SCALE_NONE ? HVS_SCALE_FILTER : cx;
	cy = cy == HVS_SCALE_NONE ? HVS_SCALE_FILTER : cy;
	n = 1;
	out[n++] = f->y << 16 | f->x;
	out[n++] = 1u << 30 /* a fixed alpha */ | 0xfffu << 4;
	if (lx != HVS_SCALE_NONE || ly != HVS_SCALE_NONE) {
		out[n++] = f->h << 16 | f->w;
	}
	out[n++] = f->height << 16 | f->width;
	out[n++] = HVS_CONTEXT;
	out[n++] = f->luma;
	out[n++] = f->chroma;
	out[n++] = HVS_CONTEXT;
	out[n++] = HVS_CONTEXT;
	out[n++] = f->pitch;
	out[n++] = f->pitch;
	for (unsigned i = 0; i < 3; i++) {
		out[n++] = colours[f->full][f->matrix < 3 ? f->matrix : 1][i];
	}
	out[n++] = lines;
	/* the scaler's channel 0 is chroma's, channel 1 luma's */
	n += hvs_scaling_words(out + n, (f->width / 2) << 16, f->w, cx, (f->height / 2) << 16, f->h, cy, true);
	n += hvs_scaling_words(out + n, f->width << 16, f->w, lx, f->height << 16, f->h, ly, false);
	if (cx == HVS_SCALE_FILTER || cy == HVS_SCALE_FILTER || lx == HVS_SCALE_FILTER || ly == HVS_SCALE_FILTER) {
		for (unsigned i = 0; i < 4; i++) {
			out[n++] = kernel;
		}
	}
	out[0] = 1u << 30 /* a plane */ | n << 24 | (f->ten || f->columns ? 2u << 20 /* columns of 128 bytes */ : 0) |
	    (lx == HVS_SCALE_NONE && ly == HVS_SCALE_NONE ? 1u << 15 : 0) | 3u << 11 | hvs_scaling_field(lx, ly) << 8 |
	    hvs_scaling_field(cx, cy) << 5 | (f->ten ? 17u : f->columns ? 12u : 9u);
	return n;
}

/* The words of the scaler's line memory (HVS_LINE_WORDS of them, each four pixels) that a plane ACROSS pixels wide takes */
static inline uint32_t
hvs_lines_of(uint32_t across)
{
	return ((across * 16 + 127) & ~127u) / 4;
}

static inline uint32_t
hvs_film_lines(const struct hvs_film * f)
{
	return hvs_lines_of(hvs_scaling_of(f->width, f->w) == HVS_SCALE_AREA ? f->w : f->width);
}

/* Where on the screen the window server's frame goes, whole */
struct hvs_place {
	uint32_t        x, y, w, h;
};

/*
 * The window server's frame (B G R A in memory, colours multiplied by their alpha), over what is under it; made larger by
 * the filter if its place is (a frame of 1080p on a screen of 4K). KERNEL, LINES: as the film's.
 */
static inline unsigned
hvs_frame_plane(uint32_t * out, uint32_t address, uint32_t pitch, uint32_t width, uint32_t height, const struct hvs_place * p,
    uint32_t kernel, uint32_t lines)
{
	enum hvs_scaling x = hvs_scaling_of(width, p->w), y = hvs_scaling_of(height, p->h);
	const bool scaled = x != HVS_SCALE_NONE || y != HVS_SCALE_NONE;
	unsigned n = 1;

	out[n++] = p->y << 16 | p->x;
	out[n++] = 1u << 29 /* premultiplied, by each pixel's alpha */ | 0xfffu << 4;
	if (scaled) {
		out[n++] = p->h << 16 | p->w;
	}
	out[n++] = height << 16 | width;
	out[n++] = HVS_CONTEXT;
	out[n++] = address;
	out[n++] = HVS_CONTEXT;
	out[n++] = pitch;
	if (scaled) {
		if (y != HVS_SCALE_NONE) {
			out[n++] = lines;
		}
		n += hvs_scaling_words(out + n, width << 16, p->w, x, height << 16, p->h, y, false);
		if (x == HVS_SCALE_FILTER || y == HVS_SCALE_FILTER) {
			for (unsigned i = 0; i < 4; i++) {
				out[n++] = kernel;
			}
		}
	}
	/* (a plane of one part names its scaling for both of the scaler's channels) */
	out[0] = 1u << 30 | n << 24 | (scaled ? hvs_scaling_field(x, y) << 8 | hvs_scaling_field(x, y) << 5 : 1u << 15) | 2u << 13 | 3u << 11 | 7u;
	return n;
}

/* A film's place on a screen of which PANEL pixels, those the window server knows, are shown at P */
static inline void
hvs_film_place(struct hvs_film * f, uint32_t panelWidth, uint32_t panelHeight, const struct hvs_place * p)
{
	const uint32_t right = (f->x + f->w) * p->w / panelWidth, bottom = (f->y + f->h) * p->h / panelHeight;

	f->x = f->x * p->w / panelWidth;
	f->y = f->y * p->h / panelHeight;
	f->w = right - f->x;
	f->h = bottom - f->y;
	f->x += p->x;
	f->y += p->y;
}

/* A row of N 8-bit samples (pairs of Cb and Cr count two) */
static inline void
hvs_copy_row(uint8_t * to, const uint8_t * from, uint32_t n)
{
	uint32_t i = 0;

	for (; i + 64 <= n; i += 64) {
		vst1q_u8_x4(to + i, vld1q_u8_x4(from + i));
	}
	for (; i < n; i++) {
		to[i] = from[i];
	}
}

/* Every two samples of two rows averaged to one: half the size each way. N: samples made. PAIRS: of Cb Cr. */
static inline void
hvs_halve_row(uint8_t * to, const uint8_t * a, const uint8_t * b, uint32_t n, bool pairs)
{
	uint32_t i = 0;

	if (!pairs) {
		for (; i + 16 <= n; i += 16) {
			const uint8x16x2_t p = vld2q_u8(a + 2 * i), q = vld2q_u8(b + 2 * i);

			vst1q_u8(to + i, vrhaddq_u8(vhaddq_u8(p.val[0], p.val[1]), vhaddq_u8(q.val[0], q.val[1])));
		}
		for (; i < n; i++) {
			to[i] = (uint8_t) ((a[2 * i] + a[2 * i + 1] + b[2 * i] + b[2 * i + 1] + 1) / 4);
		}
	} else {
		for (; i + 16 <= n; i += 16) {
			const uint16x8x2_t p = vld2q_u16((const uint16_t *) (const void *) (a + 2 * i));
			const uint16x8x2_t q = vld2q_u16((const uint16_t *) (const void *) (b + 2 * i));

			vst1q_u8(to + i, vrhaddq_u8(vhaddq_u8(vreinterpretq_u8_u16(p.val[0]), vreinterpretq_u8_u16(p.val[1])),
			    vhaddq_u8(vreinterpretq_u8_u16(q.val[0]), vreinterpretq_u8_u16(q.val[1]))));
		}
		for (; i < n; i++) {
			const uint32_t at = 2 * (i & ~1u) + (i & 1);

			to[i] = (uint8_t) ((a[at] + a[at + 2] + b[at] + b[at + 2] + 1) / 4);
		}
	}
}

/* ...the same of 10-bit samples (in the high bits of 16), to 8 bits: a frame that is made smaller is shown at 8 */
static inline void
hvs_halve_row_ten(uint8_t * to, const uint16_t * a, const uint16_t * b, uint32_t n, bool pairs)
{
	uint32_t i = 0;

	if (!pairs) {
		for (; i + 8 <= n; i += 8) {
			const uint16x8x2_t p = vld2q_u16(a + 2 * i), q = vld2q_u16(b + 2 * i);

			vst1_u8(to + i, vqrshrn_n_u16(vhaddq_u16(vhaddq_u16(p.val[0], p.val[1]), vhaddq_u16(q.val[0], q.val[1])), 8));
		}
	} else {
		for (; i + 8 <= n; i += 8) {
			const uint32x4x2_t p = vld2q_u32((const uint32_t *) (const void *) (a + 2 * i));
			const uint32x4x2_t q = vld2q_u32((const uint32_t *) (const void *) (b + 2 * i));

			vst1_u8(to + i, vqrshrn_n_u16(vhaddq_u16(vhaddq_u16(vreinterpretq_u16_u32(p.val[0]), vreinterpretq_u16_u32(p.val[1])),
			    vhaddq_u16(vreinterpretq_u16_u32(q.val[0]), vreinterpretq_u16_u32(q.val[1]))), 8));
		}
	}
	for (; i < n; i++) {
		const uint32_t at = pairs ? 2 * (i & ~1u) + (i & 1) : 2 * i, next = pairs ? 2 : 1;
		const uint32_t sum = ((uint32_t) a[at] + a[at + next] + b[at] + b[at + next]) / 4 + 128;

		to[i] = (uint8_t) (sum >> 8 > 255 ? 255 : sum >> 8);
	}
}

/*
 * A row of N 10-bit samples (in the high bits of 16; pairs of Cb and Cr count two) into the columns the HVS reads: row Y
 * of columns ROWS high, from the first column at TO. Each column's 96 samples are 32 words of three, the first lowest.
 */
static inline void
hvs_pack_row(uint8_t * to, const uint16_t * from, uint32_t n, uint32_t y, uint32_t rows)
{
	const uint16x8_t high = vdupq_n_u16(0xffc0);
	uint8_t * out = to + (size_t) y * HVS_COLUMN_BYTES;

	for (; n >= HVS_COLUMN_PIXELS; n -= HVS_COLUMN_PIXELS, from += HVS_COLUMN_PIXELS, out += (size_t) rows * HVS_COLUMN_BYTES) {
		for (unsigned i = 0; i < 4; i++) {
			const uint16x8x3_t s = vld3q_u16(from + 24 * i);
			const uint16x8_t second = vandq_u16(s.val[1], high), third = vandq_u16(s.val[2], high);
			const uint16x8x2_t words = { {
				vorrq_u16(vshrq_n_u16(s.val[0], 6), vshlq_n_u16(second, 4)),
				vorrq_u16(vshrq_n_u16(second, 12), vshrq_n_u16(third, 2)),
			} };

			vst2q_u16((uint16_t *) (void *) (out + 32 * i), words);
		}
	}
	if (n != 0) {
		uint32_t * words = (uint32_t *) (void *) out;

		/* (the last column's rest: the picture's last samples again) */
		for (uint32_t i = 0; i < HVS_COLUMN_PIXELS; i += 3) {
			uint32_t word = 0;

			for (uint32_t k = 0; k < 3; k++) {
				const uint32_t at = i + k < n ? i + k : n - 2 + ((i + k) & 1);

				word |= (uint32_t) (from[at] >> 6) << (10 * k);
			}
			words[i / 3] = word;
		}
	}
}

#endif /* _IOKIT_BCM2711FILM_H */
