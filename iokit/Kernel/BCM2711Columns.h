/*
 * The Pi 4's HEVC decoder's pictures are columns 128 bytes wide, each in one piece from top to bottom: 128 pixels of 8 bits, or 96 of 10,
 * three in a word. What programs want is lines: this copies a plane, or the part of it that is shown. (Chroma is Cb and Cr
 * in turns in both, so it is a plane with the same number of bytes in half as many lines.)
 * Nothing of the kernel is in it: tools/hevc tests it on the Mac, and userland/hevc uses it for its self-test.
 */
#ifndef _IOKIT_BCM2711COLUMNS_H
#define _IOKIT_BCM2711COLUMNS_H
#include <arm_neon.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* 128 bytes, or 96 pixels as 16-bit words with the pixel in their upper bits */
static inline void
column_line(uint8_t * to, const uint8_t * from, unsigned bits)
{
	if (bits == 8) {
		vst1q_u8_x4(to, vld1q_u8_x4(from));
		vst1q_u8_x4(to + 64, vld1q_u8_x4(from + 64));
		return;
	}
	const uint16x8_t mask = vdupq_n_u16(0xffc0);

	for (unsigned i = 0; i < 4; i++) {
		const uint32x4x2_t w = vld1q_u32_x2((const uint32_t *) (const void *) (from + 32 * i));
		const uint16x8_t low = vuzp1q_u16(vreinterpretq_u16_u32(w.val[0]), vreinterpretq_u16_u32(w.val[1]));
		uint16x8x3_t v;

		v.val[0] = vshlq_n_u16(low, 6);
		v.val[1] = vandq_u16(vshrn_high_n_u32(vshrn_n_u32(w.val[0], 4), w.val[1], 4), mask);
		v.val[2] = vandq_u16(vshrn_high_n_u32(vshrn_n_u32(w.val[0], 14), w.val[1], 14), mask);
		vst3q_u16((uint16_t *) (void *) (to + 48 * i), v);
	}
}

/* WIDTH samples of HEIGHT lines, from sample LEFT on, of a plane whose columns are COLUMN bytes apart */
static inline void
columns_copy(uint8_t * to, size_t stride, const uint8_t * from, size_t column, unsigned bits, uint32_t left, uint32_t width, uint32_t height)
{
	const uint32_t across = bits == 8 ? 128 : 96, bytes = bits == 8 ? 1 : 2, end = left + width;

	for (uint32_t x = left; x < end;) {
		const uint32_t in = x % across, n = across - in < end - x ? across - in : end - x;
		const uint8_t * line = from + x / across * column;
		uint8_t * out = to + (size_t) (x - left) * bytes, some[192];

		for (uint32_t y = 0; y < height; y++, line += 128, out += stride) {
			if (n == across) {
				column_line(out, line, bits);
			} else {
				column_line(some, line, bits);
				memcpy(out, some + in * bytes, (size_t) n * bytes);
			}
		}
		x += n;
	}
}
#endif
