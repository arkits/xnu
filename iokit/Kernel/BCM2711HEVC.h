/*
 * The Pi 4's HEVC decoder: what programs ask of the kernel (MiniHEVC.cpp), and the parts of the answer that are only
 * arithmetic, so that they are tested on the Mac too (tools/hevc in rpi-xnu). The program, a decoder plug-in, makes the
 * hardware's list of register writes; the kernel owns all the memory the hardware touches, and lets only what stays inside
 * that memory into the list.
 */
#ifndef BCM2711_HEVC_H
#define BCM2711_HEVC_H
#include <stdint.h>
#include <stdbool.h>

enum {
	kHEVCAbout,                     /* struct tvpi_hevc_about */
	kHEVCConfigure,                 /* struct tvpi_hevc_configure: memory for pictures of a size */
	kHEVCDecode,                    /* struct tvpi_hevc_decode: one picture, and back when it is there */
	kHEVCShow,                      /* struct tvpi_hevc_show: a frame as an IOSurface's contents */

	/* IOConnectMapMemory64() types: frame N's pixels are type N */
	kHEVCStream = 100,              /* the packets */
	kHEVCCommands,                  /* struct tvpi_hevc_command */

	HEVC_MOST_FRAMES = 17,
	HEVC_NONE = 0xff,
	HEVC_MOST_COMMANDS = 1 << 19,
};

struct tvpi_hevc_about { uint32_t version, hz; };

struct tvpi_hevc_configure {
	uint32_t width, height, bits, frames, stream;   /* in; STREAM: bytes for a packet */
	uint32_t commands;                              /* in: how many the list may have */
	uint32_t rows, column, frame;                   /* out: luma's rows in a column of 128 bytes; a column's bytes; a frame's */
};

struct tvpi_hevc_decode {
	uint32_t stream, commands;                      /* bytes and commands, both from their memory's start */
	uint32_t config, poc;
	uint8_t references[16];
	uint8_t frame, collocated, motion, reserved;
	uint32_t us[2], status;                         /* out: both phases' time; H_STATUS where the list stopped */
	uint32_t done;                                  /* out: of the list */
};

/*
 * What is shown of frame FRAME, from pixel LEFT, TOP on, is what IOSurface SURFACE has now: without a copy as long as nobody
 * reads the surface's own memory. The frame's number is free for the next picture at once: it gets other memory then. The
 * program must not read frames it has mapped any more.
 */
struct tvpi_hevc_show {
	uint32_t frame, surface, left, top, width, height;
	uint32_t copied;                                /* out: 1: it was copied at once */
	uint32_t reserved;
};

struct tvpi_hevc_command { uint32_t address, data; };

/* A picture's memory: columns of 128 bytes (128 pixels of 8 bits, or 96 of 10, three a word), in each luma, then chroma */
struct hevc_layout {
	uint32_t width, height, bits;
	uint32_t rows, column, frame;           /* as above */
	uint32_t motion_stride, motion;         /* bytes */
	uint32_t blocks;                        /* rows of coding tree blocks: by the job's block size */
};

static inline bool
hevc_layout_of(struct hevc_layout * l, uint32_t width, uint32_t height, uint32_t bits)
{
	const uint32_t across = bits == 8 ? 128 : 96;

	if ((bits != 8 && bits != 10) || width < 16 || height < 16 || width > 4096 || height > 4096 || width % 8 || height % 8) {
		return false;
	}
	l->width = width;
	l->height = height;
	l->bits = bits;
	l->rows = (height + 15) & ~15u;
	l->column = (l->rows + l->rows / 2) * 128;
	l->frame = (width + across - 1) / across * l->column;
	l->motion_stride = (width + 63) & ~63u;
	l->motion = l->motion_stride * (((height + 63) & ~63u) >> 4);
	return true;
}

/* Everything of one picture, by address. PU and COEFF are what phase 1 leaves for phase 2 */
struct hevc_run {
	uint64_t commands, stream, pu, coeff, motion, collocated, frame, references[16];
	uint32_t count, pu_bytes, coeff_bytes, config, poc;
	const struct hevc_layout * layout;
};

/*
 * The program's list, checked and copied: only registers that describe the stream, and its bytes only out of the STREAM
 * (its BYTES at address AT). False: something else is in it, at *WHERE.
 */
static inline bool
hevc_commands(struct tvpi_hevc_command * to, const volatile struct tvpi_hevc_command * from, uint32_t count, uint64_t at, uint32_t bytes,
    uint32_t * where)
{
	uint32_t begin = 0;

	for (uint32_t i = 0; i < count; i++) {
		const uint32_t address = from[i].address;
		uint32_t data = from[i].data;

		*where = i;
		if (address & 3) {
			return false;
		}
		switch (address) {
		case 0x00: case 0x04: case 0x08: case 0x0c:     /* the sets, the slice */
		case 0x10: case 0x14: case 0x18: case 0x1c:     /* tiles, where the slice began, the mode */
		case 0x30: case 0x34: case 0x38:                /* QP; go; wait */
		case 0x60: case 0x64: case 0x68:                /* the slice's messages, the tile's end, contexts kept */
			break;
		case 0x40:                                      /* the bytes: in 64s from the stream's beginning */
			if (data >= bytes / 64 + 1) {
				return false;
			}
			begin = data * 64;
			data += (uint32_t) (at >> 6);
			break;
		case 0x44:
			if (data > bytes || begin + (uint64_t) data > (uint64_t) bytes) {
				return false;
			}
			break;
		case 0x48:
			if (data & ~0xffu) {
				return false;
			}
			break;
		default:
			if (!(address >= 0x1000 && address < 0x1000 + 156) && !(address >= 0x2000 && address < 0x2000 + 4064) &&
			    !(address >= 0x4000 && address < 0x4000 + 4 * 259)) {
				return false;
			}
			break;
		}
		to[i].address = address;
		to[i].data = data;
	}
	return true;
}

/* A size for phase 1's results, at least X: powers of two, and halfway between two */
static inline uint32_t
hevc_room(uint32_t x)
{
	uint32_t n = 1 << 12;

	while (n < x) {
		n = n & (n - 1) ? (n / 3) * 4 : n / 2 * 3;
	}
	return n;
}

/* Phase 1 for R, by WRITE(where, register, value): the last one starts it */
static inline void
hevc_begin_phase1(const struct hevc_run * r, void (*write)(void *, uint32_t, uint32_t), void * where)
{
	const uint32_t side = r->config >> 10 & 7, blocks = (r->layout->height + (1u << side) - 1) >> side;

	write(where, 0x50, (uint32_t) (r->pu >> 6));
	write(where, 0x54, r->pu_bytes / blocks / 64);
	write(where, 0x58, (uint32_t) (r->coeff >> 6));
	write(where, 0x5c, r->coeff_bytes / blocks / 64);
	write(where, 0x70, r->count);
	write(where, 0x6c, (uint32_t) (r->commands >> 6));
}

/* And phase 2 */
static inline void
hevc_begin_phase2(const struct hevc_run * r, void (*write)(void *, uint32_t, uint32_t), void * where)
{
	const struct hevc_layout * l = r->layout;
	const uint32_t side = r->config >> 10 & 7, blocks = (l->height + (1u << side) - 1) >> side;
	const uint32_t chroma = l->rows * 128;

	write(where, 0x8000, (uint32_t) (r->pu >> 6));
	write(where, 0x8004, r->pu_bytes / blocks / 64);
	write(where, 0x8008, (uint32_t) (r->coeff >> 6));
	write(where, 0x800c, r->coeff_bytes / blocks / 64);
	write(where, 0x8018, (uint32_t) (r->frame >> 6));
	write(where, 0x8020, (uint32_t) ((r->frame + chroma) >> 6));
	write(where, 0x801c, l->column / 64);
	write(where, 0x8024, l->column / 64);
	for (uint32_t i = 0; i < 16; i++) {
		write(where, 0x9000 + 16 * i, (uint32_t) (r->references[i] >> 6));
		write(where, 0x9004 + 16 * i, l->column / 64);
		write(where, 0x9008 + 16 * i, (uint32_t) ((r->references[i] + chroma) >> 6));
		write(where, 0x900c + 16 * i, l->column / 64);
	}
	write(where, 0x8014, r->config);
	write(where, 0x802c, l->height << 16 | l->width);
	write(where, 0x8040, r->poc);
	write(where, 0x803c, l->motion_stride / 64);
	write(where, 0x8034, l->motion_stride / 64);
	write(where, 0x8030, (uint32_t) (r->motion >> 6));
	write(where, 0x8038, (uint32_t) (r->collocated >> 6));
	write(where, 0x8010, blocks);
}

/* Whether a job's numbers are ones the memory was made for */
static inline bool
hevc_job_ok(const struct tvpi_hevc_decode * d, const struct hevc_layout * l, uint32_t frames, uint32_t stream, uint32_t commands)
{
	const uint32_t side = d->config >> 10 & 7;

	for (unsigned i = 0; i < 16; i++) {
		if (d->references[i] >= frames) {
			return false;
		}
	}
	return d->frame < frames && (d->collocated < frames || d->collocated == HEVC_NONE) && d->stream <= stream && d->commands <= commands &&
	    d->commands != 0 && side >= 4 && side <= 6 && (d->config & 15) == l->bits && (d->config >> 4 & 15) == l->bits &&
	    /* motion is read only where there is some, and written only where it was asked for */
	    (d->config >> 15 & 1) == (d->motion != 0);
}
#endif
