/*
 * bcm_hdmi_audio.c -- sound out of the Pi 4's HDMI 0 (the port next to USB-C): /dev/tvpi-audio, 16-bit stereo, 48 kHz.
 *
 * The firmware has set the display up; this adds the sound to its signal: the MAI (the FIFO the HDMI block takes sound
 * from) and the packets that go with it. A DMA channel plays a ring of a little more than a second for ever, at the pace
 * the FIFO asks for, and each piece of the ring that has been played is made silent again by the same channel. So nothing
 * here runs while there is sound, there are no interrupts, and when nobody writes, silence follows by itself.
 *
 * Every frame (a sample for the left and one for the right) has a number, counted from the start of the DMA:
 *
 *   pwrite(frames, offset)  the frame number is offset / 4: from there on. Never waits: frames whose time has passed, or
 *                           that are more than the ring ahead, are left out (and counted).
 *   read()                  struct ha_position: the frame that is played now, and when "now" was.
 *
 * The first of either starts the sound. One writer is expected: the audio server's HAL plug-in (userland/audio in the
 * rpi-xnu project), which mixes for everybody and does the volume. sysctl kern.tvpi_audio: how it is going.
 *
 * Boot-arg hdmiaudio=0: no device. Registers after Linux's drivers/gpu/drm/vc4/vc4_hdmi*.[ch] and drivers/dma/bcm2835-dma.c.
 */
#include <pexpert/arm64/board_config.h>

#if defined(ARM64_BOARD_CONFIG_BCM2711)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/proc.h>
#include <sys/uio.h>
#include <sys/filio.h>
#include <sys/sysctl.h>
#include <kern/locks.h>
#include <kern/clock.h>
#include <machine/machine_routines.h>
#include <mach/mach_time.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <vm/pmap.h>

extern bool bcm2711_fw_property(uint32_t *words, unsigned count);
extern vm_offset_t kvtophys(vm_offset_t);
extern vm_offset_t ml_io_map(vm_offset_t phys, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys, vm_size_t size);
extern void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);

#define HA_RATE         48000u
#define HA_CHUNK        192u                    /* frames of a control block: one IEC 60958 block, 4 ms */
#define HA_CHUNKS       256u
#define HA_FRAMES       (HA_CHUNK * HA_CHUNKS)  /* 1.024 s */
#define HA_AHEAD        48u                     /* a frame closer to being played than this is too late: 1 ms */

/* What read() gives. */
struct ha_position {
	uint64_t frame, mach_time;
	uint64_t late, far;                     /* frames written that were left out */
};

/* A control block of the DMA controller (its "legacy" channels, 0 to 6) */
struct ha_cb {
	uint32_t ti, source, dest, length, stride, next, unused[2];
};
#define TI_WAIT_RESP    (1u << 3)
#define TI_DEST_INC     (1u << 4)
#define TI_DEST_DREQ    (1u << 6)
#define TI_SRC_INC      (1u << 8)
#define TI_BURST(n)     ((uint32_t)(n) << 12)
#define TI_PERMAP(n)    ((uint32_t)(n) << 16)
#define DREQ_HDMI0      10

/* Two for each chunk: play it, then copy silence over it. All of it below 1 GB (it is the kernel's), as the DMA needs. */
static struct ha_memory {
	uint32_t ring[HA_FRAMES * 2];
	uint32_t silence[HA_CHUNK * 2];
	struct ha_cb cb[HA_CHUNKS * 2];
} ha_static __attribute__((aligned(16384)));
static volatile struct ha_memory *ha_mem;       /* the same, not cached */
static uint32_t ha_bus;                         /* where the DMA sees it */

static LCK_GRP_DECLARE(ha_lck_grp, "tvpi_audio");
static LCK_MTX_DECLARE(ha_lock, &ha_lck_grp);
static enum { HA_IDLE, HA_RUNNING, HA_FAILED } ha_state;
static vm_offset_t ha_hdmi, ha_hd, ha_dma;      /* registers: from 0xfef00000, from 0xfef20000, our DMA channel's */
static uint64_t ha_frame, ha_when, ha_late, ha_far, ha_written, ha_started;
static uint32_t ha_offset;                      /* ha_frame's place in the ring */
static bool ha_told;

/* Registers: the DVP's and HDMI 0's (offsets from 0xfef00000), the HD block's (0xfef20000), a DMA channel's */
#define DVP_MISC_CONFIG         0x008           /* bit 3: HDMI 0's 108 MHz clock is off */
#define HDMI_MAI_CHANNEL_MAP    0x79c
#define HDMI_MAI_CONFIG         0x7a0
#define HDMI_AUDIO_PACKET       0x7b8
#define HDMI_RAM_PACKET_CONFIG  0x7bc           /* bit 16: packets at all; bit n: packet n, 4 is the audio infoframe */
#define HDMI_RAM_PACKET_STATUS  0x7c4
#define HDMI_CRP_CFG            0x7c8
#define HDMI_CTS_0              0x7cc
#define HDMI_CTS_1              0x7d0
#define HDMI_SCHEDULER          0x7e0           /* bit 0: HDMI, not DVI */
#define HDMI_PHY_POWERDOWN      0xf04           /* bit 4: the random numbers the sound's packets need are off */
#define HDMI_RAM_PACKET(n)      (0x1b00 + 0x24 * (n))
#define HD_MAI_CTL              0x10
#define HD_MAI_THR              0x14
#define HD_MAI_FMT              0x18
#define HD_MAI_DATA_BUS         0x7ef2001c
#define HD_MAI_SMP              0x20
#define MAI_CTL_RESET           (1u << 0)
#define MAI_CTL_ERRORF          (1u << 1)
#define MAI_CTL_ERRORE          (1u << 2)
#define MAI_CTL_ENABLE          (1u << 3)
#define MAI_CTL_FLUSH           (1u << 9)
#define MAI_CTL_WHOLSMP         (1u << 12)
#define MAI_CTL_CHALIGN         (1u << 13)
#define MAI_CTL_DLATE           (1u << 15)
#define DMA_CS                  0x00
#define DMA_CONBLK_AD           0x04
#define DMA_SOURCE_AD           0x0c
#define DMA_DEBUG               0x20
#define DMA_CS_ACTIVE           (1u << 0)
#define DMA_CS_ERROR            (1u << 8)
#define DMA_CS_RESET            (1u << 31)

static uint32_t
ha_read(vm_offset_t at)
{
	return *(volatile uint32_t *)at;
}

static void
ha_write(vm_offset_t at, uint32_t value)
{
	*(volatile uint32_t *)at = value;
}

/*
 * A sample as the sound FIFO wants it: an IEC 60958 subframe. Bits 0-3 are the preamble (8 starts a block of 192 frames),
 * 4-27 the sample, 30 a bit of the block's channel status (consumer, may be copied, PCM, 48 kHz, 16 bits), 31 makes the
 * ones of 4-31 even.
 */
static uint32_t
ha_subframe(uint32_t frame, unsigned channel, int16_t sample)
{
	static const uint8_t status[5] = { 0x04, 0x82, 0x00, 0x02, 0x02 };
	uint32_t in_block = frame % 192;
	uint32_t word = (uint32_t)(uint16_t)sample << 12;

	if (in_block / 8 < sizeof(status) && (status[in_block / 8] >> (in_block % 8) & 1)) {
		word |= 1u << 30;
	}
	word |= (uint32_t)__builtin_parity(word) << 31;
	return word | (channel != 0 ? 4 : in_block == 0 ? 8 : 2);
}

static uint32_t
ha_clock_rate(uint32_t id)
{
	uint32_t words[8] = { sizeof(words), 0, 0x00030002, 8, 0, id, 0, 0 };

	return bcm2711_fw_property(words, 8) ? words[6] : 0;
}

/*
 * What the screen is told: N / CTS * pixel clock = 128 * 48000. The pixel clock is the mode's (config.txt asks for 1080p
 * at 60 Hz); the firmware's own figure is used if it is about that (59.94 Hz is 0.1% less).
 */
static uint32_t
ha_pixel_clock(void)
{
	uint32_t wide = PE_state.video.v_width, fw = ha_clock_rate(14), pixel = ha_clock_rate(9);
	uint32_t want = wide == 1280 ? 74250000 : wide == 720 ? 27000000 : 148500000;
	uint32_t got = fw > want - want / 200 && fw < want + want / 200 ? fw : want;

	printf("hdmi-audio: the pixel clock: %u Hz (the firmware: BVB %u, pixel %u; the framebuffer is %u wide)\n", got, fw, pixel, wide);
	return got;
}

static bool
ha_wait_packet(bool on)
{
	for (int i = 0; i < 100; i++) {         /* at most two frames of the picture */
		if (((ha_read(ha_hdmi + HDMI_RAM_PACKET_STATUS) >> 4) & 1) == on) {
			return true;
		}
		delay(500);
	}
	return false;
}

static bool
ha_start(void)
{
	uint32_t words[7] = { sizeof(words), 0, 0x00060001, 4, 0, 0, 0 };
	vm_offset_t phys = (vm_offset_t)kvtophys((vm_offset_t)&ha_static), dma;
	int channel = 6;

	/* the ring's memory: in one piece, below 1 GB, and from here on only seen past the caches */
	if (phys == 0 || phys + sizeof(ha_static) > 0x40000000 ||
	    kvtophys((vm_offset_t)&ha_static + sizeof(ha_static) - 4) != phys + sizeof(ha_static) - 4) {
		printf("hdmi-audio: the ring is at %#lx: not where the DMA reaches\n", (unsigned long)phys);
		return false;
	}
	ha_hdmi = ml_io_map(0xfef00000, 0x2000);
	ha_hd = ml_io_map(0xfef20000, 0x1000);
	dma = ml_io_map(0xfe007000, 0x1000);
	FlushPoC_DcacheRegion((vm_offset_t)&ha_static, sizeof(ha_static));
	ha_mem = (volatile struct ha_memory *)ml_io_map_wcomb(phys, sizeof(ha_static));
	ha_bus = 0xc0000000u | (uint32_t)phys;

	/* a DMA channel the firmware leaves to us */
	if (!bcm2711_fw_property(words, 7)) {
		printf("hdmi-audio: the firmware does not say which DMA channels are free\n");
		return false;
	}
	while (channel >= 0 && !(words[5] >> channel & 1)) {
		channel--;
	}
	if (channel < 0) {
		printf("hdmi-audio: no DMA channel (free: %#x)\n", words[5]);
		return false;
	}
	ha_dma = dma + 0x100 * (vm_offset_t)channel;

	uint32_t scheduler = ha_read(ha_hdmi + HDMI_SCHEDULER), packets = ha_read(ha_hdmi + HDMI_RAM_PACKET_CONFIG);

	printf("hdmi-audio: HDMI 0: %s, packets %#x, scheduler %#x, DVP %#x, MAI %#x, PHY %#x; DMA channel %d of %#x, ring at %#x\n",
	    scheduler & 1 ? "HDMI" : "DVI: no sound", packets, scheduler, ha_read(ha_hdmi + DVP_MISC_CONFIG), ha_read(ha_hd + HD_MAI_CTL),
	    ha_read(ha_hdmi + HDMI_PHY_POWERDOWN), channel, words[5], ha_bus);
	if (!(scheduler & 1)) {
		return false;           /* (config.txt: hdmi_drive=2) */
	}

	for (uint32_t i = 0; i < HA_FRAMES * 2; i++) {
		ha_mem->ring[i] = ha_subframe(i / 2, i % 2, 0);
	}
	for (uint32_t i = 0; i < HA_CHUNK * 2; i++) {
		ha_mem->silence[i] = ha_subframe(i / 2, i % 2, 0);
	}
	for (uint32_t c = 0; c < HA_CHUNKS; c++) {
		uint32_t chunk = ha_bus + (uint32_t)offsetof(struct ha_memory, ring) + c * HA_CHUNK * 8;
		uint32_t blocks = ha_bus + (uint32_t)offsetof(struct ha_memory, cb);

		ha_mem->cb[2 * c] = (struct ha_cb) {
			.ti = TI_PERMAP(DREQ_HDMI0) | TI_DEST_DREQ | TI_WAIT_RESP | TI_SRC_INC,
			.source = chunk, .dest = HD_MAI_DATA_BUS, .length = HA_CHUNK * 8,
			.next = blocks + (2 * c + 1) * (uint32_t)sizeof(struct ha_cb),
		};
		/* 1.5 KB in some 10 us; the FIFO lasts for 160 */
		ha_mem->cb[2 * c + 1] = (struct ha_cb) {
			.ti = TI_SRC_INC | TI_DEST_INC | TI_BURST(4),
			.source = ha_bus + (uint32_t)offsetof(struct ha_memory, silence), .dest = chunk, .length = HA_CHUNK * 8,
			.next = blocks + (2 * c + 2) % (2 * HA_CHUNKS) * (uint32_t)sizeof(struct ha_cb),
		};
	}
	__asm__ volatile ("dsb sy" ::: "memory");

	/* the HDMI side: the FIFO off and empty, its clock, how the samples come, how the screen makes the clock again */
	uint32_t misc = ha_read(ha_hdmi + DVP_MISC_CONFIG);
	if (misc & (1u << 3)) {
		ha_write(ha_hdmi + DVP_MISC_CONFIG, misc & ~(1u << 3));
	}
	ha_write(ha_hd + HD_MAI_CTL, MAI_CTL_RESET | MAI_CTL_FLUSH | MAI_CTL_DLATE | MAI_CTL_ERRORE | MAI_CTL_ERRORF);
	ha_write(ha_hd + HD_MAI_SMP, 108000000u / HA_RATE << 8 | (1 - 1));
	ha_write(ha_hd + HD_MAI_FMT, 9u << 8 | 2u << 16);                       /* 48 kHz, PCM */
	ha_write(ha_hd + HD_MAI_THR, 0x10101010);
	ha_write(ha_hdmi + HDMI_MAI_CONFIG, 1u << 27 | 1u << 26 | 3);           /* format and bits reversed; two channels */
	ha_write(ha_hdmi + HDMI_MAI_CHANNEL_MAP, 0x10);
	ha_write(ha_hdmi + HDMI_AUDIO_PACKET, 1u << 29 | 1u << 24 | 8u << 10 | 3);
	uint32_t n = 128 * HA_RATE / 1000, cts = (uint32_t)((uint64_t)ha_pixel_clock() * n / (128 * HA_RATE));
	ha_write(ha_hdmi + HDMI_CRP_CFG, 1u << 24 | n);
	ha_write(ha_hdmi + HDMI_CTS_0, cts);
	ha_write(ha_hdmi + HDMI_CTS_1, cts);

	/* the audio infoframe: type 0x84, version 1, 10 bytes; their checksum, two channels; the rest "as in the stream" */
	ha_write(ha_hdmi + HDMI_RAM_PACKET_CONFIG, packets & ~(1u << 4));
	if (!ha_wait_packet(false)) {
		printf("hdmi-audio: the audio infoframe does not stop\n");
	}
	ha_write(ha_hdmi + HDMI_RAM_PACKET(4), 0x0a0184);
	ha_write(ha_hdmi + HDMI_RAM_PACKET(4) + 4, 0x0170);
	for (vm_offset_t at = 8; at < 0x24; at += 4) {
		ha_write(ha_hdmi + HDMI_RAM_PACKET(4) + at, 0);
	}
	ha_write(ha_hdmi + HDMI_RAM_PACKET_CONFIG, packets | 1u << 16 | 1u << 4);
	if (!ha_wait_packet(true)) {
		printf("hdmi-audio: the audio infoframe does not start\n");
	}

	/* the DMA, then the FIFO's other end */
	ha_write(dma + 0xff0, ha_read(dma + 0xff0) | 1u << channel);
	ha_write(ha_dma + DMA_CS, DMA_CS_RESET);
	delay(10);
	ha_write(ha_dma + DMA_DEBUG, 7);                                        /* its errors of before */
	ha_write(ha_dma + DMA_CS, 1u << 1 | 1u << 2);
	ha_write(ha_dma + DMA_CONBLK_AD, ha_bus + (uint32_t)offsetof(struct ha_memory, cb));
	ha_write(ha_dma + DMA_CS, DMA_CS_ACTIVE | 1u << 28 | 8u << 16 | 15u << 20);
	ha_write(ha_hdmi + HDMI_PHY_POWERDOWN, ha_read(ha_hdmi + HDMI_PHY_POWERDOWN) & ~(1u << 4));
	ha_write(ha_hd + HD_MAI_CTL, 2u << 4 | MAI_CTL_WHOLSMP | MAI_CTL_CHALIGN | MAI_CTL_ENABLE);
	ha_started = ha_when = mach_absolute_time();
	printf("hdmi-audio: on: N %u, CTS %u\n", n, cts);
	return true;
}

/* The place in the ring the DMA is at. */
static uint32_t
ha_place(void)
{
	uint32_t blocks = ha_bus + (uint32_t)offsetof(struct ha_memory, cb), block, source;

	do {
		block = ha_read(ha_dma + DMA_CONBLK_AD);
		source = ha_read(ha_dma + DMA_SOURCE_AD);
	} while (block != ha_read(ha_dma + DMA_CONBLK_AD));

	uint32_t index = (block - blocks) / (uint32_t)sizeof(struct ha_cb);

	if (index >= 2 * HA_CHUNKS) {
		return ha_offset;       /* it has stopped */
	}
	if (index % 2 != 0) {
		return (index / 2 + 1) % HA_CHUNKS * HA_CHUNK;
	}

	uint32_t into = source - (ha_bus + (uint32_t)offsetof(struct ha_memory, ring) + index / 2 * HA_CHUNK * 8);

	return (index / 2 * HA_CHUNK + (into <= HA_CHUNK * 8 ? into / 8 : 0)) % HA_FRAMES;
}

/* ha_frame and ha_when as of now. How often the ring has gone round since the last time, the clock says. */
static void
ha_now(void)
{
	uint64_t now = mach_absolute_time(), ns;
	uint32_t place = ha_place(), moved = (place + HA_FRAMES - ha_offset) % HA_FRAMES;

	absolutetime_to_nanoseconds(now - ha_when, &ns);
	uint64_t about = ns / 1000 * HA_RATE / 1000000;

	/* a little back is the DMA's registers between two control blocks, not nearly a round */
	if (moved > HA_FRAMES - HA_CHUNK && about < HA_FRAMES / 2) {
		return;
	}
	if (about > moved) {
		moved += (uint32_t)((about - moved + HA_FRAMES / 2) / HA_FRAMES) * HA_FRAMES;
	}
	ha_frame += moved;
	ha_offset = place;
	ha_when = now;
}

/* Two seconds on, once: is it really going? (the FIFO's error bits: it ran empty, it was full) */
static void
ha_tell(void)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(ha_when - ha_started, &ns);
	if (!ha_told && ns > 2 * NSEC_PER_SEC) {
		ha_told = true;
		printf("hdmi-audio: %llu frames in %llu ms (48 a ms are right); MAI %#x, DMA %#x, its errors %#x\n", ha_frame, ns / 1000000,
		    ha_read(ha_hd + HD_MAI_CTL), ha_read(ha_dma + DMA_CS), ha_read(ha_dma + DMA_DEBUG) & 7);
	}
}

/* with the lock */
static int
ha_ready(void)
{
	if (ha_state == HA_IDLE) {
		ha_state = ha_start() ? HA_RUNNING : HA_FAILED;
	}
	if (ha_state != HA_RUNNING) {
		return ENXIO;
	}
	ha_now();
	ha_tell();
	return 0;
}

static int
ha_dev_read(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	struct ha_position position = { 0 };

	lck_mtx_lock(&ha_lock);
	int error = ha_ready();
	position = (struct ha_position) { ha_frame, ha_when, ha_late, ha_far };
	lck_mtx_unlock(&ha_lock);
	return error != 0 ? error : uiomove((caddr_t)&position, (int)MIN(sizeof(position), (size_t)uio_resid(uio)), uio);
}

static int
ha_dev_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	int16_t samples[2 * 128];
	uint64_t frame = (uint64_t)uio_offset(uio) / 4;
	int error;

	if (uio_offset(uio) < 0 || uio_offset(uio) % 4 != 0 || uio_resid(uio) % 4 != 0) {
		return EINVAL;
	}
	lck_mtx_lock(&ha_lock);
	error = ha_ready();
	while (error == 0 && uio_resid(uio) > 0) {
		uint32_t count = (uint32_t)MIN(sizeof(samples), (size_t)uio_resid(uio)) / 4;

		error = uiomove((caddr_t)samples, (int)count * 4, uio);
		if (error != 0) {
			break;
		}
		for (uint32_t i = 0; i < count; i++, frame++) {
			uint32_t place = (uint32_t)(frame % HA_FRAMES);

			if (frame < ha_frame + HA_AHEAD) {
				ha_late++;
			} else if (frame >= ha_frame + HA_FRAMES - 2 * HA_CHUNK) {
				ha_far++;       /* the piece it would go to has not been played or cleaned yet */
			} else {
				ha_mem->ring[2 * place] = ha_subframe(place, 0, samples[2 * i]);
				ha_mem->ring[2 * place + 1] = ha_subframe(place, 1, samples[2 * i + 1]);
				ha_written++;
			}
		}
	}
	__asm__ volatile ("dsb sy" ::: "memory");
	lck_mtx_unlock(&ha_lock);
	return error;
}

static int
ha_dev_ioctl(__unused dev_t dev, u_long cmd, __unused caddr_t data, __unused int flag, __unused proc_t p)
{
	return cmd == FIONBIO || cmd == FIOASYNC ? 0 : ENOTTY;
}

static int
ha_sysctl SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
	char line[200];

	lck_mtx_lock(&ha_lock);
	if (ha_state == HA_RUNNING) {
		ha_now();
		snprintf(line, sizeof(line), "state=on frame=%llu written=%llu late=%llu far=%llu mai=%#x dma=%#x", ha_frame, ha_written,
		    ha_late, ha_far, ha_read(ha_hd + HD_MAI_CTL), ha_read(ha_dma + DMA_CS));
	} else {
		snprintf(line, sizeof(line), "state=%s", ha_state == HA_IDLE ? "off" : "failed");
	}
	lck_mtx_unlock(&ha_lock);
	return SYSCTL_OUT(req, line, strlen(line) + 1);
}
SYSCTL_PROC(_kern, OID_AUTO, tvpi_audio, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, ha_sysctl, "A",
    "sound on HDMI 0: state, the frame played now, frames written, written too late, too far ahead, registers");

static int
ha_dev_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused proc_t p)
{
	return 0;
}

static const struct cdevsw ha_cdevsw = {
	.d_open = ha_dev_open,
	.d_close = ha_dev_open,
	.d_read = ha_dev_read,
	.d_write = ha_dev_write,
	.d_ioctl = ha_dev_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_ttys = NULL,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

/* bsd_init(), after bsd_autoconf() */
void tvpi_audio_init(void);
void
tvpi_audio_init(void)
{
	uint32_t on = 1;

	PE_parse_boot_argn("hdmiaudio", &on, sizeof(on));
	if (on == 0) {
		return;
	}

	int major = cdevsw_add(-1, &ha_cdevsw);

	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "tvpi-audio") == NULL) {
		printf("hdmi-audio: no /dev/tvpi-audio\n");
	}
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
